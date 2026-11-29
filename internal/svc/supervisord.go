package svc

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// Supervisord scans the supervisord ladder of SPECS.md §6.19: one instance
// per packaging's main config, its include directory, and [include] one level
// deep (cap: keywords.supervisors.budget.max_includes).
//
// Three refusals are part of the answer:
//
//   - a ${ENV} that reaches argv0 makes the file `unparsable` rather than
//     expanded (§6.19's status rule): expanding it would be guessing what the
//     host's environment holds. A ${ENV} only in the arguments cannot reach
//     the payload at all — argv0 is all this package publishes.
//   - a file our own byte budget cut is not parsed (it reports unparsable
//     with our number in the detail), because a fragment we cut is not a line.
//   - an include of an include is not followed: one level is the ladder.
func Supervisord(ctx *engine.Context) Scan {
	l := newLadder(ctx, KindSupervisord)
	if l.disabled {
		return l.finish()
	}
	cfg := ctx.Config.Supervisors.Supervisord
	consulted := map[string]bool{}
	var rows []*instance

	// 1. The main config of each packaging. A path that answers absent is
	// recorded in sources[] and produces no row; a path that answers any
	// other way names one instance.
	for i, main := range cfg.ConfigPaths {
		if !l.canRead() {
			l.cutNote()
			remaining := make([]string, 0, len(cfg.ConfigPaths)-i)
			for _, p := range cfg.ConfigPaths[i:] {
				if !consulted[p] {
					remaining = append(remaining, p)
				}
			}
			l.skipNotAttempted(remaining)
			break
		}
		if consulted[main] {
			continue
		}
		consulted[main] = true
		data, outcome, _ := l.consult(main)
		if outcome == OutcomeAbsent {
			continue
		}
		in := newInstance(KindSupervisord, instanceName(main))
		in.addPath(main, outcome)
		if outcome == OutcomeRead {
			doc := parseINI(data)
			progs, bad := doc.programs()
			if doc.bad || bad {
				in.worsen(OutcomeUnparsable)
			}
			in.add(progs)
			l.include(in, main, doc.includes, consulted)
		}
		rows = append(rows, in)
	}

	// 2. The configured include directories, consulted whether or not a main
	// config answered: a populated conf.d next to an absent supervisord.conf
	// is still a declaration (§1.3 — silent absence is the bug).
	var dirFiles []string
	dirDegraded := false
	for _, dir := range cfg.ConfigDirs {
		outcome, degraded := l.walkFiles(dir, 1, isINIFile, nil, &dirFiles)
		if outcome == OutcomeAbsent {
			continue
		}
		if degraded {
			// A refusal somewhere in the directory reaches whichever
			// instance claims its files: the declarations are incomplete and
			// the row must say so (§6.19's status rule).
			dirDegraded = true
		}
	}

	// 3. Attach those files to the instance that owns them: the first one, or
	// a synthesized one when no main config answered at all. A host carries
	// one packaging; publishing the directory's programs twice would be worse
	// than publishing them once.
	primary := (*instance)(nil)
	if len(rows) > 0 {
		primary = rows[0]
	} else if len(dirFiles) > 0 {
		name := defaultInstance
		if len(cfg.ConfigPaths) > 0 {
			name = instanceName(cfg.ConfigPaths[0])
		} else if len(cfg.ConfigDirs) > 0 {
			name = path.Base(cfg.ConfigDirs[0])
		}
		primary = newInstance(KindSupervisord, name)
		rows = append(rows, primary)
	}
	for i, f := range dirFiles {
		if primary == nil {
			break
		}
		if consulted[f] {
			continue
		}
		if !l.canRead() {
			l.cutNote()
			remaining := make([]string, 0, len(dirFiles)-i)
			for _, p := range dirFiles[i:] {
				if !consulted[p] {
					remaining = append(remaining, p)
				}
			}
			l.skipNotAttempted(remaining)
			break
		}
		consulted[f] = true
		data, outcome, _ := l.consult(f)
		primary.addPath(f, outcome)
		if outcome != OutcomeRead {
			continue
		}
		doc := parseINI(data)
		progs, bad := doc.programs()
		if doc.bad || bad {
			primary.worsen(OutcomeUnparsable)
		}
		primary.add(progs)
	}
	if primary != nil && dirDegraded {
		primary.worsen(OutcomeDenied)
	}

	for _, in := range rows {
		l.scan.Instances = append(l.scan.Instances, in.row(l))
	}
	return l.finish()
}

// include consults one level of [include] targets for an instance: a literal
// path as itself, a single-* pattern against the entries of its directory
// (which is consulted and recorded in sources[]).
func (l *ladder) include(in *instance, main string, patterns []string, consulted map[string]bool) {
	for i, pattern := range patterns {
		if i >= l.b.MaxIncludes {
			l.scan.Truncated = true
			l.scan.addNote("our include budget (%d) cut %d [include] directive(s) in %s: the declarations are a lower bound",
				l.b.MaxIncludes, len(patterns)-i, relPath(main))
			break
		}
		for _, target := range l.expand(main, pattern) {
			if consulted[target] {
				continue
			}
			if !l.canRead() {
				l.cutNote()
				return
			}
			consulted[target] = true
			data, outcome, _ := l.consult(target)
			in.addPath(target, outcome)
			if outcome != OutcomeRead {
				continue
			}
			doc := parseINI(data)
			progs, bad := doc.programs()
			if doc.bad || bad {
				in.worsen(OutcomeUnparsable)
			}
			in.add(progs) // doc.includes is deliberately not followed
		}
	}
}

// expand resolves one [include] pattern to concrete files. A pattern we
// cannot resolve with our one-glob rule is reported as ours (AGENTS.md
// rule 8) rather than silently contributing nothing.
func (l *ladder) expand(main, pattern string) []string {
	target := pattern
	if !strings.HasPrefix(target, "/") {
		target = path.Join(path.Dir(main), target)
	}
	if !strings.Contains(path.Base(target), "*") {
		return []string{target}
	}
	if strings.Contains(path.Dir(target), "*") {
		l.scan.addNote("unsupported [include] pattern %s in %s: our parser matches a single * in the file name (our limit), no file was read for it",
			pattern, relPath(main))
		return nil
	}
	dir, filePattern := path.Dir(target), path.Base(target)
	entries, outcome, _ := l.list(dir)
	if outcome != OutcomeRead {
		return nil // an absent directory is an include that matched nothing
	}
	star := strings.IndexByte(filePattern, '*')
	prefix, suffix := filePattern[:star], filePattern[star+1:]
	if strings.Contains(suffix, "*") {
		l.scan.addNote("unsupported [include] pattern %s in %s: our parser matches a single * in the file name (our limit), no file was read for it",
			pattern, relPath(main))
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		if len(e.Name()) < len(prefix)+len(suffix) {
			continue
		}
		out = append(out, path.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out
}

// instanceName is §6.19's rule for supervisord: the config file's basename,
// with the two packagings' main config names collapsing to "default" — the
// instance the example row carries for /etc/supervisor/supervisord.conf. Two
// servers named differently stay two rows, which is the point of the field.
func instanceName(configPath string) string {
	base := strings.TrimSuffix(path.Base(configPath), ".conf")
	base = strings.TrimSuffix(base, ".ini")
	if base == "" || base == "supervisord" {
		return defaultInstance
	}
	return base
}

// isINIFile accepts the two spellings the packagings use for their include
// directory: Debian ships conf.d/*.conf, RHEL ships supervisord.d/*.ini, and
// §6.19's ladder names the directory — not the extension — as the source.
func isINIFile(name string) bool {
	return strings.HasSuffix(name, ".ini") || strings.HasSuffix(name, ".conf")
}

// iniDoc is a parsed supervisord configuration.
//
// Keys are lowercased (python's ConfigParser, which supervisord reads with,
// is case-insensitive on keys) and section names are kept verbatim (it is
// case-sensitive on them). The first occurrence of a key wins, so the answer
// never depends on how many times a file repeats itself.
type iniDoc struct {
	sections map[string]map[string]string
	// includes is the [include] files/file value, in file order.
	includes []string
	// bad marks a line this parser cannot certify: the caller then reports
	// the file unparsable instead of publishing what it guessed.
	bad bool
}

// parseINI parses one configuration file. Indented lines without a key are
// ConfigParser's multi-line values, not errors; a non-indented line that is
// neither a section nor a key=value is.
func parseINI(data []byte) *iniDoc {
	d := &iniDoc{sections: map[string]map[string]string{}}
	section := ""
	lastKey := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") || len(line) < 3 {
				d.bad = true
				continue
			}
			section = line[1 : len(line)-1]
			lastKey = ""
			d.sec(section)
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			// A continuation of the previous key only if it was indented;
			// otherwise it is a line we do not understand.
			if lastKey != "" && line != strings.TrimLeft(raw, " \t") {
				d.sections[section][lastKey] += " " + line
				continue
			}
			d.bad = true
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		value := strings.TrimSpace(line[eq+1:])
		if key == "" {
			d.bad = true
			continue
		}
		if _, dup := d.sections[section][key]; dup {
			continue // first occurrence wins: deterministic, like every parser here
		}
		d.sections[section][key] = value
		lastKey = key
		if section == "include" && (key == "files" || key == "file") {
			d.includes = append(d.includes, value)
		}
	}
	return d
}

func (d *iniDoc) sec(name string) map[string]string {
	s, ok := d.sections[name]
	if !ok {
		s = map[string]string{}
		d.sections[name] = s
	}
	return s
}

// programs extracts the [program:name] sections into declarations, sorted by
// section name so two parses of the same file agree.
//
// Autorestart is read by §6.19's ladder table but has no field in §6.19's
// payload: the example row and its annotations name every published field, and
// inventing one more would be schema the spec does not carry. It is therefore
// not published here; the supervisors collector reconsiders this when its own
// data section is written.
func (d *iniDoc) programs() (progs []Program, bad bool) {
	var sections []string
	for name := range d.sections {
		if strings.HasPrefix(name, "program:") {
			sections = append(sections, name)
		}
	}
	sort.Strings(sections)

	for _, name := range sections {
		kv := d.sections[name]
		p := Program{Name: strings.TrimPrefix(name, "program:")}
		if p.Name == "" {
			bad = true
			continue
		}

		// command → argv0, verbatim except surrounding quotes.
		if command := kv["command"]; command != "" {
			exe := argv0(command)
			switch {
			case exe == "":
				// No argv0 at all: the absence is a fact, not a parse
				// failure (§1.3) — the program keeps its name and its
				// autostart verdict, and command_exe stays null.
			case strings.Contains(exe, "$"):
				// §6.19: reported as unparsable rather than expanded.
				bad = true
			default:
				p.CommandExe = strp(exe)
			}
		}

		// autostart → expected, with the token that says so.
		if value, present := kv["autostart"]; present {
			truthy, ok := iniBool(value)
			if !ok {
				// Expected is a bool and has no null: an autostart this
				// parser cannot read cannot be published, so the program is
				// dropped and the file reports unparsable.
				bad = true
				continue
			}
			p.Expected = truthy
			p.Evidence = "autostart=" + strings.ToLower(strings.TrimSpace(value))
		} else {
			p.Expected = true
			p.Evidence = "autostart unset (supervisord default: true)"
		}

		if user := kv["user"]; user != "" {
			p.User = strp(user)
		}
		if numprocs, present := kv["numprocs"]; present {
			n, err := strconv.Atoi(strings.TrimSpace(numprocs))
			if err != nil || n < 1 {
				// Processes has no "I could not read it" spelling either:
				// null means the key is absent (§1.3).
				bad = true
				continue
			}
			p.Processes = intptr(n)
		}
		progs = append(progs, p)
	}
	return progs, bad
}

// argv0 is the first token of a command, the string Phase 2 joins a process
// against. It stops there deliberately: the rest of that line is where the
// database password is (§6.19, same rule as §6.17's cmdline).
func argv0(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	token := fields[0]
	if n := len(token); n >= 2 {
		if (token[0] == '"' && token[n-1] == '"') || (token[0] == '\'' && token[n-1] == '\'') {
			return token[1 : n-1]
		}
	}
	return token
}

// iniBool reads the boolean spellings python's configparser accepts, because
// that is what supervisord parses. Anything else is unparsable.
func iniBool(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}
