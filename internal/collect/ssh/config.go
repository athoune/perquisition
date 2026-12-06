// The sshd_config resolver: read order, first-obtained resolution and Match
// scopes (SPECS.md §6.25).
//
// The one rule that makes this collector more than a grep is sshd_config(5)'s
// own: *"for each keyword, the first obtained value will be used"*, with
// `Include` expanded in place and its matches taken in lexical order — and
// Debian, Ubuntu, Fedora and Alpine ship that `Include` *before* the
// directives of the main file, so a drop-in overrides the file below it.
// A reader that appends includes at the end inverts the effective policy and
// reports the dead `PasswordAuthentication yes` as the live one.
package ssh

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// scope names where a line applies: global, or the Match block whose id
// settings reference. 0 is the global scope; a Match block id is its read
// order, starting at 1.
type scope struct{ block int }

func (s scope) String() string {
	if s.block == 0 {
		return "global"
	}
	return fmt.Sprintf("match:%d", s.block)
}

// appendKeywords accumulate: every occurrence is in force (sshd_config(5)
// documents each of these as a list). Applying first-obtained to them would
// publish one Port out of three.
var appendKeywords = map[string]bool{
	"port": true, "listenaddress": true, "hostkey": true, "acceptenv": true,
	"subsystem": true, "allowusers": true, "allowgroups": true,
	"denyusers": true, "denygroups": true,
}

// firstKeywords are the single-valued keywords this build judges. Each entry
// is a keyword whose sshd_config(5) description states one value; a keyword
// outside this table and outside the append table is published verbatim as
// `unmodelled` — including `AuthorizedKeysFile`, whose arity the man page
// leaves to the implementation. An unknown keyword is our limit, not a fact
// about the host (§6.8's lesson, applied to a vocabulary upstream keeps
// growing).
var firstKeywords = map[string]bool{
	"permitrootlogin": true, "passwordauthentication": true,
	"pubkeyauthentication": true, "kbdinteractiveauthentication": true,
	"challengeresponseauthentication": true, "permitemptypasswords": true,
	"authenticationmethods": true, "usepam": true, "permittty": true,
	"x11forwarding": true, "allowtcpforwarding": true, "gatewayports": true,
	"permittunnel": true, "permituserenvironment": true,
	"allowagentforwarding": true, "allowstreamlocalforwarding": true,
	"disableforwarding": true, "maxauthtries": true, "maxsessions": true,
	"maxstartups": true, "logingracetime": true, "strictmodes": true,
	"usedns": true, "gssapiauthentication": true, "hostbasedauthentication": true,
	"ignorerhosts": true, "permituserrc": true, "x11uselocalhost": true,
	"x11displayoffset": true, "addressfamily": true, "loglevel": true,
	"banner": true, "chrootdirectory": true, "forcecommand": true,
	"trustedusercakeys": true, "revokedkeys": true,
	"authorizedkeyscommand": true, "authorizedkeyscommanduser": true,
	"clientaliveinterval": true, "clientalivecountmax": true,
	"fingerprinthash": true, "casignaturealgorithms": true,
}

// resolverResult is what the walk of the configuration produced.
type resolverResult struct {
	// filesRead is the configuration in the order its files contribute their
	// first directive to the stream sshd evaluates — not the order their
	// bytes were opened, and never sorted: which occurrence wins is decided
	// by that order, and a sorted list would be the same information with its
	// meaning removed (§6.25's stated exception to AGENTS.md rule 5, the
	// `sudo.files` precedent).
	filesRead []string
	// mainOutcome is what the main configuration answered. A refused read is
	// not "no server": something is there, and it is exactly the case the
	// §7 matrix's non-root column describes.
	mainOutcome string
	// settings is sorted by (keyword, scope, origin.path, origin.line) when
	// the walk is done.
	settings []setting
	matches  []matchRow
	// hostKeyPaths are the absolute paths HostKey directives named, in read
	// order; hostKeyDeclared says whether any HostKey line was seen at all,
	// which is what decides whether sshd loads the conventional paths.
	hostKeyPaths    []string
	hostKeyDeclared bool
}

// rawSetting is a setting plus the index of the occurrence that shadows it,
// resolved to an origin only after sorting — a pointer taken before the sort
// would point at whatever row the sort moved into that slot.
type rawSetting struct {
	row    setting
	shadow int // index into raw, -1 when nothing shadows this occurrence
}

// resolver walks the configuration tree in read order.
type resolver struct {
	s *scan

	raw     []rawSetting
	matches []matchRow
	files   []string

	fileCount int
	blockID   int
	stopped   string // "" while the walk continues; a budget message once cut
	filesSeen map[string]bool

	// First-obtained bookkeeping, per keyword: the first global occurrence,
	// the first occurrence per Match block, and the first occurrence in any
	// block — the three facts the status rules of §6.25 branch on.
	firstGlobal     map[string]int
	firstInBlock    map[string]map[int]int
	firstInAnyBlock map[string]int
}

// resolveConfig walks the main configuration and everything its Include
// directives name, then sorts and publishes.
func (s *scan) resolveConfig() resolverResult {
	r := &resolver{
		s:               s,
		firstGlobal:     map[string]int{},
		firstInBlock:    map[string]map[int]int{},
		firstInAnyBlock: map[string]int{},
		filesSeen:       map[string]bool{},
	}
	r.processFile(mainConfig, 0, scope{})

	out := resolverResult{
		filesRead:       r.files,
		matches:         r.matches,
		hostKeyPaths:    r.hostKeys(),
		hostKeyDeclared: len(r.hostKeys()) > 0,
		settings:        r.sortedSettings(),
		mainOutcome:     firstSourceOutcome(s.sources, relPath(mainConfig)),
	}
	return out
}

// firstSourceOutcome returns the outcome of the first source row for a path —
// the first, because an Include may name the same file again and the main
// read is the one that says whether anything is there.
func firstSourceOutcome(sources []sourceRow, rel string) string {
	for _, src := range sources {
		if src.Source == "openssh" && src.Path == rel {
			return src.Outcome
		}
	}
	return ""
}

// hostKeys returns the absolute paths HostKey directives named, in read order.
func (r *resolver) hostKeys() []string {
	var out []string
	seen := map[string]bool{}
	for _, rs := range r.raw {
		if rs.row.Keyword != "hostkey" {
			continue
		}
		for _, arg := range rs.row.Args {
			// A relative HostKey is resolved against sshd's working
			// directory, which no file states: published verbatim in
			// settings[], and not claimed as a load path here.
			if !path.IsAbs(arg) || seen[arg] {
				continue
			}
			seen[arg] = true
			out = append(out, arg)
		}
	}
	return out
}

// sortedSettings orders the rows by (keyword, scope, origin.path, origin.line)
// and resolves every shadow index to the winner's origin.
func (r *resolver) sortedSettings() []setting {
	order := make([]int, len(r.raw))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool {
		x, y := r.raw[order[a]], r.raw[order[b]]
		if x.row.Keyword != y.row.Keyword {
			return x.row.Keyword < y.row.Keyword
		}
		if x.row.Scope != y.row.Scope {
			return x.row.Scope < y.row.Scope
		}
		if x.row.Origin.Path != y.row.Origin.Path {
			return x.row.Origin.Path < y.row.Origin.Path
		}
		return x.row.Origin.Line < y.row.Origin.Line
	})

	out := make([]setting, 0, len(order))
	for _, idx := range order {
		row := r.raw[idx].row
		if sh := r.raw[idx].shadow; sh >= 0 {
			winner := r.raw[sh].row.Origin
			row.ShadowedBy = &winner
		}
		if row.Args == nil {
			row.Args = []string{}
		}
		out = append(out, row)
	}
	return out
}

// processFile reads one configuration file and walks its lines, expanding
// `Include` in place at the line that names it — which is what makes a
// drop-in override the directives below it in the main file.
func (r *resolver) processFile(abs string, depth int, sc scope) {
	if r.stopped != "" {
		return
	}
	if depth > maxIncludeDepth {
		r.budget(fmt.Sprintf("include depth budget of %d exhausted at %s; not parsed", maxIncludeDepth, relPath(abs)))
		r.sourceRow(outcomeFailed, abs, "include depth budget exhausted; not parsed")
		return
	}
	if r.fileCount >= maxConfigFiles {
		r.budget(fmt.Sprintf("file budget of %d configuration files exhausted before %s; not read", maxConfigFiles, relPath(abs)))
		r.sourceRow(outcomeFailed, abs, "file budget exhausted; not read")
		return
	}

	info, err := r.s.root.Stat(abs)
	if err != nil {
		r.classifyReadError(abs, err, false)
		return
	}
	if info.IsDir() {
		r.sourceRow(outcomeFailed, abs, "is a directory, not a configuration file")
		return
	}

	text, truncated, err := r.s.root.ReadFileLimited(abs, maxConfigBytes)
	if err != nil {
		r.classifyReadError(abs, err, false)
		return
	}
	if truncated {
		// Not parsed: half a policy file can invent a grant the host never
		// made (§6.25, the §6.11 rule for a truncated sudoers).
		r.budget(fmt.Sprintf("%s exceeds the %d-byte read cap; not parsed", relPath(abs), maxConfigBytes))
		r.sourceRow(outcomeFailed, abs, "exceeds the read cap; not parsed")
		return
	}

	r.fileCount++
	realpath := relPath(abs)
	if canon, err := r.s.root.Canonical(abs); err == nil {
		realpath = relPath(canon)
	}
	r.sourceRow(outcomeRead, abs, "")

	base := origin{Path: relPath(abs), Realpath: realpath}
	// A file joins `config_paths` when it contributes its first directive to
	// the stream sshd evaluates — not when its bytes are opened, and not for
	// an Include line, which is structure. That is the order that decides
	// first-obtained, and it is why a drop-in read through an Include at the
	// top of the main file is published before the file below it (§6.25:
	// read order, not sorted).
	recorded := false
	record := func() {
		if recorded || r.filesSeen[abs] {
			return
		}
		recorded = true
		r.filesSeen[abs] = true
		r.files = append(r.files, relPath(abs))
	}
	for i, line := range splitLines(string(text)) {
		if r.stopped != "" {
			break
		}
		var contributed bool
		sc, contributed = r.processLine(base, i+1, line, sc, depth)
		if contributed {
			record()
		}
	}
	record()
}

// processLine tokenises one line and either opens a Match block, expands an
// Include, or records a setting.
// processLine tokenises one line and either opens a Match block, expands an
// Include, or records a setting. It returns the scope the *next* line applies
// in — a Match block changes it, and forgetting to thread that back is how
// every line after a Match ends up published as global — and whether this
// line contributed a directive to the stream.
func (r *resolver) processLine(base origin, lineNo int, line string, sc scope, depth int) (scope, bool) {
	line = strings.TrimRight(line, "\r")
	trimmed := strings.TrimSpace(line)
	// `#` is a comment only at the start of a line (sshd_config(5)); a `#`
	// further in is data, and the broken line is published as such.
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return sc, false
	}

	tokens := tokenise(trimmed)
	if len(tokens) == 0 {
		return sc, false
	}
	keyword := strings.ToLower(tokens[0])
	args := tokens[1:]
	at := origin{Path: base.Path, Realpath: base.Realpath, Line: lineNo}

	switch keyword {
	case "match":
		if len(r.matches) >= maxMatches {
			// A stream cut here stays deterministic, and a Match block whose
			// row cannot be published must not leave settings pointing at an
			// id that does not exist.
			r.budget(fmt.Sprintf("match budget of %d exhausted at %s:%d; the rest is not parsed",
				maxMatches, at.Path, at.Line))
			r.stopped = "matches"
			return sc, false
		}
		r.blockID++
		r.matches = append(r.matches, matchRow{
			ID:       r.blockID,
			Criteria: strings.Join(args, " "),
			Args:     args,
			Origin:   at,
		})
		return scope{block: r.blockID}, true

	case "include":
		// The directive itself stays in settings[] as an unmodelled row —
		// never dropped — while the files it names are walked in place, at
		// this line's position in the stream. It contributes no directive of
		// its own, so it does not put the including file ahead of what it
		// includes. An Include inside a Match block keeps that block's
		// scope, the way sshd applies it.
		r.addSetting(keyword, trimmed, args, sc, at)
		for _, pattern := range args {
			r.expandInclude(pattern, sc, depth)
		}
		return sc, false
	}

	r.addSetting(keyword, trimmed, args, sc, at)
	return sc, true
}

// expandInclude walks one Include pattern in place. A relative pattern is
// resolved against /etc/ssh — sshd's compile-time sysconfdir, not the
// including file's directory (sshd_config(5)).
func (r *resolver) expandInclude(pattern string, sc scope, depth int) {
	if pattern == "" {
		return
	}
	target := pattern
	if !path.IsAbs(target) {
		target = path.Join("/etc/ssh", target)
	}
	matches, err := r.glob(target)
	if err != nil {
		if errors.Is(err, path.ErrBadPattern) {
			// A pattern outside the glob subset this build expands is named,
			// not swallowed: an include that silently matched nothing reads
			// exactly like a host that never wrote one (§1.3).
			r.budget(fmt.Sprintf("the Include pattern %q is not a glob this build expands; not read", pattern))
			r.sourceRow(outcomeNotAttempted, target, "pattern outside the glob subset this build expands")
			return
		}
		r.classifyReadError(target, err, true)
		return
	}
	for _, m := range matches {
		r.processFile(m, depth+1, sc)
		if r.stopped != "" {
			return
		}
	}
	if len(matches) == 0 {
		// An Include that matches nothing is not an error (sshd proceeds);
		// the row says we looked, and a directory that exists with no
		// drop-in in it is a different finding from one that was never
		// created.
		dir := path.Dir(target)
		if r.s.root.IsDir(dir) {
			r.sourceRow(outcomeRead, dir, "directory present; the Include glob matched no file")
		} else {
			r.sourceRow(outcomeAbsent, dir, "include directory not present")
		}
	}
}

// glob expands pattern inside the audited root, in lexical order, walking one
// component at a time. The subset is the one the shipped files use — `*`,
// `?` and bracket expressions, with `*` not crossing `/` — which is also what
// glob(3) gives sshd. Dotfiles are matched only when the pattern asks for
// them, the way glob(3) refuses to.
func (r *resolver) glob(pattern string) ([]string, error) {
	clean := path.Clean(pattern)
	if !strings.ContainsAny(clean, "*?[") {
		return []string{clean}, nil
	}
	var out []string
	if err := r.globWalk("/", strings.Split(strings.TrimPrefix(clean, "/"), "/"), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *resolver) globWalk(dir string, parts []string, out *[]string) error {
	if len(parts) == 0 {
		*out = append(*out, dir)
		return nil
	}
	seg := parts[0]
	if !strings.ContainsAny(seg, "*?[") {
		return r.globWalk(path.Join(dir, seg), parts[1:], out)
	}
	entries, err := r.s.root.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// A glob that matches nothing is sshd's normal case, not an
			// error.
			return nil
		}
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") && !strings.HasPrefix(seg, ".") {
			continue
		}
		ok, err := path.Match(seg, name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := r.globWalk(path.Join(dir, name), parts[1:], out); err != nil {
			return err
		}
	}
	return nil
}

// addSetting records one keyword line and decides its status from the
// first-obtained rules of §6.25:
//
//   - shadowed is claimed only when the file proves it: the earlier
//     occurrence is in the global scope or in the same Match block, so it was
//     obtained first for every connection this scope can apply to.
//   - ambiguous is the honest verdict when an earlier occurrence lives in a
//     different Match block: two blocks may both match one connection
//     (`User` × `Address`) and no file can say which wins.
//   - effective is everything else: the first occurrence where its scope
//     applies and nothing earlier overlaps.
func (r *resolver) addSetting(keyword, verbatim string, args []string, sc scope, at origin) {
	if len(r.raw) >= maxSettings {
		r.budget(fmt.Sprintf("settings budget of %d exhausted at %s:%d; the rest is not parsed",
			maxSettings, at.Path, at.Line))
		r.stopped = "settings"
		return
	}

	row := setting{
		Keyword:  keyword,
		Verbatim: verbatim,
		Args:     args,
		Scope:    sc.String(),
		Status:   statusUnmodelled,
		Origin:   at,
	}
	shadow := -1

	switch {
	case appendKeywords[keyword]:
		// Every occurrence is in force; there is nothing to resolve.
		row.Status = statusAccumulated

	case firstKeywords[keyword]:
		idx := len(r.raw)
		if sc.block == 0 {
			if fg, ok := r.firstGlobal[keyword]; ok {
				// An earlier global occurrence was obtained first, for every
				// connection: provably dead.
				row.Status = statusShadowed
				shadow = fg
			} else if fb, ok := r.firstInAnyBlock[keyword]; ok && fb < idx {
				// An earlier Match-block occurrence wins for the connections
				// that match it and loses for the rest: undecidable from the
				// file.
				row.Status = statusAmbiguous
			} else {
				row.Status = statusEffective
			}
			// Recorded even when the row itself is ambiguous, so that a
			// later global occurrence is still shadowed by this one.
			if _, ok := r.firstGlobal[keyword]; !ok {
				r.firstGlobal[keyword] = idx
			}
		} else {
			if fg, ok := r.firstGlobal[keyword]; ok && fg < idx {
				// The global scope was obtained first, before this block:
				// dead for every connection, matching or not.
				row.Status = statusShadowed
				shadow = fg
			} else if fb, ok := r.firstInBlock[keyword][sc.block]; ok {
				// An earlier line in this same block was obtained first.
				row.Status = statusShadowed
				shadow = fb
			} else if fbAny, ok := r.firstInAnyBlock[keyword]; ok && fbAny < idx {
				// A different block holds the first occurrence; whether it
				// applies before this one depends on the connection.
				row.Status = statusAmbiguous
			} else {
				row.Status = statusEffective
				if r.firstInBlock[keyword] == nil {
					r.firstInBlock[keyword] = map[int]int{}
				}
				r.firstInBlock[keyword][sc.block] = idx
				if _, ok := r.firstInAnyBlock[keyword]; !ok {
					r.firstInAnyBlock[keyword] = idx
				}
			}
		}
	}

	r.raw = append(r.raw, rawSetting{row: row, shadow: shadow})
}

// budget records a cap that cut the walk; every message is published, the
// first one carrying the status code (AGENTS.md rule 8: the limit is ours,
// not a property of the host).
func (r *resolver) budget(msg string) {
	for _, m := range r.s.budgetMsgs {
		if m == msg {
			return
		}
	}
	r.s.budgetMsgs = append(r.s.budgetMsgs, msg)
}

// classifyReadError turns a failed open into the outcome vocabulary and the
// degrades: `absent` is an answer, `denied` is a permission the probe cannot
// work around, and anything else is `failed` with its reason.
func (r *resolver) classifyReadError(abs string, err error, fromInclude bool) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		detail := "no such file"
		if fromInclude {
			detail = "include target not present"
		}
		r.sourceRow(outcomeAbsent, abs, detail)
	case errors.Is(err, fs.ErrPermission):
		r.s.deniedPaths = append(r.s.deniedPaths, relPath(abs))
		r.sourceRow(outcomeDenied, abs, "could not be read without root")
	default:
		r.sourceRow(outcomeFailed, abs, firstReason(err))
	}
}

func (r *resolver) sourceRow(outcome, abs, detail string) {
	r.s.sources = append(r.s.sources, sourceRow{
		Source:  "openssh",
		Path:    relPath(abs),
		Outcome: outcome,
		Detail:  detail,
	})
}

// tokenise splits a line the way sshd_config does: whitespace-separated
// tokens, a double-quoted token carrying spaces. There is no line
// continuation in this format and no escape inside quotes, so none is
// invented here.
func tokenise(line string) []string {
	var tokens []string
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] == '"' {
			j := i + 1
			for j < len(line) && line[j] != '"' {
				j++
			}
			if j < len(line) {
				tokens = append(tokens, line[i+1:j])
				i = j + 1
			} else {
				// Unterminated quote: the rest of the line is the token, and
				// the verbatim field shows the line as it is.
				tokens = append(tokens, line[i+1:])
				i = len(line)
			}
			continue
		}
		j := i
		for j < len(line) && line[j] != ' ' && line[j] != '\t' {
			j++
		}
		tokens = append(tokens, line[i:j])
		i = j
	}
	if tokens == nil {
		return []string{}
	}
	return tokens
}

// splitLines splits without swallowing a trailing empty line, so line numbers
// match the host's own file.
func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// relPath publishes a collector path root-relative, the §6.22 spelling of an
// artefact this probe opened.
func relPath(abs string) string {
	return strings.TrimPrefix(abs, "/")
}

// firstReason keeps an error's own sentence, bounded — a path error from the
// audited tree is host data, not prose to publish at length.
func firstReason(err error) string {
	msg := err.Error()
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 120 {
		msg = msg[:120] + "..."
	}
	return msg
}
