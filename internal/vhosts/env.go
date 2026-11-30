package vhosts

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/fsx"
)

// Budget bounds one instance. Every field is positive: the config validates
// it, and NewEnv refuses a zero because a zero cap is not "unlimited", it is a
// collector that reads nothing (§1.4).
type Budget struct {
	MaxConfigFiles  int
	MaxConfigBytes  int64
	MaxIncludeDepth int
	MaxDeclarations int
	MaxGlobMatches  int
}

// ErrBudget is returned when a budget stopped a read. The scope has already
// recorded the path and flagged the instance, so a parser can stop cleanly
// without inventing a second report.
var ErrBudget = errors.New("vhosts: budget exhausted")

// ErrNotAttempted is what a parser returned by an engine package that exists
// but is not implemented in this build returns. The platform records one
// `not_attempted` row per existing entry point, so a host that carries an
// unwritten engine is `partial`, never a host without virtual hosts (§6.18's
// absence-of-evidence rule).
var ErrNotAttempted = errors.New("vhosts: parser not implemented in this build")

// Env is the platform's read-only window. One Env is shared by every parser of
// one collect run: it owns the source ledger, so `sources[]` has a single
// writer and two engines cannot publish the same path twice.
type Env struct {
	// Root is the audited tree. Parsers never read outside it.
	Root *fsx.Root
	// Cfg is the `vhosts:` block of keywords.yaml.
	Cfg config.Vhosts
	// Budget is the per-instance read budget.
	Budget Budget

	sources map[string]Source
}

// NewEnv wires an environment. The caller (the collector) has already defaulted
// a zero budget from keywords.yaml, because a zero cap is not "unlimited", it is
// a collector that reads nothing (§1.4).
func NewEnv(root *fsx.Root, cfg config.Vhosts, budget Budget) *Env {
	return &Env{Root: root, Cfg: cfg, Budget: budget, sources: make(map[string]Source)}
}

// Record notes that a path was consulted. Paths are published root-relative
// (§6.22's example), while `origin.path` keeps the absolute spelling a human
// can open. Recording the same path twice keeps the first row: parse order is
// deterministic, so the result is too.
func (e *Env) Record(name, outcome, detail string) {
	e.RecordAs(SourceConfig, name, outcome, detail)
}

// RecordAs is Record with an explicit family, for the artefacts that are not a
// file this collector reads: the unit whose ExecStart holds the activation
// list is the one case, and it belongs to `systemd` rather than to `config`
// (§6.22). It classifies nothing — the instance's outcome is about the
// declarations, and an activation list we are forbidden to read is not a gap in
// them.
func (e *Env) RecordAs(family, name, outcome, detail string) {
	p := RelativePath(name)
	key := family + "\x00" + p
	if _, ok := e.sources[key]; ok {
		return
	}
	e.sources[key] = Source{Source: family, Path: p, Outcome: outcome, Detail: detail}
}

// Sources renders the ledger sorted by (source, path).
func (e *Env) Sources() []Source {
	out := make([]Source, 0, len(e.sources))
	for _, s := range e.sources {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// Scope is one instance's view of the environment. It owns the per-instance
// file count, the issue list the collector turns into a status, and the
// canonical-path index a parser uses to deduplicate symlinked trees.
type Scope struct {
	env  *Env
	inst *Instance

	files int
	// budget is sticky: once a budget cut happened, the instance is partial
	// even if the rest of the parse succeeded.
	budget bool
}

// Instance is one configuration root a parser discovered.
type Instance struct {
	// Engine is the parser's engine id.
	Engine string
	// Name is the instance id, "system" for the host root.
	Name string
	// Layout is the nginx/apache packaging, "" for null.
	Layout string
	// RootDir is the absolute prefix relative includes resolve against.
	RootDir string
	// Main are the entry points that exist, absolute.
	Main []string
	// Disabled are the disabled trees to walk, absolute.
	Disabled []string
	// Outcome is the §6.13 vocabulary for the instance as a whole. The
	// platform fills it from the collected issues; a parser does not write it.
	Outcome string
	// ConfigPaths are the files read, absolute, filled through ReadFile.
	ConfigPaths []string
	// Declarations are the rows the parser produced, in parse order.
	Declarations []VirtualHost
	// Issues are the non-read outcomes, in the order they were found.
	Issues []Issue
	// Providers is traefik's provider table: which declaration sources exist,
	// and which of them this build can read. It is empty for every other
	// engine, and an unobservable provider is what makes a host `partial`
	// rather than a host with no virtual hosts (§6.22).
	Providers []Provider
	// NotAttempted marks an engine whose parser this build does not carry.
	NotAttempted bool
	// Budget marks an instance a cap of ours cut before it finished — a
	// listing truncated by max_glob_matches, a section list stopped by
	// max_declarations. It is the discovery-time half of the signal a scope
	// raises while reading; the collector reports both as budget_exceeded.
	Budget bool
}

// Issue is one gap inside an instance.
type Issue struct {
	Outcome string
	Path    string
	Detail  string
}

// Scope opens an instance's accounting.
func (e *Env) Scope(inst *Instance) *Scope {
	return &Scope{env: e, inst: inst}
}

// RecordUnjudged publishes a row without folding it into the instance's
// outcome. It is for a ladder candidate the parser chose not to read because an
// earlier one answered: the row documents the ladder, and calling it
// `not_attempted` must not read as "no parser for this engine" (§6.22).
func (s *Scope) RecordUnjudged(name, outcome, detail string) {
	s.env.Record(name, outcome, detail)
}

// Annotate appends a sentence to the detail of a row already on the ledger,
// without changing its outcome and without creating a row for a path nobody
// consulted. It is for the findings that belong to a file the parser did read
// ("packaging not identified: relative includes resolved against …").
func (s *Scope) Annotate(name, detail string) {
	p := RelativePath(name)
	key := SourceConfig + "\x00" + p
	prev, ok := s.env.sources[key]
	if !ok {
		return
	}
	if prev.Detail == "" {
		prev.Detail = detail
	} else {
		prev.Detail += "; " + detail
	}
	s.env.sources[key] = prev
}

// Cfg is this collector's `vhosts:` block. A parser needs its own ladder in
// Parse as well as in Discover — caddy's two document shapes are read from two
// different lists, and one of them is a ladder while the other is a set.
func (s *Scope) Cfg() config.Vhosts { return s.env.Cfg }

// Root exposes the audited tree for the few reads a parser does itself
// (directory listings, stats of a certificate path). There is no writer.
func (s *Scope) Root() *fsx.Root { return s.env.Root }

// Budget is this instance's read budget.
func (s *Scope) Budget() Budget { return s.env.Budget }

// Record notes a consulted path on the ledger and, when the outcome is a gap,
// on the instance. A record never overwrites a previous one; a parser that
// rewrites an outcome (a file that read but did not parse) uses Rerecord.
func (s *Scope) Record(name, outcome, detail string) {
	s.env.Record(name, outcome, detail)
	s.classify(name, outcome, detail)
}

// Rerecord replaces the outcome of a path already on the ledger. It exists for
// the two honest rewrites: a file that read fine and then failed to parse, and
// a file that parsed and was later found on an include cycle. A detail that
// names our own cap is never thrown away: the parse error is appended to it, so
// a truncated read keeps saying it was truncated (AGENTS.md rule 8).
func (s *Scope) Rerecord(name, outcome, detail string) {
	p := RelativePath(name)
	key := SourceConfig + "\x00" + p
	if prev, ok := s.env.sources[key]; ok && prev.Outcome == OutcomeUnparsable {
		if detail != "" && !strings.Contains(prev.Detail, detail) {
			if prev.Detail != "" {
				prev.Detail += "; "
			}
			prev.Detail += detail
		}
		s.env.sources[key] = prev
		s.classify(name, prev.Outcome, detail)
		return
	}
	s.env.sources[key] = Source{
		Source: SourceConfig, Path: p, Outcome: outcome, Detail: detail,
	}
	s.classify(name, outcome, detail)
}

func (s *Scope) classify(name, outcome, detail string) {
	switch outcome {
	case OutcomeDenied, OutcomeUnparsable, OutcomeFailed, OutcomeNotAttempted:
		s.inst.Issues = append(s.inst.Issues, Issue{Outcome: outcome, Path: name, Detail: detail})
	case OutcomeRead, OutcomeAbsent:
	}
}

// Report files a gap the ledger cannot express (a parse error, an include
// cycle, a declaration cap). It contributes to the instance outcome exactly
// like a bad source.
func (s *Scope) Report(outcome, detail string) {
	s.inst.Issues = append(s.inst.Issues, Issue{Outcome: outcome, Detail: detail})
}

// BudgetExceeded flags the instance as cut by a budget cap.
func (s *Scope) BudgetExceeded() {
	s.budget = true
}

// BudgetHit reports whether a cap stopped this instance. A parser consults it
// to decide whether a declaration it found outside the include chain can be
// certified as disabled or must be published as unknown.
func (s *Scope) BudgetHit() bool { return s.budget }

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// ReadFile reads one configuration file through the audited root, bounded by
// max_config_bytes, and records its outcome. A truncated read is published
// as `unparsable` with a detail naming *our* cap, and the partial content is
// returned: the caller can still publish the declarations it saw, with the
// instance marked partial (AGENTS.md rule 8).
//
// ErrBudget is returned before reading when max_config_files is spent,
// and the path is recorded as `not_attempted` with the cap named.
func (s *Scope) ReadFile(name string) ([]byte, error) {
	if s.files >= s.env.Budget.MaxConfigFiles {
		s.budget = true
		s.Record(name, OutcomeNotAttempted,
			fmt.Sprintf("not read: max_config_files=%d reached", s.env.Budget.MaxConfigFiles))
		return nil, ErrBudget
	}

	data, truncated, err := s.env.Root.ReadFileLimited(name, s.env.Budget.MaxConfigBytes)
	if err != nil {
		s.recordError(name, err)
		return nil, err
	}
	s.files++
	s.inst.ConfigPaths = append(s.inst.ConfigPaths, name)

	if truncated {
		s.budget = true
		s.Record(name, OutcomeUnparsable,
			fmt.Sprintf("truncated at max_config_bytes=%d bytes (our budget): the tail was not parsed", s.env.Budget.MaxConfigBytes))
		return data, nil
	}
	s.Record(name, OutcomeRead, "")
	return data, nil
}

// recordError maps the runtime's error onto the closed outcome vocabulary.
func (s *Scope) recordError(name string, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.Record(name, OutcomeAbsent, "")
	case errors.Is(err, fs.ErrPermission):
		s.Record(name, OutcomeDenied, "permission denied")
	default:
		s.Record(name, OutcomeFailed, err.Error())
	}
}

// RecordError publishes a failed read a parser did itself (a directory it
// could not list), with the same vocabulary ReadFile uses.
func (s *Scope) RecordError(name string, err error) { s.recordError(name, err) }

// Stat follows symlinks inside the root and never records: it is used for
// facts like "is the certificate's key file present", whose answer is the
// field, not a source row.
func (s *Scope) Stat(name string) (fs.FileInfo, error) { return s.env.Root.Stat(name) }

// ReadDir lists a directory inside the root. It is not recorded: parsers
// record the files they read, not every listing they performed.
func (s *Scope) ReadDir(name string) ([]fs.DirEntry, error) { return s.env.Root.ReadDir(name) }

// RealPath returns the canonical in-root absolute path of name, through the
// same chroot-style resolver as every other read. It is what deduplicates
// `sites-enabled/app` against the `sites-available/app` it points to, and it is
// fsx's resolver rather than a second copy of it: a path computed here is
// symlink-free inside the tree, and no host path is ever produced.
func (s *Scope) RealPath(name string) (string, error) {
	return s.env.Root.Canonical(name)
}

// Glob expands one include pattern inside the instance's prefix. It supports
// the shell-style globs every web server uses in an include (no `**`), caps
// the match count at max_glob_matches, and returns only regular files. On a
// cap it returns the matches it kept plus ErrBudget, after flagging the
// instance: a parser may still publish what it saw.
func (s *Scope) Glob(pattern string) ([]string, error) {
	if !hasGlobMeta(pattern) {
		return []string{pattern}, nil
	}
	dir, base := path.Split(pattern)
	if dir == "" {
		dir = "/"
	}
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "/"
	}

	entries, err := s.env.Root.ReadDir(dir)
	if err != nil {
		s.recordError(dir, err)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
			// The include expanded to nothing. Both causes are already on the
			// ledger; only a permission is a gap, and it is an issue there.
			return nil, nil
		default:
			return nil, err
		}
	}

	var out []string
	for _, de := range entries {
		ok, merr := path.Match(base, de.Name())
		if merr != nil {
			return nil, merr
		}
		if !ok {
			continue
		}
		full := path.Join(dir, de.Name())
		if de.IsDir() {
			continue
		}
		if de.Type()&fs.ModeSymlink != 0 {
			// A symlink is an include candidate (sites-enabled/*); resolve it
			// to decide whether it is a file. A broken link is not.
			info, err := s.env.Root.Stat(full)
			if err != nil || info.IsDir() {
				s.recordError(full, err)
				continue
			}
		}
		out = append(out, full)
	}
	sort.Strings(out)

	if len(out) > s.env.Budget.MaxGlobMatches {
		s.budget = true
		s.Report(OutcomeFailed,
			fmt.Sprintf("include pattern %q matched %d files; only max_glob_matches=%d were read",
				pattern, len(out), s.env.Budget.MaxGlobMatches))
		return out[:s.env.Budget.MaxGlobMatches], ErrBudget
	}
	return out, nil
}

// RelativePath renders a path the way every path of this collector's data is
// spelled: root-relative and slash-separated, with no leading slash
// (`sources[].path`, `config_paths[]`, `origin.path`, `origin.realpath`). They
// are paths inside the audited tree; §6.8's convention, and the reason a
// consumer cannot mistake one for a host path (§6.22).
func RelativePath(name string) string {
	clean := path.Clean(name)
	if clean == "/" || clean == "." {
		return ""
	}
	return strings.TrimPrefix(clean, "/")
}

// SimpleDiscover is the discovery shared by engines whose ladder is "entry
// points plus an optional disabled tree" (everything except traefik's provider
// table and caddy's two document shapes). It records the entry points that are
// absent and returns one instance when at least one exists. The instance's
// DirAnswers is the evidence half of a stat refusal (SPECS.md §6.13's
// vocabulary, §7's caddy row).
//
// A stat of p fails with EACCES when an *ancestor* denies traversal, so the
// refusal says nothing about p itself: on a stock host
// /root/.config/caddy/autosave.json is unreachable because /root is 0700, and
// caddy may or may not be installed. So the question is not "does p exist" but
// "did we see the engine here at all" — and the only evidence a traversal
// refusal can carry is a directory we *could* see and that belongs to the
// engine: /var/lib/caddy proves caddy's state tree exists, /root proves
// nothing about it.
//
// The chain is walked to the top because the engine's directory is not always
// the immediate parent: /etc/haproxy/haproxy.cfg.d/x denies us on its own
// mode while /etc/haproxy answers, and an Apache packaging is called
// /etc/apache2 — hence the prefix match rather than equality.
//
// What it decides is only whether a refusal may vote on existence: the row
// keeps `denied` either way (we *were* refused, which is what sources[] is
// for). Engines call it before they build an instance from a refusal.
func (env *Env) DirAnswers(engine, p string) bool {
	for dir := path.Dir(p); dir != "/" && dir != "."; dir = path.Dir(dir) {
		if _, err := env.Root.Stat(dir); err == nil {
			return strings.HasPrefix(path.Base(dir), engine)
		}
	}
	return false
}

// prefix is the directory of the first entry point, which is what every
// engine's relative include anchors to.
func SimpleDiscover(env *Env, engine, name string, main, disabled []string) []*Instance {
	var found, refused []string
	var issues []Issue
	for _, p := range main {
		if _, err := env.Root.Stat(p); err == nil {
			found = append(found, p)
			continue
		} else {
			out, detail := OutcomeAbsent, ""
			switch {
			case errors.Is(err, fs.ErrPermission):
				out, detail = OutcomeDenied, "permission denied"
			case !errors.Is(err, fs.ErrNotExist):
				out, detail = OutcomeFailed, err.Error()
			}
			// "Refused" proves the engine is here only when we reached its own
			// directory first (see DirAnswers). A refusal that proves nothing
			// still lands in sources[] with its reason, and still does not
			// vote: the old code built an instance from every non-absent stat,
			// which made a non-root audit of a host with no such engine report
			// `partial` for a home directory it could not enter.
			if out == OutcomeDenied && !env.DirAnswers(engine, p) {
				env.Record(p, out, detail+"; "+path.Dir(p)+" could not be stat'ed either, "+
					"so this path says nothing about whether the engine is installed")
				continue
			}
			env.Record(p, out, detail)
			if out != OutcomeAbsent {
				refused = append(refused, p)
				issues = append(issues, Issue{Outcome: out, Path: p, Detail: detail})
			}
		}
	}
	if len(found) == 0 && len(refused) == 0 {
		return nil
	}

	inst := &Instance{Engine: engine, Name: name, Disabled: disabled, Issues: issues}
	switch {
	case len(found) > 0:
		inst.RootDir = path.Dir(found[0])
		inst.Main = found[:1]
		for _, extra := range found[1:] {
			// Two packagings on one host is rare, and one instance reads one
			// entry point. The second is a gap, not silence.
			env.Record(extra, OutcomeNotAttempted,
				"second entry point of the same instance; only "+found[0]+" is parsed")
			inst.Issues = append(inst.Issues, Issue{Outcome: OutcomeNotAttempted, Path: extra})
		}
	default:
		// The entry point was refused *after* its own directory answered, so
		// the engine is present and this collector cannot see it (§7). A stat
		// that failed for another reason lands here too: it is a gap, not
		// "no web server". A refusal that could not even confirm the
		// directory never gets here.
		inst.RootDir = path.Dir(refused[0])
		inst.Main = refused[:1]
	}
	return []*Instance{inst}
}

// FinalOutcome folds the instance issues into the closed vocabulary, with a
// fixed precedence so two runs agree on the reason.
func (s *Scope) FinalOutcome() string {
	if s.inst.NotAttempted {
		return OutcomeNotAttempted
	}
	out := OutcomeRead
	rank := func(o string) int {
		switch o {
		case OutcomeRead:
			return 0
		case OutcomeAbsent:
			return 1
		case OutcomeNotAttempted:
			return 2
		case OutcomeUnparsable:
			return 3
		case OutcomeDenied:
			return 4
		case OutcomeFailed:
			return 5
		}
		return 6
	}
	for _, i := range s.inst.Issues {
		if rank(i.Outcome) > rank(out) {
			out = i.Outcome
		}
	}
	// A budget is a cause only when nothing more precise happened: a truncated
	// file is already `unparsable`, and blaming the budget instead would lose
	// the distinction between "we read too little" and "we could not read".
	if s.budget && out == OutcomeRead {
		out = OutcomeFailed
	}
	return out
}
