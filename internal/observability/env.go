package observability

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/fsx"
)

// Budget bounds one instance. Every field is positive: the config validates it,
// and NewEnv refuses a zero because a zero cap is not "unlimited", it is a
// collector that reads nothing (§1.4).
type Budget struct {
	// MaxConfigFiles bounds the files one instance reads.
	MaxConfigFiles int
	// MaxConfigBytes bounds one file's read (ReadFileLimited).
	MaxConfigBytes int64
	// MaxIncludeDepth bounds the include chain one engine follows (a `conf.d`
	// glob, a `pipelines.yml` path, a `.d` directory).
	MaxIncludeDepth int
	// MaxDeclarations bounds the rows one instance publishes.
	MaxDeclarations int
	// MaxGlobEntries bounds the matches one declared glob publishes.
	MaxGlobEntries int
	// MaxGlobFiles bounds the files one expansion examines, which is a
	// different question from how many it publishes: a `/var/log/**/*.log`
	// pattern examines every file under /var/log, most of which do not match.
	MaxGlobFiles int
	// MaxGlobDepth bounds how deep an expansion walks below its static prefix.
	MaxGlobDepth int
	// MaxStatPaths bounds the Stats a run performs to answer
	// `inputs[].exists`. Exhausting it is our limit and is reported as such.
	MaxStatPaths int
}

// ErrBudget is returned when a budget stopped a read. The scope has already
// recorded the path and flagged the instance, so a parser can stop cleanly
// without inventing a second report.
var ErrBudget = errors.New("observability: budget exhausted")

// ErrNotAttempted is what an engine package that exists but is not implemented
// in this build returns. The platform records one `not_attempted` row per
// existing entry point, so a host that carries an unwritten engine is
// `partial`, never a host without observability agents (§6.18's
// absence-of-evidence rule).
var ErrNotAttempted = errors.New("observability: parser not implemented in this build")

// Env is the platform's read-only window. One Env is shared by every parser of
// one collect run: it owns the source ledger, so `sources[]` has a single writer
// and two engines cannot publish the same path twice.
type Env struct {
	// Root is the audited tree. Parsers never read outside it.
	Root *fsx.Root
	// Cfg is the `observability:` block of keywords.yaml.
	Cfg config.Observability
	// Budget is the per-instance read budget.
	Budget Budget

	sources map[string]Source
}

// NewEnv wires an environment. The caller (the collector) has already defaulted
// a zero budget from keywords.yaml, because a zero cap is not "unlimited", it is
// a collector that reads nothing (§1.4).
func NewEnv(root *fsx.Root, cfg config.Observability, budget Budget) *Env {
	return &Env{Root: root, Cfg: cfg, Budget: budget, sources: make(map[string]Source)}
}

// Record notes that a path was consulted. Paths are published root-relative,
// while `origin.path` in a declaration keeps the absolute spelling a parser
// read. Recording the same path twice keeps the first row: parse order is
// deterministic, so the result is too.
func (e *Env) Record(name, outcome, detail string) {
	e.RecordAs(SourceConfig, name, outcome, detail)
}

// RecordUnjudged publishes a row without folding it into an instance's outcome.
// It is for a ladder candidate a parser chose not to read because an earlier one
// answered, and — here — for an evidence binary, whose presence is a fact about
// the host but not a declaration: calling it `read` would put a binary in the
// list of configuration files this instance was read from.
func (e *Env) RecordUnjudged(name, outcome, detail string) {
	e.Record(name, outcome, detail)
}

// RecordAs is Record with an explicit family, for the artefacts that are not a
// file this collector reads: the unit whose ExecStart holds the activation list
// belongs to `systemd`, and an `EnvironmentFile` whose variable *names* are
// published belongs to `environment` (§6.30).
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
// file count, the Stat count, the issue list the collector turns into a status,
// and the id allocator that makes `route[].to` resolvable.
type Scope struct {
	env  *Env
	inst *Instance

	files  int
	stats  int
	budget bool

	// ids is the per-instance allocator: an id published once is never
	// published again, and a second declaration with the same name gets a
	// stable suffix instead of shadowing the first.
	ids       map[string]bool
	unnamed   map[string]int
	allocated int
}

// Instance is one configuration root a parser discovered.
type Instance struct {
	// Engine is the parser's engine id.
	Engine string
	// Name is the instance id, "system" for the host root.
	Name string
	// Layout is the packaging, "" for null.
	Layout string
	// RootDir is the absolute prefix a relative include resolves against.
	RootDir string
	// Main are the entry points that exist, absolute, in ladder order.
	Main []string
	// Dirs are the configuration directories that exist, absolute.
	Dirs []string
	// Outcome is the §6.13 vocabulary for the instance as a whole. The
	// platform fills it; a parser does not write it.
	Outcome string
	// ConfigPaths are the files read, absolute, filled through ReadFile.
	ConfigPaths []string
	// Inputs, Filters and Outputs are the rows the parser produced.
	Inputs  []Input
	Filters []Filter
	Outputs []Output
	// Endpoints are the agent's declared control surfaces.
	Endpoints []Endpoint
	// Overrides are the keys whose effective value came from elsewhere.
	Overrides []Override
	// Evidence proves the agent is installed when no declaration answered.
	Evidence []Evidence
	// ManagedBy is local|fleet|unknown; "" is published as unknown.
	ManagedBy string
	// InForce is the tri-state activation answer.
	InForce *bool
	// Issues are the non-read outcomes, in the order they were found.
	Issues []Issue
	// NotAttempted marks an engine whose parser this build does not carry.
	NotAttempted bool
	// Budget marks an instance a cap of ours cut before it finished.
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
	return &Scope{
		env:     e,
		inst:    inst,
		ids:     map[string]bool{},
		unnamed: map[string]int{},
	}
}

// Cfg is this collector's `observability:` block.
func (s *Scope) Cfg() config.Observability { return s.env.Cfg }

// Root exposes the audited tree for the few reads a parser does itself
// (directory listings, a Stat on an evidence path). There is no writer.
func (s *Scope) Root() *fsx.Root { return s.env.Root }

// Budget is this instance's read budget.
func (s *Scope) Budget() Budget { return s.env.Budget }

// Record notes a consulted path on the ledger and, when the outcome is a gap,
// on the instance.
func (s *Scope) Record(name, outcome, detail string) {
	s.env.Record(name, outcome, detail)
	s.classify(name, outcome, detail)
}

// RecordAs is Record with an explicit family.
func (s *Scope) RecordAs(family, name, outcome, detail string) {
	s.env.RecordAs(family, name, outcome, detail)
	s.classify(name, outcome, detail)
}

// RecordUnjudged publishes a row without folding it into the instance's
// outcome. It is for a ladder candidate a parser chose not to read because an
// earlier one answered: the row documents the ladder, and calling it
// `not_attempted` must not read as "no parser for this engine".
func (s *Scope) RecordUnjudged(name, outcome, detail string) {
	s.env.Record(name, outcome, detail)
}

// Annotate appends a sentence to the detail of a row already on the ledger,
// without changing its outcome and without creating a row for a path nobody
// consulted.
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

// Rerecord replaces the outcome of a path already on the ledger. It exists for
// the two honest rewrites: a file that read fine and then failed to parse, and
// a file that parsed and was later found on an include cycle. A detail that
// names our own cap is never thrown away (AGENTS.md rule 8).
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
	s.env.sources[key] = Source{Source: SourceConfig, Path: p, Outcome: outcome, Detail: detail}
	s.classify(name, outcome, detail)
}

func (s *Scope) classify(name, outcome, detail string) {
	switch outcome {
	case OutcomeDenied, OutcomeUnparsable, OutcomeFailed, OutcomeNotAttempted:
		s.inst.Issues = append(s.inst.Issues, Issue{Outcome: outcome, Path: name, Detail: detail})
	case OutcomeRead, OutcomeAbsent:
	}
}

// Report files a gap the ledger cannot express (a parse error, a cycle, a
// declaration cap). It contributes to the instance outcome exactly like a bad
// source.
func (s *Scope) Report(outcome, detail string) {
	s.inst.Issues = append(s.inst.Issues, Issue{Outcome: outcome, Detail: detail})
}

// BudgetExceeded flags the instance as cut by a budget cap.
func (s *Scope) BudgetExceeded() { s.budget = true }

// BudgetHit reports whether a cap stopped this instance.
func (s *Scope) BudgetHit() bool { return s.budget }

// ReadFile reads one configuration file through the audited root, bounded by
// max_config_bytes, and records its outcome. A truncated read is published as
// `unparsable` with a detail naming *our* cap, and the partial content is
// returned so the caller can publish what it saw with the instance marked
// partial (AGENTS.md rule 8).
func (s *Scope) ReadFile(name string) ([]byte, error) {
	if s.files >= s.env.Budget.MaxConfigFiles {
		s.budget = true
		s.Record(name, OutcomeNotAttempted,
			fmt.Sprintf("not read: max_config_files=%d reached", s.env.Budget.MaxConfigFiles))
		return nil, ErrBudget
	}

	data, truncated, err := s.env.Root.ReadFileLimited(name, s.env.Budget.MaxConfigBytes)
	if err != nil {
		s.RecordError(name, err)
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

// Declare counts one published declaration, and refuses past max_declarations.
// A parser calls it once per row it is about to append: a cap that only shows up
// after the fact would publish a truncated list as a complete one.
func (s *Scope) Declare() bool {
	if s.allocated >= s.env.Budget.MaxDeclarations {
		s.budget = true
		return false
	}
	s.allocated++
	return true
}

// DeclarationsExhausted reports that the cap stopped the instance, with the
// detail a caller can hand to Report without repeating the number.
func (s *Scope) DeclarationsExhausted(what string) {
	s.Report(OutcomeFailed, fmt.Sprintf(
		"%s: max_declarations=%d reached, the rest was not published (our budget)",
		what, s.env.Budget.MaxDeclarations))
}

// RecordError maps the runtime's error onto the closed outcome vocabulary.
func (s *Scope) RecordError(name string, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.Record(name, OutcomeAbsent, "")
	case errors.Is(err, fs.ErrPermission):
		s.Record(name, OutcomeDenied, "permission denied")
	default:
		s.Record(name, OutcomeFailed, err.Error())
	}
}

// Stat follows symlinks inside the root and never records: it is used for facts
// whose answer is a field, not a source row.
func (s *Scope) Stat(name string) (fs.FileInfo, error) { return s.env.Root.Stat(name) }

// ReadDir lists a directory inside the root. It is not recorded: parsers record
// the files they read, not every listing they performed.
func (s *Scope) ReadDir(name string) ([]fs.DirEntry, error) { return s.env.Root.ReadDir(name) }

// RealPath returns the canonical in-root absolute path of name, through the
// same chroot-style resolver as every other read.
func (s *Scope) RealPath(name string) (string, error) { return s.env.Root.Canonical(name) }

// Exists answers `inputs[].exists` with a Stat and never a read. It returns nil
// when max_stat_paths is spent: the budget is ours, and a `false` there would
// blame the host for a limit we imposed (AGENTS.md rule 8).
func (s *Scope) Exists(name string) *bool {
	if s.stats >= s.env.Budget.MaxStatPaths {
		s.budget = true
		return nil
	}
	s.stats++
	_, err := s.env.Root.Stat(name)
	if err == nil {
		return Ptr(true)
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		// A refusal is not an existence claim, but the field asks whether the
		// path resolves for us, and it does not. The detail that it was a
		// refusal belongs to sources[], which the caller has already read.
		return Ptr(false)
	}
	return nil
}

// Include expands one include pattern inside the attended tree. It supports the
// shell-style globs agent files use in an include (no `**`), caps the match
// count at max_glob_entries, and returns only regular files.
func (s *Scope) Include(pattern string) ([]string, error) {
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
		s.RecordError(dir, err)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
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
			info, err := s.env.Root.Stat(full)
			if err != nil || info.IsDir() {
				s.RecordError(full, err)
				continue
			}
		}
		out = append(out, full)
	}
	sort.Strings(out)

	if len(out) > s.env.Budget.MaxGlobEntries {
		s.budget = true
		s.Report(OutcomeFailed, fmt.Sprintf(
			"include pattern %q matched %d files; only max_glob_entries=%d were read",
			pattern, len(out), s.env.Budget.MaxGlobEntries))
		return out[:s.env.Budget.MaxGlobEntries], ErrBudget
	}
	return out, nil
}

// Expand answers `inputs[].matches`: the bounded expansion of a declared
// pattern. It is the one place this collector walks anything, and every cap is
// visible in the result: `truncated` says a limit of ours stopped it, and
// `outcome` says whether the prefix could be listed at all.
func (s *Scope) Expand(pattern string) Matches {
	empty := Matches{Outcome: OutcomeNotAttempted, Paths: []string{}}
	if !path.IsAbs(pattern) || !hasGlobMeta(pattern) {
		return empty
	}

	segs := splitSegments(pattern)
	first := -1
	for i, seg := range segs {
		if hasGlobMeta(seg) {
			first = i
			break
		}
	}
	if first < 0 {
		return empty
	}
	prefix := "/"
	if first > 0 {
		prefix = "/" + strings.Join(segs[:first], "/")
	}
	rest := segs[first:]

	if len(rest) > s.env.Budget.MaxGlobDepth {
		return Matches{
			Outcome:   OutcomeNotAttempted,
			Paths:     []string{},
			Truncated: true,
		}
	}

	depth := len(rest)
	for _, seg := range rest {
		if seg == "**" {
			depth = s.env.Budget.MaxGlobDepth
			break
		}
	}

	var kept []string
	walked := 0
	stats, err := fsx.Walk(s.env.Root, prefix, fsx.WalkOptions{
		MaxDepth: depth,
		// The candidate cap is separate from the published cap: a pattern
		// under a busy directory examines many files and matches few.
		MaxFiles: s.env.Budget.MaxGlobFiles,
	}, func(name string, _ fs.DirEntry) {
		walked++
		rel := strings.TrimPrefix(strings.TrimPrefix(name, prefix), "/")
		if !matchSegments(rest, splitSegments(rel)) {
			return
		}
		if len(kept) < s.env.Budget.MaxGlobEntries {
			kept = append(kept, RelativePath(name))
		}
	})
	if err != nil {
		out := Matches{Outcome: OutcomeFailed, Paths: []string{}}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// The static prefix does not exist: the pattern matches nothing,
			// which is a definite answer about the host.
			out.Outcome = OutcomeRead
			out.Count = Ptr(0)
		case errors.Is(err, fs.ErrPermission):
			out.Outcome = OutcomeDenied
		}
		return out
	}

	sort.Strings(kept)
	out := Matches{
		Outcome:   OutcomeRead,
		Paths:     kept,
		Count:     Ptr(len(kept)),
		Truncated: stats.Truncated,
	}
	if stats.Truncated || len(kept) >= s.env.Budget.MaxGlobEntries && walked > len(kept) {
		out.Truncated = true
	}
	if out.Truncated {
		// A truncated count is a lower bound, and the field says so through
		// `truncated`; the budget flag makes the collector report partial.
		s.budget = true
	}
	return out
}

// matchSegments matches a pattern's segments against a candidate's, with `**`
// standing for zero or more segments. path.Match handles one segment and
// crosses no separator, which is why the recursion is here and not in it.
func matchSegments(pattern, candidate []string) bool {
	if len(pattern) == 0 {
		return len(candidate) == 0
	}
	if pattern[0] == "**" {
		for i := 0; i <= len(candidate); i++ {
			if matchSegments(pattern[1:], candidate[i:]) {
				return true
			}
		}
		return false
	}
	if len(candidate) == 0 {
		return false
	}
	if ok, err := path.Match(pattern[0], candidate[0]); err != nil || !ok {
		return false
	}
	return matchSegments(pattern[1:], candidate[1:])
}

func splitSegments(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// InputID allocates the id of one input declaration. `name` is the engine's own
// name for it, or "" when the grammar has none: an unnamed declaration gets
// `input-<n>`, which is stable because parse order is deterministic. A name
// used twice gets `#2`, `#3`, … rather than shadowing the first.
func (s *Scope) InputID(name string) string { return s.alloc("input", name) }

// FilterID allocates the id of one filter declaration.
func (s *Scope) FilterID(name string) string { return s.alloc("filter", name) }

// OutputID allocates the id of one output declaration.
func (s *Scope) OutputID(name string) string { return s.alloc("output", name) }

func (s *Scope) alloc(kind, name string) string {
	base := s.inst.Engine + ":" + s.inst.Name + ":" + kind + ":"
	slug := slugify(name)
	if slug == "" {
		s.unnamed[kind]++
		slug = kind + "-" + strconv.Itoa(s.unnamed[kind])
	}
	id := base + slug
	for n := 2; s.ids[id]; n++ {
		id = base + slug + "#" + strconv.Itoa(n)
	}
	s.ids[id] = true
	return id
}

// slugify keeps an id readable and JSON-safe. The name is the engine's own, so
// it is not lowercased: an operator matches what the file says.
func slugify(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// RelativePath renders a path the way every path of this collector's data is
// spelled: root-relative, slash-separated, no leading slash. They are paths
// inside the audited tree, so a consumer cannot mistake one for a host path.
func RelativePath(name string) string {
	clean := path.Clean(name)
	if clean == "/" || clean == "." {
		return ""
	}
	return strings.TrimPrefix(clean, "/")
}

// DirAnswers reports whether a refused path's own engine directory answered,
// which is the only evidence a traversal refusal can carry: a stat of
// /root/.config/x fails with EACCES because /root is 0700, and that says
// nothing about x. The chain is walked to the top because the engine's directory
// is not always the immediate parent.
func (env *Env) DirAnswers(engine, p string) bool {
	for dir := path.Dir(p); dir != "/" && dir != "."; dir = path.Dir(dir) {
		if _, err := env.Root.Stat(dir); err == nil {
			return strings.HasPrefix(path.Base(dir), engine)
		}
	}
	return false
}

// SimpleDiscover is the discovery shared by every engine: entry points, the
// directories it also loads, and the binaries that prove it is installed.
//
// An instance is created when any entry point or any directory exists. When
// neither does, the binaries decide: an agent published with `outcome: absent`
// and evidence is a finding — something is installed and its configuration is in
// an argv this collector may not read — never an omission.
func SimpleDiscover(env *Env, engine, name, layout string, main, dirs, evidence []string) []*Instance {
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

	var foundDirs []string
	for _, d := range dirs {
		if info, err := env.Root.Stat(d); err == nil && info.IsDir() {
			foundDirs = append(foundDirs, d)
			// A directory is enumerated, not read: `read` is the outcome of a
			// file whose bytes were parsed, and a consumer that treats this row
			// as one would look for declarations in a listing. The outcome stays
			// `read` because the vocabulary has no better word and the directory
			// *was* consulted; the detail is what stops it being mistaken for a
			// file.
			env.Record(d, OutcomeRead, "a configuration directory: listed for its files, not parsed itself")
			continue
		} else if err != nil {
			out, detail := OutcomeAbsent, ""
			switch {
			case errors.Is(err, fs.ErrPermission):
				out, detail = OutcomeDenied, "permission denied"
			case !errors.Is(err, fs.ErrNotExist):
				out, detail = OutcomeFailed, err.Error()
			}
			env.Record(d, out, detail)
			if out != OutcomeAbsent {
				issues = append(issues, Issue{Outcome: out, Path: d, Detail: detail})
			}
		}
	}

	if len(found) == 0 && len(foundDirs) == 0 && len(refused) == 0 {
		var ev []Evidence
		for _, b := range evidence {
			if _, err := env.Root.Stat(b); err == nil {
				ev = append(ev, Evidence{Kind: "binary", Path: RelativePath(b)})
				env.RecordUnjudged(b, OutcomeRead, "binary present; no configuration ladder path answered")
			} else {
				env.RecordUnjudged(b, OutcomeAbsent, "")
			}
		}
		if len(ev) == 0 {
			return nil
		}
		sort.Slice(ev, func(i, j int) bool { return ev[i].Path < ev[j].Path })
		return []*Instance{{Engine: engine, Name: name, Layout: layout, Evidence: ev}}
	}

	inst := &Instance{
		Engine:   engine,
		Name:     name,
		Layout:   layout,
		Main:     found,
		Dirs:     foundDirs,
		Issues:   issues,
		Evidence: nil,
	}
	switch {
	case len(found) > 0:
		inst.RootDir = path.Dir(found[0])
	case len(foundDirs) > 0:
		inst.RootDir = foundDirs[0]
	default:
		// The entry point was refused after its own directory answered, so the
		// engine is present and this collector cannot see it (§7). A stat that
		// failed for another reason lands here too: it is a gap, not "no agent".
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
	// An instance with no entry point that answered read nothing: `read` would
	// claim otherwise.
	if len(s.inst.Main) == 0 && len(s.inst.Dirs) == 0 && len(s.inst.Evidence) > 0 {
		return OutcomeAbsent
	}
	if s.budget && out == OutcomeRead {
		out = OutcomeFailed
	}
	return out
}
