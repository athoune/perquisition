// Package pam reports the login declaration of a host (SPECS.md §6.23): the
// /etc/pam.d stacks, a legacy /etc/pam.conf, and the module policy files their
// modules read at authentication time.
//
// Two of §6.23's refusals shape the code:
//
//   - Nothing is expanded. include and substack are published as edges with
//     their target's outcome, never spliced: type-filtered inclusion and a
//     substack's jump semantics are where a wrong answer costs a login, and the
//     local phase resolves them once, with tests.
//   - Tokens are published verbatim. Module names, control keywords and
//     arguments are what the file says; which action a bracketed control maps
//     to, and whether a module is installed, are judgments this probe does not
//     make.
package pam

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "pam",
		Summary:     "Login declaration: /etc/pam.d stacks, legacy /etc/pam.conf and the module policies read at authentication",
		RuntimeOnly: false,
		Privileged:  false,
		Priority:    50,
	}
}

// pamDir is one rung of the ladder of §6.23. The tier is the published label,
// and the three strings sort alphabetically in precedence order, so a shadowed
// vendor file is the row right after the one that shadows it.
type pamDir struct {
	tier string
	path string
}

// The three directories Linux-PAM consults, in precedence order (pam.conf(5)):
// a file in /etc/pam.d overrides the same name in /usr/lib/pam.d, which
// overrides /usr/share/pam/pam.d. These paths are a property of the PAM
// implementation, not of the distribution, so they are constants here rather
// than a keyword file entry — the §6.20 precedent, not the §6.22 one.
var pamDirs = []pamDir{
	{tier: "etc", path: "/etc/pam.d"},
	{tier: "lib", path: "/usr/lib/pam.d"},
	{tier: "share", path: "/usr/share/pam/pam.d"},
}

// legacyPath is read for its own sake: Linux-PAM ignores it as soon as
// /etc/pam.d exists, and an administrator who edited it changed nothing.
const legacyPath = "/etc/pam.conf"

// Budgets (SPECS.md §6.23). A real host has 30 to 100 service files and no
// single one above a few KiB; the caps exist so a crafted tree cannot make the
// probe unbounded, and every cut names itself in a note (AGENTS.md rule 8).
const (
	maxFilesPerDir  = 256
	maxFileBytes    = 64 << 10
	maxEntries      = 2048
	maxPolicyBytes  = 256 << 10
	maxSecureTTY    = 512
	maxUnparsed     = 16
	maxUnparsedText = 80
)

// The closed outcome vocabulary of §6.23: §6.13's four, plus `present` for a
// source that was only stat'ed. A file whose content we parsed is `read`; an
// include edge whose target we did not publish as a row is `present` when a
// stat finds it.
const (
	outcomeRead    = "read"
	outcomePresent = "present"
	outcomeAbsent  = "absent"
	outcomeDenied  = "denied"
	outcomeFailed  = "failed"
)

// data is the collector's answer. Every list is non-nil; `files[]` and `dirs[]`
// are sorted, `entries[]` and `args[]` are in file order (§6.23's stated
// exception to AGENTS.md rule 5: sorting a PAM stack destroys the fact it
// carries).
type data struct {
	Dirs     []dirRow  `json:"dirs"`
	Files    []fileRow `json:"files"`
	Legacy   legacy    `json:"legacy"`
	Policies policies  `json:"policies"`
}

// dirRow is one consulted directory. Its outcome is how "no PAM here" and "PAM
// here, enumerating nothing" stay different answers.
type dirRow struct {
	Path      string `json:"path"`
	Outcome   string `json:"outcome"`
	Files     int    `json:"files"`
	Truncated bool   `json:"truncated"`
}

// fileRow is one service file. Service is the file name, which is the service
// name PAM looks for; Tier carries the directory's precedence label.
type fileRow struct {
	Service   string  `json:"service"`
	Tier      string  `json:"tier"`
	Path      string  `json:"path"`
	Outcome   string  `json:"outcome"`
	Truncated bool    `json:"truncated"`
	Entries   []entry `json:"entries"`
}

// entry is one rule, published as the four tokens the grammar defines. Type is
// nil on an `@include` row, whose Debian spelling carries no type field.
type entry struct {
	// Service is set on /etc/pam.conf rows only: that file carries the service
	// name as its first field, where pam.d carries it in the file name.
	Service      string            `json:"service,omitempty"`
	Line         int               `json:"line"`
	Type         *string           `json:"type"`
	Control      string            `json:"control"`
	ControlFlags map[string]string `json:"control_flags"`
	Module       string            `json:"module"`
	Args         []string          `json:"args"`
	// IncludeOutcome is the state of the edge's target, not an expansion of
	// it: `read` when the target is one of the files we published, `present`
	// when a stat found it, `absent` when it is not there.
	IncludeOutcome string `json:"include_outcome,omitempty"`
}

// legacy is the /etc/pam.conf surface. It is always present in the answer, so a
// consumer never has to special-case a missing block.
type legacy struct {
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	// Ignored is true when /etc/pam.d exists, which is when Linux-PAM stops
	// reading this file at all.
	Ignored bool    `json:"ignored"`
	Entries []entry `json:"entries"`
}

// run is one collection: the collector itself stays stateless.
type run struct {
	ctx *engine.Context

	dirs     []dirRow
	files    []fileRow
	legacy   legacy
	policies policies

	// rows maps the root-relative path of every published service file onto
	// its outcome, which is what an include edge is resolved against.
	rows map[string]string

	gaps  []gap
	notes []string

	badLines int
	firstBad string // "path:line", root-relative
	skipped  int    // names a pam.d listing ignores (dotfiles, backups, subdirectories)
}

// gap is a source that should have answered and did not. The first gap carries
// the status and its code; the rest ride as notes.
type gap struct {
	code engine.Code
	msg  string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	r := &run{
		ctx:    ctx,
		rows:   make(map[string]string, 64),
		legacy: legacy{Path: rel(legacyPath), Entries: []entry{}},
	}

	for _, d := range pamDirs {
		r.readDir(d)
	}
	r.readLegacy()

	if !r.foundPAM() {
		return engine.Skippedf(engine.CodeNotFound,
			"no PAM configuration on this host (checked %s)", strings.Join(checked(), ", "))
	}

	// A second pass, because an edge can point at a file read later: the target
	// then publishes the outcome of the row that read it.
	r.resolveIncludes()
	r.readPolicies()

	return r.finish()
}

// foundPAM reports whether any surface the spec calls PAM configuration exists.
// `/etc/security/*.conf` does not count: those files can outlive a PAM that was
// removed, and §6.23 decides this from the stacks and pam.conf only.
func (r *run) foundPAM() bool {
	for _, d := range r.dirs {
		if d.Outcome != outcomeAbsent {
			return true
		}
	}
	return r.legacy.Outcome != outcomeAbsent
}

// readDir enumerates one rung and reads every service file in it. What PAM
// itself skips is skipped and counted: a name starting with "." or ending in
// "~" is an editor's leftover, and a directory is not a service.
func (r *run) readDir(d pamDir) {
	row := dirRow{Path: rel(d.path), Outcome: outcomeRead}
	entries, err := r.ctx.Root.ReadDir(d.path)
	if err != nil {
		row.Outcome = outcomeOf(err)
		r.dirs = append(r.dirs, row)
		if row.Outcome != outcomeAbsent {
			r.gapf(gapCode(row.Outcome), "%s could not be read: no service file in it was inventoried", row.Path)
		}
		return
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") {
			r.skipped++
			continue
		}
		names = append(names, name)
	}
	if len(names) > maxFilesPerDir {
		row.Truncated = true
		r.gapf(engine.CodeBudget,
			"%s holds more than %d files: only the first %d, sorted by name, were inventoried — our cap, not the host's",
			row.Path, maxFilesPerDir, maxFilesPerDir)
		names = names[:maxFilesPerDir]
	}

	for _, name := range names {
		r.readStackFile(d, name)
	}
	row.Files = len(names)
	r.dirs = append(r.dirs, row)
}

// readStackFile reads and parses one service file. A file PAM would refuse is a
// row with an outcome, never a silent omission.
func (r *run) readStackFile(d pamDir, name string) {
	p := path.Join(d.path, name)
	fr := fileRow{Service: name, Tier: d.tier, Path: rel(p), Entries: []entry{}}

	b, truncated, err := r.ctx.Root.ReadFileLimited(p, maxFileBytes)
	if err != nil {
		fr.Outcome = outcomeOf(err)
		r.rows[fr.Path] = fr.Outcome
		r.files = append(r.files, fr)
		if fr.Outcome != outcomeAbsent {
			r.gapf(gapCode(fr.Outcome), "%s could not be read: its stack was not inventoried", fr.Path)
		}
		return
	}

	fr.Outcome = outcomeRead
	fr.Truncated = truncated
	if truncated {
		r.gapf(engine.CodeBudget,
			"%s is larger than our %d-byte read budget: the rules beyond it were not inventoried",
			fr.Path, maxFileBytes)
	}

	entries, bad, firstBad := parseStack(string(b), truncated)
	if bad > 0 {
		r.badLines += bad
		if r.firstBad == "" {
			r.firstBad = fmt.Sprintf("%s:%d", fr.Path, firstBad)
		}
	}
	if len(entries) > maxEntries {
		r.gapf(engine.CodeBudget,
			"%s declares more than %d rules: only the first %d, in file order, were inventoried — our cap, not the host's",
			fr.Path, maxEntries, maxEntries)
		entries = entries[:maxEntries]
	}
	fr.Entries = entries

	if name != strings.ToLower(name) {
		r.notef("%s is not a lowercase name: PAM looks services up by file name and never loads this one", fr.Path)
	}

	r.rows[fr.Path] = fr.Outcome
	r.files = append(r.files, fr)
}

// readLegacy reads /etc/pam.conf for what it says and for whether it still
// counts. `ignored` is the man page's rule, not a judgment: the presence of
// /etc/pam.d makes Linux-PAM skip this file.
func (r *run) readLegacy() {
	b, truncated, err := r.ctx.Root.ReadFileLimited(legacyPath, maxFileBytes)
	if err != nil {
		r.legacy.Outcome = outcomeOf(err)
		if r.legacy.Outcome != outcomeAbsent {
			r.gapf(gapCode(r.legacy.Outcome), "%s could not be read: its rules were not inventoried", r.legacy.Path)
		}
		return
	}
	r.legacy.Outcome = outcomeRead
	if truncated {
		r.gapf(engine.CodeBudget,
			"%s is larger than our %d-byte read budget: the rules beyond it were not inventoried",
			r.legacy.Path, maxFileBytes)
	}
	r.legacy.Ignored = r.etcPAMDExists()

	entries, bad, firstBad := parseLegacy(string(b), truncated)
	if bad > 0 {
		r.badLines += bad
		if r.firstBad == "" {
			r.firstBad = fmt.Sprintf("%s:%d", r.legacy.Path, firstBad)
		}
	}
	if len(entries) > maxEntries {
		r.gapf(engine.CodeBudget,
			"%s declares more than %d rules: only the first %d were inventoried — our cap, not the host's",
			r.legacy.Path, maxEntries, maxEntries)
		entries = entries[:maxEntries]
	}
	r.legacy.Entries = entries
}

// etcPAMDExists is the one directory the man page names in the ignoring rule.
// A denied directory still exists, and still shadows pam.conf.
func (r *run) etcPAMDExists() bool {
	for _, d := range r.dirs {
		if d.Path == rel(pamDirs[0].path) {
			return d.Outcome != outcomeAbsent
		}
	}
	return false
}

// resolveIncludes fills in the state of every include edge. It is a stat of the
// target, or the outcome of the row that published it: an expansion would have
// to implement PAM's type filtering and substack jumps, which §6.23 keeps out
// of the probe on purpose.
func (r *run) resolveIncludes() {
	for i := range r.files {
		f := &r.files[i]
		if f.Outcome != outcomeRead {
			continue
		}
		for j := range f.Entries {
			e := &f.Entries[j]
			if isIncludeControl(e.Control) {
				e.IncludeOutcome = r.edgeOutcome(e.Module)
			}
		}
	}
}

// edgeOutcome resolves an include target the way PAM resolves a service name:
// each configuration directory in precedence order, first match wins
// (pam.conf(5) — "All files in /etc/pam.d override files with the same name in
// other directories"). It is not the sibling of the including file, which is
// what the first draft did and what an Arch host corrected: systemd-user lives
// in /usr/lib/pam.d and includes system-login, which lives in /etc/pam.d, so a
// sibling lookup publishes a working edge as broken — the direction a consumer
// would read as "this service cannot authenticate".
//
// A published row's own answer wins over a stat: a row that was read is `read`,
// one that was refused is `denied`, whatever a fresh stat would say.
func (r *run) edgeOutcome(module string) string {
	if strings.HasPrefix(module, "/") {
		return r.pathOutcome(rel(path.Clean(module)))
	}
	for _, d := range pamDirs {
		if outcome, ok := r.rows[rel(path.Join(d.path, module))]; ok {
			return outcome
		}
	}
	for _, d := range pamDirs {
		_, err := r.ctx.Root.Stat(path.Join(d.path, module))
		switch {
		case err == nil:
			return outcomePresent
		case errors.Is(err, fs.ErrNotExist):
			continue
		default:
			return outcomeOf(err) // denied or failed: we could not look there
		}
	}
	return outcomeAbsent
}

// pathOutcome is the absolute-token form of the same question: a path outside
// the ladder is stat'ed, and says `present` rather than claiming a read we did
// not do.
func (r *run) pathOutcome(target string) string {
	if outcome, ok := r.rows[target]; ok {
		return outcome
	}
	if _, err := r.ctx.Root.Stat("/" + target); err != nil {
		return outcomeOf(err)
	}
	return outcomePresent
}

// finish sorts, states the aggregate parse gap, and turns the gaps into a
// status. Partial is never ok-with-a-hole (SPECS.md §1.3).
func (r *run) finish() *engine.Result {
	if r.badLines > 0 {
		r.gapf(engine.CodeParseFailed,
			"%d line(s) are neither a PAM rule nor the two-field @include form (first at %s): Linux-PAM treats an unparsable line as a failure of that service, not as a comment",
			r.badLines, r.firstBad)
	}
	if r.skipped > 0 {
		r.notef("%d entr(ies) a PAM directory listing ignores were skipped (dotfiles, backups, subdirectories)", r.skipped)
	}

	sortDirs(r.dirs)
	sortFiles(r.files)

	out := data{
		Dirs:     r.dirs,
		Files:    r.files,
		Legacy:   r.legacy,
		Policies: r.policies,
	}
	if out.Dirs == nil {
		out.Dirs = []dirRow{}
	}
	if out.Files == nil {
		out.Files = []fileRow{}
	}

	var res *engine.Result
	if len(r.gaps) == 0 {
		res = engine.OK(out)
	} else {
		res = engine.Partial(r.gaps[0].code, r.gaps[0].msg, out)
		for _, extra := range r.gaps[1:] {
			res = res.WithNote(extra.msg)
		}
	}
	for _, n := range r.notes {
		res = res.WithNote(n)
	}
	return res
}

func (r *run) gap(code engine.Code, msg string) { r.gaps = append(r.gaps, gap{code: code, msg: msg}) }

func (r *run) gapf(code engine.Code, format string, args ...any) {
	r.gap(code, fmt.Sprintf(format, args...))
}

func (r *run) note(msg string) { r.notes = append(r.notes, msg) }

func (r *run) notef(format string, args ...any) { r.note(fmt.Sprintf(format, args...)) }

// gapCode maps a read outcome onto the error code that names it.
func gapCode(outcome string) engine.Code {
	if outcome == outcomeDenied {
		return engine.CodePermission
	}
	return engine.CodeIncomplete
}

// outcomeOf maps a read error onto the closed outcome vocabulary.
func outcomeOf(err error) string {
	switch {
	case err == nil:
		return outcomeRead
	case errors.Is(err, fs.ErrNotExist):
		return outcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return outcomeDenied
	default:
		return outcomeFailed
	}
}

// rel turns an absolute path inside the audited root into the root-relative
// spelling `data` publishes: absolute host paths do not belong in an audit
// (AGENTS.md rule 5).
func rel(p string) string { return strings.TrimPrefix(p, "/") }

// checked names every path the collector looked for, for the skip message.
func checked() []string {
	out := make([]string, 0, len(pamDirs)+1)
	for _, d := range pamDirs {
		out = append(out, rel(d.path))
	}
	return append(out, rel(legacyPath))
}

func sortDirs(rows []dirRow) {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
}

func sortFiles(rows []fileRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Service != rows[j].Service {
			return rows[i].Service < rows[j].Service
		}
		return rows[i].Tier < rows[j].Tier
	})
}
