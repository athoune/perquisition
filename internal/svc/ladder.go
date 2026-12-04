package svc

import (
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// ladder is the shared machinery of one declaration ladder (§6.19): the
// config-file budget, the record of every consulted path, and the notes that
// name our own limits. A ladder builds one, answers through it and returns
// its Scan; nothing here publishes — Merge does that.
type ladder struct {
	kind     string
	ctx      *engine.Context
	b        budgets
	scan     Scan
	read     int  // configuration files consulted, against MaxConfigFiles
	disabled bool // no positive budget in this context: consult nothing
}

func newLadder(ctx *engine.Context, kind string) *ladder {
	l := &ladder{kind: kind, ctx: ctx}
	if ctx.Config == nil {
		l.scan.addNote("kind %s consulted nothing: this context carries no keywords.yaml (outcome not_attempted)", kind)
		l.disabled = true
		return l
	}
	l.b = supervisorBudgets(ctx)
	if l.b.MaxConfigFiles <= 0 || l.b.MaxConfigBytes <= 0 || l.b.MaxWalkDepth <= 0 {
		l.scan.addNote("kind %s consulted nothing: keywords.supervisors.budget carries no positive budget (outcome not_attempted)", kind)
		l.disabled = true
		return l
	}
	return l
}

// finish hands the ladder's answer over, sorted and deduplicated even when it
// is the only scan a collector merges (SPECS.md §1.6).
func (l *ladder) finish() Scan { return Merge(l.scan) }

// canRead reports whether the configuration-file budget still allows one
// consultation. A caller stops on false and names the cut through cutNote.
func (l *ladder) canRead() bool { return !l.disabled && l.read < l.b.MaxConfigFiles }

// cutNote names our file budget as ours — once, and only when it actually
// stopped the ladder (AGENTS.md rule 8: never blame the host for a limit we
// imposed).
func (l *ladder) cutNote() {
	if l.disabled || l.read < l.b.MaxConfigFiles {
		return
	}
	l.scan.Truncated = true
	l.scan.addNote("our config file budget (%d per kind) cut kind %s: the declarations are a lower bound",
		l.b.MaxConfigFiles, l.kind)
}

// skipNotAttempted records the paths a budget stop left behind: §6.13's
// vocabulary has not_attempted precisely for "we chose not to look", and a
// configured path that never appears in sources[] would read as unconfigured
// (SPECS.md §1.3).
func (l *ladder) skipNotAttempted(paths []string) {
	for _, p := range paths {
		l.scan.addSource(p, OutcomeNotAttempted, strp("past our config file budget (our limit)"))
	}
}

// consult reads one configuration file within the byte budget and records its
// source row. A file our own byte cut produced is never handed to a parser:
// a fragment cut by our budget is not a line (the kernelmodules rule), so it
// reports unparsable with our number in the detail instead.
func (l *ladder) consult(file string) (data []byte, outcome Outcome, detail *string) {
	if !l.canRead() {
		l.scan.addSource(file, OutcomeNotAttempted, strp("past our config file budget (our limit)"))
		return nil, OutcomeNotAttempted, nil
	}
	l.read++
	defer func() { l.scan.addSource(file, outcome, detail) }()

	b, truncated, err := l.ctx.Root.ReadFileLimited(file, l.b.MaxConfigBytes)
	switch {
	case err != nil:
		return nil, OutcomeOf(err), nil
	case truncated:
		return nil, OutcomeUnparsable,
			strp(fmt.Sprintf("truncated at %d bytes (our budget)", l.b.MaxConfigBytes))
	}
	return b, OutcomeRead, nil
}

// list consults one directory and returns its bounded entries, recording the
// source row. ReadDir's own order is kept: it is sorted, and every ladder
// therefore reads the same slice on every run (SPECS.md §1.6).
func (l *ladder) list(dir string) ([]fs.DirEntry, Outcome, *string) {
	entries, err := l.ctx.Root.ReadDir(dir)
	if err != nil {
		outcome := OutcomeOf(err)
		l.scan.addSource(dir, outcome, nil)
		return nil, outcome, nil
	}
	var detail *string
	if len(entries) > MaxDirEntries {
		entries = entries[:MaxDirEntries]
		detail = strp(fmt.Sprintf("cut at %d entries (our budget)", MaxDirEntries))
		l.scan.Truncated = true
		l.scan.addNote("our directory budget (%d entries per directory) cut entries under %s (kind %s): the list is a lower bound",
			MaxDirEntries, relPath(dir), l.kind)
	}
	l.scan.addSource(dir, OutcomeRead, detail)
	return entries, OutcomeRead, nil
}

// walkFiles collects the matching files under dir, one directory level per
// depth step, recording every directory it consults (the walk is the
// consultation: sources[] names crontabs/ even though no row spells it).
//
// The first return is the outcome of dir itself — absent is a normal answer,
// not a gap — and the second reports that some level below refused us, which
// the caller turns into a worse instance outcome: a declaration we could not
// read must not be published as one we read (SPECS.md §1.3).
//
// match sees file names only; directories are either descended (depth > 1) or
// skipped as outside this ladder's shape. skipDir, when non-nil, prunes a
// directory by name before it is consulted: a directory that is not a
// declaration is not recorded as one.
func (l *ladder) walkFiles(dir string, depth int, match func(name string) bool, skipDir func(name string) bool, files *[]string) (Outcome, bool) {
	entries, outcome, _ := l.list(dir)
	if outcome != OutcomeRead {
		return outcome, outcome != OutcomeAbsent
	}
	degraded := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue // editor droppings and backup files are not crontabs
		}
		p := path.Join(dir, e.Name())
		if isDirectory(l, e, p) {
			if depth <= 1 {
				continue // beyond this ladder's shape, not beyond a budget
			}
			if skipDir != nil && skipDir(e.Name()) {
				continue // not a declaration: at's spools are not crontabs
			}
			if _, sub := l.walkFiles(p, depth-1, match, skipDir, files); sub {
				degraded = true
			}
			continue
		}
		if match(e.Name()) {
			*files = append(*files, p)
		}
	}
	return OutcomeRead, degraded
}

// isDirectory answers whether an entry names a directory, following the link
// inside the audited root. DirEntry.IsDir reports the entry's own type, which
// is false for a symlink — and the images that move the cron spool do it with
// one (/var/spool/cron/crontabs -> /etc/crontabs). Read as a file, the link
// was opened as a directory and the read failed: EISDIR as root, EACCES as a
// user, both published as a refusal while the @reboot lines inside were never
// consulted. A link that does not resolve keeps the file path, so its own
// consult can report the absence or the refusal for what it is.
func isDirectory(l *ladder, e fs.DirEntry, p string) bool {
	if e.IsDir() {
		return true
	}
	if e.Type()&fs.ModeSymlink == 0 {
		return false
	}
	info, err := l.ctx.Root.Stat(p)
	return err == nil && info.IsDir()
}

// worseOutcome returns the less successful of two answers for one instance:
// read < unparsable < denied < failed. Absent is neutral — an include that
// matched nothing is normal — and not_attempted sits just below denied,
// because "we stopped at our own budget" is reported through its detail.
func worseOutcome(a, b Outcome) Outcome {
	rank := func(o Outcome) int {
		switch o {
		case OutcomeRead, OutcomeAbsent:
			return 0
		case OutcomeUnparsable:
			return 1
		case OutcomeNotAttempted:
			return 2
		case OutcomeDenied:
			return 3
		default: // OutcomeFailed
			return 4
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// instance is one manager's accumulating answer: the paths consulted for it,
// the declarations found, and the least successful outcome among them.
type instance struct {
	kind      string
	name      string
	paths     []string // root-relative, consultation order (config_paths)
	pathsSeen map[string]bool
	progs     []Program
	progSeen  map[string]bool
	worst     Outcome
}

func newInstance(kind, name string) *instance {
	return &instance{
		kind:      kind,
		name:      name,
		worst:     OutcomeRead,
		pathsSeen: map[string]bool{},
		progSeen:  map[string]bool{},
	}
}

// addPath records a path this instance consulted. An absent path is left to
// sources[]: config_paths names the files the manager spans, and a file that
// is not there does not span anything.
func (i *instance) addPath(abs string, outcome Outcome) {
	if outcome == OutcomeAbsent {
		return
	}
	rel := relPath(abs)
	if i.pathsSeen[rel] {
		return
	}
	i.pathsSeen[rel] = true
	i.paths = append(i.paths, rel)
	i.worst = worseOutcome(i.worst, outcome)
}

// worsen folds one consultation's outcome into the instance's.
func (i *instance) worsen(outcome Outcome) { i.worst = worseOutcome(i.worst, outcome) }

// add keeps the first declaration of a name: a program declared by two files
// is one program, and first-wins follows consultation order, which is the
// configuration's own order (SPECS.md §1.6).
func (i *instance) add(progs []Program) {
	for _, p := range progs {
		if i.progSeen[p.Name] {
			continue
		}
		i.progSeen[p.Name] = true
		i.progs = append(i.progs, p)
	}
}

// row renders the publishable Instance, applying the per-instance program
// budget (which names its own cut as ours).
func (i *instance) row(l *ladder) Instance {
	return Instance{
		Kind:        i.kind,
		Instance:    i.name,
		ConfigPaths: i.paths,
		Outcome:     i.worst,
		Declared:    cutPrograms(&l.scan, l.b, i.progs, i.kind),
	}
}
