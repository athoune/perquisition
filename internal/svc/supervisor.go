package svc

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"syscall"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/outcomes"
)

// Outcome is SPECS.md §6.13's closed vocabulary, reused verbatim so that
// Phase 2 branches on one list of words and not two. Every path a ladder
// consults answers with exactly one of them, because "absent" (this root does
// not use that manager) and "denied" (we were refused) are different facts,
// and reporting either as the other is the guess §1.3 exists to prevent.
type Outcome string

const (
	OutcomeRead         Outcome = outcomes.Read
	OutcomeAbsent       Outcome = outcomes.Absent
	OutcomeDenied       Outcome = outcomes.Denied
	OutcomeUnparsable   Outcome = outcomes.Unparsable
	OutcomeNotAttempted Outcome = outcomes.NotAttempted
	OutcomeFailed       Outcome = outcomes.Failed
)

// Source families of sources[]. A ladder here only ever reads files
// (SPECS.md §1.1), so it only ever writes SourceConfig; SourceRuntime belongs
// to the collectors that publish presence markers next to these declarations.
const (
	SourceConfig  = "config"
	SourceRuntime = "runtime"
)

// The supervisor kinds internal/svc answers for (SPECS.md §6.19). "s6" covers
// s6-overlay too: the two are one manager with a packaging on top, and a
// consumer that needs the packaging reads the path in config_paths.
const (
	KindSupervisord = "supervisord"
	KindS6          = "s6"
	KindRunit       = "runit"
	KindDinit       = "dinit"
	KindCron        = "cron"
)

// defaultInstance names a kind that has one manager per host: §6.19 defines
// `instance` as the config file's basename for supervisord, the socket for
// tmux and the owning user for screen, and says nothing for the directory
// managers — which are exactly the kinds with a single instance.
const defaultInstance = "default"

// Source is one row of sources[]: every path consulted, with how it answered
// (§6.13's discipline, §6.19's spelling). Path is root-relative without a
// leading slash, the payload's spelling of a file inside the audited root.
type Source struct {
	Source  string  `json:"source"`
	Path    string  `json:"path"`
	Outcome Outcome `json:"outcome"`
	Detail  *string `json:"detail"`
}

// Program is one entry of declared[] (§6.19).
//
// CommandExe is argv0 only — the string Phase 2 joins a process against — and
// it is null whenever the declaration does not carry a literal one (an s6
// service, a command built from ${ENV} at runtime): §6.19 reports the latter
// as unparsable rather than expanding it, because expanding it would be
// guessing what the host's environment holds.
//
// Evidence is the token that makes Expected checkable: "autostart=true" for
// supervisord and "no down file" for s6 mean different things to different
// managers, and flattening them to a bare boolean would hide that (§6.19).
type Program struct {
	Name       string  `json:"name"`
	CommandExe *string `json:"command_exe"`
	Expected   bool    `json:"expected"`
	Evidence   string  `json:"evidence"`
	Oneshot    bool    `json:"oneshot,omitempty"`
	User       *string `json:"user"`
	Processes  *int    `json:"processes"`
}

// Instance is one manager of one kind, as §6.19 publishes it. Outcome is
// about the declaration as a whole: the least successful answer among the
// files that instance consulted, so a collector can implement §6.19's status
// rule ("partial when a config was denied or unparsable") without re-reading
// anything.
type Instance struct {
	Kind        string    `json:"kind"`
	Instance    string    `json:"instance"`
	ConfigPaths []string  `json:"config_paths"`
	Outcome     Outcome   `json:"outcome"`
	Declared    []Program `json:"declared"`
}

// Scan is what one declaration ladder answered. Ladders return their own Scan
// and never publish: Merge sorts and deduplicates, so no ladder has to know
// the order another one produces (SPECS.md §1.6).
type Scan struct {
	Instances []Instance
	Sources   []Source
	// Notes are our own limits, for the collector to attach to its result:
	// a budget of ours that cut a list must reach the reader named as ours,
	// never as a property of the host (AGENTS.md rule 8).
	Notes []string
	// Truncated marks a scan where a budget of ours cut a list: the collector
	// publishes partial/budget_exceeded because an `ok` over a cut list is the
	// silently incomplete answer §1.3 forbids.
	Truncated bool
	// Incomplete marks a declaration list that is a lower bound for a reason
	// that is not a budget of ours: today, an s6-rc oneshot (it carries `up`,
	// not `run`) or a bundle (`type: bundle`, no script). The collector
	// publishes partial/incomplete_data — the word is §6.19's own for "a
	// declaration we could not certify", and the note names the shape.
	Incomplete bool
}

// Merge combines ladder answers into one publishable result: instances sorted
// by (kind, instance), sources sorted by (source, path) and deduplicated
// (s6 and runit both consult /etc/service — one row, not two), notes
// deduplicated in first-seen order.
func Merge(scans ...Scan) Scan {
	out := Scan{Instances: []Instance{}, Sources: []Source{}, Notes: []string{}}
	seenSrc := map[string]bool{}
	seenNote := map[string]bool{}
	for _, s := range scans {
		out.Instances = append(out.Instances, s.Instances...)
		out.Truncated = out.Truncated || s.Truncated
		out.Incomplete = out.Incomplete || s.Incomplete
		for _, src := range s.Sources {
			key := src.Source + "\x00" + src.Path
			if seenSrc[key] {
				continue
			}
			seenSrc[key] = true
			out.Sources = append(out.Sources, src)
		}
		for _, n := range s.Notes {
			if seenNote[n] {
				continue
			}
			seenNote[n] = true
			out.Notes = append(out.Notes, n)
		}
	}
	sort.Slice(out.Instances, func(i, j int) bool {
		if out.Instances[i].Kind != out.Instances[j].Kind {
			return out.Instances[i].Kind < out.Instances[j].Kind
		}
		return out.Instances[i].Instance < out.Instances[j].Instance
	})
	sort.Slice(out.Sources, func(i, j int) bool {
		if out.Sources[i].Source != out.Sources[j].Source {
			return out.Sources[i].Source < out.Sources[j].Source
		}
		return out.Sources[i].Path < out.Sources[j].Path
	})
	return out
}

// OutcomeOf maps a filesystem error onto the closed vocabulary. "Absent" and
// "denied" are different facts: a missing /etc/service says this root runs no
// s6, an unreadable one says we do not know (SPECS.md §1.3).
func OutcomeOf(err error) Outcome {
	switch {
	case err == nil:
		return OutcomeRead
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return OutcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return OutcomeDenied
	default:
		return OutcomeFailed
	}
}

// relPath is the payload's spelling of a path inside the audited root: §6.19
// writes "etc/supervisor/supervisord.conf" and "run/supervisord.pid", never a
// leading slash.
func relPath(p string) string { return strings.TrimPrefix(p, "/") }

// budgets is keywords.supervisors.budget, the numbers every ladder shares.
// A nil config yields zeros, and a zero budget means nothing is ever
// consulted: the ladders then report OutcomeNotAttempted for every configured
// path, which is the honest word for "we did not look" (§6.13's vocabulary).
type budgets struct {
	MaxConfigFiles int
	MaxConfigBytes int64
	MaxWalkDepth   int
	MaxPrograms    int
	MaxIncludes    int
}

func supervisorBudgets(ctx *engine.Context) budgets {
	if ctx.Config == nil {
		return budgets{}
	}
	b := ctx.Config.Supervisors.Budget
	return budgets{
		MaxConfigFiles: b.MaxConfigFiles,
		MaxConfigBytes: b.MaxConfigBytes,
		MaxWalkDepth:   b.MaxWalkDepth,
		MaxPrograms:    b.MaxPrograms,
		MaxIncludes:    b.MaxIncludes,
	}
}

// addSource records one consulted path. The detail carries our own limits
// whenever the limit is ours (AGENTS.md rule 8).
func (s *Scan) addSource(path string, outcome Outcome, detail *string) {
	s.Sources = append(s.Sources, Source{
		Source:  SourceConfig,
		Path:    relPath(path),
		Outcome: outcome,
		Detail:  detail,
	})
}

// addNote attaches a budget note once (Merge deduplicates as well).
func (s *Scan) addNote(format string, args ...any) {
	s.Notes = append(s.Notes, fmt.Sprintf(format, args...))
}

// strp returns a pointer to a copy: fields are pointers because absent must
// never be confused with a value (SPECS.md §1.3).
func strp(v string) *string { return &v }

// intptr returns a pointer to a copy, for the same reason.
func intptr(v int) *int { return &v }

// cutPrograms sorts declarations by name and applies the per-instance budget,
// naming the cut as ours. Sorting before the cut is what makes the surviving
// slice the same one on every run and on every host (SPECS.md §1.6).
func cutPrograms(s *Scan, b budgets, programs []Program, kind string) []Program {
	sort.Slice(programs, func(i, j int) bool { return programs[i].Name < programs[j].Name })
	if len(programs) <= b.MaxPrograms {
		return programs
	}
	cut := len(programs) - b.MaxPrograms
	programs = programs[:b.MaxPrograms]
	s.Truncated = true
	s.addNote("our declared-program budget (%d per instance) cut %d declaration(s) of kind %s: the list is a lower bound",
		b.MaxPrograms, cut, kind)
	return programs
}
