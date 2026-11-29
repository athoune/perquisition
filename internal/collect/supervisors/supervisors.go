// Package supervisors publishes what this host's supervision layers declare
// and the presence markers that say they are there (SPECS.md §6.19).
//
// A supervisor has two truths: the names it says it will run, and the processes
// it actually runs. The first is read here from files; the second belongs to
// the process table (§6.17), and §3.1 forbids joining the two with a naming
// heuristic. That split is why `observed` says `up` and not `running`: a
// pidfile outlives its daemon, and "declared and absent" is computable only
// because nothing here pretends to know what is alive.
//
// The declaration ladders live in internal/svc — this package adds the half
// svc deliberately does not own: the runtime markers, the two session managers
// that declare nothing on disk, and the status rule §6.19 spells out.
package supervisors

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/svc"
)

// The two managers with no declaration to read: their presence *is* the whole
// answer, which is why they are rows and not a note.
const (
	KindTmux   = "tmux"
	KindScreen = "screen"
)

// defaultInstance names the instance of a kind that declares nothing but has a
// marker: §6.19's name for "the one manager of this kind" (and the
// supervisord config basename when there is a config to read).
const defaultInstance = "default"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "supervisors",
		Summary:     "Supervision layers other than init: declarations, presence markers, tmux and screen sessions",
		RuntimeOnly: false,
		Privileged:  false,
		Priority:    70,
	}
}

// data is §6.19's payload. Both arrays are always non-nil: an empty root
// publishes `[]` and an `ok` status, which is a different answer from "I could
// not look" (that is `partial`, with the reason in sources[]).
type data struct {
	Supervisors []row        `json:"supervisors"`
	Sources     []svc.Source `json:"sources"`
}

// row is one manager, as §6.19 publishes it. Markers, Observed and Sessions
// are the fields internal/svc does not carry: the declaration half and the
// runtime half are joined here, in one row, on purpose.
type row struct {
	Kind        string        `json:"kind"`
	Instance    string        `json:"instance"`
	ConfigPaths []string      `json:"config_paths"`
	Outcome     string        `json:"outcome"`
	Declared    []svc.Program `json:"declared"`
	Markers     []marker      `json:"markers"`
	Observed    string        `json:"observed"`
	Sessions    *int          `json:"sessions"`
}

// marker is one piece of presence evidence. It is not a verdict: the kind says
// what the path *is*, and the row's observed says only that it exists.
type marker struct {
	Kind   string  `json:"kind"`
	Path   string  `json:"path"`
	Detail *string `json:"detail"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	scan := svc.Merge(
		svc.Supervisord(ctx),
		svc.S6(ctx),
		svc.Runit(ctx),
		svc.Dinit(ctx),
		svc.Cron(ctx),
	)

	rows := make([]row, 0, len(scan.Instances))
	for _, in := range scan.Instances {
		rows = append(rows, fromInstance(in))
	}
	notes := append([]string{}, scan.Notes...)

	var rt *runtime
	if ctx.Offline {
		// An image's /run is the build machine's, or nothing at all: no marker
		// is consulted, and every row says so instead of reporting `down`.
		for i := range rows {
			rows[i].Observed = observedUnknown
		}
		notes = append(notes, "runtime markers were not consulted in --root mode: observed is unknown on every row, and no tmux or screen row is published (our limit, not the image's)")
	} else {
		rt = scanRuntime(ctx)
		rows = attachMarkers(rows, rt)
		rows = append(rows, rt.rows...)
		notes = append(notes, rt.notes...)
	}

	sortRows(rows)
	out := data{Supervisors: rows, Sources: mergeSources(scan.Sources, rt)}
	if out.Supervisors == nil {
		out.Supervisors = []row{}
	}
	if out.Sources == nil {
		out.Sources = []svc.Source{}
	}
	return finish(out, scan, rt, dedupeNotes(notes))
}

// fromInstance converts the declaration half into the published row. Nil slices
// become empty ones: `null` and `[]` are different answers, and only one of
// them is true here (AGENTS.md rule 5).
func fromInstance(in svc.Instance) row {
	paths := in.ConfigPaths
	if paths == nil {
		paths = []string{}
	}
	progs := in.Declared
	if progs == nil {
		progs = []svc.Program{}
	}
	return row{
		Kind:        in.Kind,
		Instance:    in.Instance,
		ConfigPaths: paths,
		Outcome:     string(in.Outcome),
		Declared:    progs,
		Markers:     []marker{},
		Observed:    observedUnknown,
	}
}

// attachMarkers joins the runtime half onto the declaration rows. Three rules
// from §6.19 live here and nowhere else:
//
//   - a kind nothing declared but something marks is a row (a supervisord
//     started with -c /opt/supervisord.conf is a finding, not an omission);
//   - markers are host-level per kind, so the first instance owns them and the
//     others answer `unknown`: duplicating evidence is as wrong as inventing it;
//   - a kind with no configured marker answers `unknown`, never `down` —
//     "nobody gave me a path" is our fact, not the host's.
func attachMarkers(rows []row, rt *runtime) []row {
	declared := map[string]bool{}
	for _, r := range rows {
		declared[r.Kind] = true
	}
	for _, kind := range rt.kinds() {
		if declared[kind] || !rt.byKind[kind].found {
			continue
		}
		rows = append(rows, row{
			Kind:        kind,
			Instance:    defaultInstance,
			ConfigPaths: []string{},
			Outcome:     string(svc.OutcomeAbsent),
			Declared:    []svc.Program{},
			Markers:     []marker{},
			Observed:    observedUp, // set from the marker set below
		})
	}
	sortRows(rows)

	owner := map[string]int{}
	count := map[string]int{}
	for i, r := range rows {
		if _, ok := owner[r.Kind]; !ok {
			owner[r.Kind] = i
		}
		count[r.Kind]++
	}
	for i := range rows {
		kind := rows[i].Kind
		set := rt.byKind[kind]
		if set == nil {
			rows[i].Observed = observedUnknown
			rt.note("kind %s has no configured presence marker: observed is unknown (keywords.supervisors.markers)", kind)
			continue
		}
		if owner[kind] != i {
			rows[i].Observed = observedUnknown
			rt.note("%d instances of kind %s share one host-level marker set: the markers were attributed to %q, so observed is unknown here",
				count[kind], kind, rows[owner[kind]].Instance)
			continue
		}
		rows[i].Markers = append(rows[i].Markers, set.markers...)
		rows[i].Observed = set.observed()
	}
	return rows
}

// finish turns the collected evidence into a status. The order is §6.19's: our
// own budget outranks a refusal, which outranks a declaration that did not
// parse. Three different failures, and two of them are routinely confused.
func finish(out data, scan svc.Scan, rt *runtime, notes []string) *engine.Result {
	var res *engine.Result
	switch {
	case scan.Truncated || (rt != nil && rt.truncated):
		res = engine.Partial(engine.CodeBudget, budgetMessage(), out)
	case hasDenial(out, rt):
		res = engine.Partial(engine.CodePermission, denialMessage(out), out)
	case scan.Incomplete || hasUnparsableDeclaration(out):
		res = engine.Partial(engine.CodeIncomplete, incompleteMessage(out), out)
	default:
		res = engine.OK(out)
	}
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// hasDenial reports whether a consulted path refused us, in either half — a
// declaration (`/var/spool/cron/crontabs` at 1730, a 0600 supervisord.conf) or
// a marker (another uid's S-<user>). One word per question: "may I look?" is a
// permission fact, and a non-root audit that reported it as incomplete data
// would read like a corrupt host.
func hasDenial(out data, rt *runtime) bool {
	if rt != nil && rt.denied {
		return true
	}
	for _, r := range out.Supervisors {
		if r.Outcome == string(svc.OutcomeDenied) {
			return true
		}
	}
	return false
}

// hasUnparsableDeclaration reports whether a declaration was read and could not
// be certified — or could not be read at all for a reason that is not a
// refusal. `absent` is a complete answer and `denied` has its own code.
func hasUnparsableDeclaration(out data) bool {
	for _, r := range out.Supervisors {
		switch svc.Outcome(r.Outcome) {
		case svc.OutcomeUnparsable, svc.OutcomeFailed, svc.OutcomeNotAttempted:
			return true
		}
	}
	return false
}

// budgetMessage: the notes name which cap fired, so the status message names
// only what the reader loses — the lists are lower bounds.
func budgetMessage() string {
	return "a budget of ours cut a declaration or session list: supervisors[] is a lower bound, and the note names which cap fired"
}

// incompleteMessage names the rows whose declaration could not be certified.
// The names are capped because a status message is read in a terminal, and the
// payload carries every row anyway.
func incompleteMessage(out data) string {
	var named []string
	for _, r := range out.Supervisors {
		switch svc.Outcome(r.Outcome) {
		case svc.OutcomeRead, svc.OutcomeAbsent:
			continue
		}
		named = append(named, fmt.Sprintf("%s/%s (%s)", r.Kind, r.Instance, r.Outcome))
	}
	if len(named) == 0 {
		return "a declaration shape this version does not read is missing from supervisors[]: the notes name it — our limit, not the host's"
	}
	return fmt.Sprintf("%d supervisor declaration(s) are incomplete: %s — the notes name the reason",
		len(named), capList(named))
}

// denialMessage names every path that refused us, in either half: the spool we
// could not list and the socket directory another uid owns are the same fact
// for Phase 2. What they hold is unknown, not empty — that distinction is the
// whole point of the code.
func denialMessage(out data) string {
	var named []string
	for _, s := range out.Sources {
		if s.Outcome == svc.OutcomeDenied {
			named = append(named, s.Path)
		}
	}
	if len(named) == 0 {
		return "a path refused this audit: what it holds is unknown, not absent"
	}
	return fmt.Sprintf("%d path(s) were refused: %s — what they hold is unknown, not absent",
		len(named), capList(named))
}

// capList joins at most three names and counts the rest: a status message is
// read in a terminal, and the payload carries every row anyway.
func capList(items []string) string {
	const limit = 3
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}

// mergeSources joins the two halves of sources[] and deduplicates them by
// (source, path): svc already sorted and deduplicated its own, and the two
// spellings of /var/run that resolve to one directory stay two rows only when
// both were genuinely consulted.
func mergeSources(config []svc.Source, rt *runtime) []svc.Source {
	out := make([]svc.Source, 0, len(config))
	seen := map[string]bool{}
	add := func(s svc.Source) {
		key := s.Source + "\x00" + s.Path
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, s)
	}
	for _, s := range config {
		add(s)
	}
	if rt != nil {
		for _, s := range rt.sources {
			add(s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// sortRows orders rows by (kind, instance) and each row's markers by
// (kind, path), so two runs over one host produce the same bytes (§1.6).
func sortRows(rows []row) {
	for i := range rows {
		if rows[i].Markers == nil {
			rows[i].Markers = []marker{}
			continue
		}
		sort.SliceStable(rows[i].Markers, func(a, b int) bool {
			if rows[i].Markers[a].Kind != rows[i].Markers[b].Kind {
				return rows[i].Markers[a].Kind < rows[i].Markers[b].Kind
			}
			return rows[i].Markers[a].Path < rows[i].Markers[b].Path
		})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Kind != rows[j].Kind {
			return rows[i].Kind < rows[j].Kind
		}
		return rows[i].Instance < rows[j].Instance
	})
}

// dedupeNotes keeps the first occurrence of each note: the same fact can be
// reached twice through two instances, and a repeated sentence reads as two
// findings.
func dedupeNotes(notes []string) []string {
	out := make([]string, 0, len(notes))
	seen := map[string]bool{}
	for _, n := range notes {
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}
