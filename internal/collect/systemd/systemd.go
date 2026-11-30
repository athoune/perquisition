// Package systemd answers the question the project was built for: which
// services should be running, which are not, and why (SPECS.md §6.1).
//
// The sources are the ones the spec lists, in order: two systemctl listings
// (what is loaded, what is installed), `systemctl --failed`, `systemctl show`
// for the properties the should-run rule needs, journalctl — else
// `systemctl status` — for the cause, and a file fallback for hosts where
// systemctl cannot run at all (offline image, stripped PATH, no systemd).
//
// Three rules shape the code:
//
//   - §6.1's should-run rule is implemented as written, including the oneshot
//     exception and the ConditionResult=false bucket: a completed oneshot is
//     legitimately inactive, and an unmet condition is a decision, not a
//     failure.
//   - "unknown" is never judged. A unit whose type, runtime state or
//     unit-file state could not be established is counted in the result
//     instead of being reported as broken (SPECS.md §1.3).
//   - a limit of ours is never blamed on the host: a cut output stream, an
//     uninspected unit or an unreadable directory is reported as *our* budget
//     (AGENTS.md, hard rule 8).
//
// It also carries the three systemd findings §13 still lists as "to
// arbitrate": crash loops (auto-restart), the active-trigger exclusion
// (timer/socket/path activation) and `journalctl -b`. They are correctness
// gaps in §6.1 rather than features, each is one small commented rule, and
// each can be removed without touching the rest.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
	"github.com/athoune/perquisition/internal/svc"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "systemd",
		Summary: "Services that should be running, failed units and their cause",
		// Unit-file state (§6.1 source 6) is read from the tree and works
		// offline; the runtime half checks ctx.Offline itself and degrades
		// with a note instead of being skipped as a whole (SPECS.md §4).
		RuntimeOnly: false,
		// The full answer of §6.1.5 is the journal, which needs root: §7
		// marks the collector "no*", i.e. it runs unprivileged and reports
		// `partial` when the journal refuses. Same reading as `network`,
		// whose pid mapping also needs a privilege.
		Privileged: true,
		Priority:   50,
	}
}

// Executables of §6.1.1–6.1.5. systemctl's name is configurable
// (keywords.yaml systemd.service_command); journalctl has no tunable.
const (
	systemctlBin  = "systemctl"
	journalctlBin = "journalctl"
)

const (
	// maxShowUnits bounds `systemctl show` targets. One exec carries them
	// all, but a hostile tree can name hundreds of thousands of units; the
	// cut is alphabetical, so the same host always keeps the same slice
	// (SPECS.md §1.6) and is always named in a note (AGENTS.md rule 8).
	maxShowUnits = 256
	// maxCauseLookups caps journalctl/status invocations per audit. Every
	// service broken at once is exactly when the probe must not spend its
	// collector deadline on serial execs.
	maxCauseLookups = 5
	// defaultJournalLines applies when keywords.yaml sets no journal_lines.
	defaultJournalLines = 40
	// maxJournalLines is the ceiling on the journal_lines tunable: one
	// misconfigured key must not turn a cause into a megabyte of JSON. Our
	// own limit, so it is applied silently inside the helper and never
	// presented as the host's output size.
	maxJournalLines = 500
	// maxCauseLines bounds a cause kept as text. journalctl/status are asked
	// for a bounded window already (-n); this is the safety net for a
	// configured window we forgot to bound.
	maxCauseLines = 500
)

// What the result knows (data.Source).
const (
	// sourceSystemctl: runtime state came from list-units.
	sourceSystemctl = "systemctl"
	// sourceUnitFiles: installed/enabled state only, no runtime state.
	sourceUnitFiles = "unit_files"
	// sourceNone: neither answered; the result carries nothing.
	sourceNone = "none"
)

// Machine-readable finding reasons (data.should_run_violations[].reason).
const (
	reasonFailed          = "failed"
	reasonEnabledInactive = "enabled_inactive"
	// reasonEnabledFailed: the should-run half of a unit whose ActiveState
	// is failed. Its state field says "failed", so the reason must not say
	// "inactive" — Phase 2 branches on this string.
	reasonEnabledFailed  = "enabled_failed"
	reasonCrashLoop      = "crash_loop"
	reasonConditionUnmet = "condition_unmet"
)

// data is the §6.1 payload: the full service list, the should-run
// violations, every failed unit, and the units that are intentionally not
// started.
type data struct {
	// Source says what the answer is: systemctl (runtime state),
	// unit_files (installed and enabled only), or none.
	Source string `json:"source"`
	// Services is every known service unit, sorted by name — the union of
	// list-units, list-unit-files and the failed listing. A null field is
	// a unit no source could describe (SPECS.md §1.3).
	Services []service `json:"services"`
	// Triggers is §6.1's inventory half for the activation units: one row per
	// .timer, .socket and .path, whatever its state, sorted by (kind, name).
	// A consumer holding a disabled-but-active service needs the socket that
	// owns it (§6.9's ssh case), and that row is here.
	Triggers []trigger `json:"triggers"`
	// Violations is §6.1's rule: enabled, not running, not excused.
	Violations []finding `json:"should_run_violations"`
	// Failed is every unit ActiveState=failed, enabled or not: a crashed
	// daemon is often an unassigned one (§6.1).
	Failed []finding `json:"failed"`
	// Conditions is ConditionResult=false: intentionally not started, never
	// counted as a failure (§6.1).
	Conditions []finding `json:"condition_unmet"`
	// UnitScan describes the file fallback's directory read. Null when no
	// scan ran, which is not the same fact as "there was nothing to scan".
	UnitScan *scanStats `json:"unit_file_scan"`
}

// service is one line of the full service list (§6.1): name, load, active,
// sub, unit-file state, and — for a unit that runs — the process it holds and
// the cgroup that places it. Null means no source answered, never a default.
type service struct {
	Name          string  `json:"name"`
	LoadState     *string `json:"load_state"`
	ActiveState   *string `json:"active_state"`
	SubState      *string `json:"sub_state"`
	UnitFileState *string `json:"unit_file_state"`
	// MainPID and ControlGroup are the inventory half (§6.1): they turn a unit
	// from a label into the root of a subtree, and `control_group` is what a
	// process's cgroup or a container's cgroup joins against (§3.1).
	// `main_pid` is null whenever the unit holds no process — oneshot, a
	// Type=forking unit between two forks, a socket-activated service between
	// two connections — and that is an answer, not a gap.
	MainPID      *int    `json:"main_pid"`
	ControlGroup *string `json:"control_group"`
}

// trigger is one activation unit: the .timer, .socket or .path that starts a
// service, published whatever its state (§6.1's inventory half). A timer's next
// elapse is a clock and is deliberately absent; `SubState` is what the manager
// says about it.
type trigger struct {
	Name string `json:"name"`
	// Kind is the suffix the unit carries: socket | timer | path.
	Kind          string  `json:"kind"`
	ActiveState   *string `json:"active_state"`
	SubState      *string `json:"sub_state"`
	UnitFileState *string `json:"unit_file_state"`
	ControlGroup  *string `json:"control_group"`
	// Listens is the decoded `Listen` property of a socket, and absent
	// everywhere else: an empty list on a timer would read as "it listens to
	// nothing", which is not a fact about a timer.
	Listens []listen `json:"listens,omitempty"`
}

// listen is one decoded `Listen` value — systemd's own statement of what a
// socket will accept. Address is kept verbatim; Proto is null when the
// spelling is not one this decoder recognises, because an entry dropped for
// being unfamiliar is a socket that looks closed (§6.1).
type listen struct {
	Address string  `json:"address"`
	Proto   *string `json:"proto"`
}

// decodeListen reads systemd's spelling: "127.0.0.1:9876 (Stream)",
// "/tmp/echo.sock (Stream)", "@abstract (SeqPacket)". The parenthesis carries
// the protocol; everything before it is the address, untouched.
func decodeListen(v string) listen {
	l := listen{Address: strings.TrimSpace(v)}
	i := strings.LastIndex(l.Address, " (")
	if i <= 0 || !strings.HasSuffix(l.Address, ")") {
		return l
	}
	word := strings.TrimSuffix(l.Address[i+2:], ")")
	l.Address = strings.TrimSpace(l.Address[:i])
	switch strings.ToLower(word) {
	case "stream":
		l.Proto = ptr("stream")
	case "datagram":
		l.Proto = ptr("dgram")
	case "sequentialpacket", "seqpacket":
		l.Proto = ptr("seqpacket")
	}
	return l
}

// detail is §6.1.4's property set of one unit, flattened into every finding.
// Fields stay null when `systemctl show` did not report them — an old systemd
// has no NRestarts (v235), and a non-service unit has no Type.
type detail struct {
	ActiveState      string  `json:"active_state"`
	SubState         string  `json:"sub_state"`
	UnitFileState    *string `json:"unit_file_state"`
	Type             *string `json:"type"`
	RemainAfterExit  *bool   `json:"remain_after_exit"`
	Result           *string `json:"result"`
	ExecMainStatus   *int    `json:"exec_main_status"`
	ExecMainCode     *int    `json:"exec_main_code"`
	StatusText       *string `json:"status_text"`
	ConditionResult  *bool   `json:"condition_result"`
	FragmentPath     *string `json:"fragment_path"`
	NeedDaemonReload *bool   `json:"need_daemon_reload"`
	NRestarts        *int    `json:"n_restarts"`
}

// finding is one entry of should_run_violations[], failed[] and
// condition_unmet[]. Cause is the journal tail (else the systemctl status
// tail); null when it could not be collected.
type finding struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	detail
	Cause *string `json:"cause"`
}

// scanStats is what the file fallback cost (§6.1 source 6). The shared shape
// and its JSON tags live with the shared scan in internal/svc (SPECS.md §12);
// the alias keeps this collector's published vocabulary local without a second
// copy of the struct.
type scanStats = svc.Stats

// row is one line of `systemctl list-units` or `systemctl --failed`:
// UNIT LOAD ACTIVE SUB DESCRIPTION (§6.1.1, §6.1.3).
type row struct {
	load   string
	active string
	sub    string
}

// unitView is one unit as the listings and `systemctl show` describe it.
type unitView struct {
	name   string
	load   string // "" when no source knew
	active string
	sub    string
	ufs    string // unit-file state, "" when no source knew
	det    *detail
	ref    *runtimeRef
}

// runtimeRef is the inventory half of §6.1: the process a unit holds, and the
// cgroup that says where it lives.
//
// It is deliberately *not* a field of `detail`. `detail` is flattened into
// every finding, and a violation does not need the pid it does not have: adding
// these two there would publish `main_pid: null` on every crashed unit as if it
// were a fact about the crash. Two properties, one small struct, and the
// findings keep their shape.
type runtimeRef struct {
	mainPID      *int
	controlGroup *string
	// listens is the socket's `Listen` values, in systemd's own order. Empty
	// for everything that is not a socket, which is every other unit.
	listens []listen
}

// gaps counts the units this collector refused to judge, one counter per
// reason: an unjudged unit must reach the envelope (SPECS.md §1.3), never
// disappear into a confident answer.
type gaps struct {
	noDetail   int // enabled candidate without `systemctl show` properties
	noRuntime  int // enabled unit no source reported a runtime state for
	noUnitFile int // loaded service with no unit-file state (transient, alias)
	// noUnitFileNames are the first few of them: a count says that something
	// is unjudged, a name says what, and the operator needs the second to act.
	// Bounded like every list in a note.
	noUnitFileNames []string
	unknownType     int // no Type: the oneshot exception cannot be applied
	unknownRemain   int // oneshot without RemainAfterExit: same
	// unknownTrigger: the timer/socket/path listing did not answer, so the
	// §13.2 exclusion could not be applied and the candidate is not judged.
	unknownTrigger int
	// excluded is not a gap: an inactive service with an active trigger is
	// healthy. It is counted so the exclusion is visible (§13 finding 2).
	excluded int
	// missing is not a gap either, and it is the correction of a mistake:
	// a unit the manager keeps with no unit file at all (load_state=not-found)
	// has nothing to judge, and the absence is systemd's own statement — a
	// fact about the host, not an incompleteness of our answer. Counting it in
	// total() made a Debian server `partial` for 23 dangling names it did not
	// have to know about, and made the phase-2 consumer read "incomplete" on a
	// result that was complete (AGENTS.md rule 8, inverted).
	missing      int
	missingNames []string
}

func (g *gaps) total() int {
	return g.noDetail + g.noRuntime + g.noUnitFile + g.unknownType + g.unknownRemain + g.unknownTrigger
}

func (g *gaps) message() string {
	var parts []string
	if g.noDetail > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d enabled unit(s) have no systemctl show properties and were not judged", g.noDetail))
	}
	if g.noRuntime > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d enabled unit(s) have no runtime state from any source and were not judged", g.noRuntime))
	}
	if g.noUnitFile > 0 {
		named := ""
		if len(g.noUnitFileNames) > 0 {
			// "e.g." because the list is capped: the first few lead to the
			// rest (`systemctl list-units --all` shows them all).
			named = fmt.Sprintf(" (e.g. %s)", shortList(g.noUnitFileNames, 6))
		}
		parts = append(parts, fmt.Sprintf(
			"%d loaded service(s) have no unit file (transient units created at runtime) and were not judged%s",
			g.noUnitFile, named))
	}
	if g.unknownType > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d unit(s) did not report Type: the oneshot exception could not be applied and they were not judged", g.unknownType))
	}
	if g.unknownRemain > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d oneshot unit(s) did not report RemainAfterExit and were not judged", g.unknownRemain))
	}
	if g.unknownTrigger > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d inactive service(s) could not be checked against timer/socket/path activation and were not judged",
			g.unknownTrigger))
	}
	return strings.Join(parts, "; ")
}

// listResult is one round of §6.1.1–6.1.3 plus the activation listing §13
// finding 2 needs. Each command answers for itself: a failure never hides the
// answers of the others.
type listResult struct {
	rows       map[string]row    // list-units --type=service (§6.1.1)
	unitFiles  map[string]string // list-unit-files --type=service (§6.1.2)
	failed     map[string]row    // systemctl --failed (§6.1.3)
	activators map[string]row    // list-units --type=timer,socket,path (§13.2)

	rowsErr   error // why there is no runtime state
	ufsErr    error // why there is no unit-file state
	failedErr error // supplementary: failures still come from rows
	actErr    error // supplementary: candidates are then not judged (§13.2)

	offline          bool // nothing was executed, by design (§4)
	systemctlMissing bool
	truncated        bool // the service or unit-file listing hit our output cap
	failedTrunc      bool // our cap cut the --failed listing (failed[] is a lower bound)
}

// problem is one reason the result cannot be ok. The slice order of Collect
// is the ranking: the first problem becomes the result's error, the rest
// become notes, so no gap is ever swallowed by a louder one.
type problem struct {
	code    engine.Code
	message string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	if gate := initGate(ctx); gate != nil {
		return gate
	}

	out := data{
		Source:     sourceNone,
		Services:   []service{},
		Triggers:   []trigger{},
		Violations: []finding{},
		Failed:     []finding{},
		Conditions: []finding{},
	}
	var notes []string
	note := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }

	list := readListings(ctx)
	if list.offline {
		note("offline mode: systemctl and journalctl were not executed; unit state was read from the tree (SPECS.md §4)")
	}
	if list.failedErr != nil {
		note("systemctl --failed did not answer (%v): failed units are taken from list-units only", list.failedErr)
	}
	if list.failedTrunc {
		note("our exec output cap cut the systemctl --failed listing: failed[] is a lower bound")
	}
	if list.actErr != nil {
		note("timer/socket/path states are unavailable (%v): candidates were not judged without them", list.actErr)
	}

	var (
		g            gaps
		showErr      error
		showTrunc    bool
		causeProb    *causeProblem
		budgets      []string
		scanStatsPtr *scanStats
	)
	addBudget := func(msg string) { budgets = append(budgets, msg) }

	if list.rowsErr == nil {
		// ---- §6.1 sources 1–5: systemd itself --------------------------
		out.Source = sourceSystemctl
		views := buildViews(list)

		// A non-instantiated template (`getty@.service`) is a unit *file*,
		// never a runnable unit: systemd refuses it to `systemctl show`
		// (systemd/systemd#19305) and no source can report a runtime state
		// for it. It stays in services[] — it is installed — and is neither
		// shown nor judged below. One refused name used to cost *every*
		// unit in the batch its properties, so saying this out loud matters.
		if names := templateNames(views); len(names) > 0 {
			note("%d non-instantiated template unit file(s) are listed but never judged: a template has no runtime state of its own, and its instances are judged from list-units (%s)",
				len(names), shortList(names, 3))
		}

		// Source 4: the properties the should-run rule has to inspect.
		targets, capped := showTargets(views)
		if capped > 0 {
			note("our own show budget (%d units) left %d unit(s) without properties: they are neither judged nor placed in the graph; the cut is alphabetical and reproducible",
				maxShowUnits, capped)
		}
		sr := showDetails(ctx, targets)
		showErr, showTrunc = sr.err, sr.truncated
		notes = append(notes, sr.notes...)
		for _, name := range sortedKeys(sr.det) {
			if v, ok := views[name]; ok {
				v.det = sr.det[name]
				v.ref = sr.refs[name]
			}
		}
		if list.truncated {
			// Our cap, not the host's output: say so (AGENTS.md rule 8).
			addBudget("systemctl output exceeded the exec output cap: the service list is a lower bound")
		}
		if showTrunc {
			addBudget("systemctl show output exceeded the exec output cap: units without properties were not judged")
		}

		out.Services = servicesOf(views)
		// §6.1's inventory half for the activation units: the same listing the
		// rule already read, one `show` more for their state and listeners.
		out.Triggers = triggersOf(ctx, list.activators, list.unitFiles, note)
		in := judgeInputs{
			activators: map[string]string{},
			// The exclusion needs an answer from the activation listing; when
			// it has none, judging would invent violations (§13 finding 2).
			triggersOK: list.actErr == nil,
			ufsKnown:   list.ufsErr == nil,
		}
		for name, r := range list.activators {
			in.activators[name] = r.active
		}
		for _, name := range sortedKeys(views) {
			if isTemplate(name) {
				// Never judged, and never counted as a gap: an unjudged
				// template is correct behaviour, not a missing answer.
				continue
			}
			judge(views[name], &out, &g, in)
		}
		if g.excluded > 0 {
			note("%d inactive service(s) were not reported as violations because an active timer, socket or path activates them",
				g.excluded)
		}
		if g.missing > 0 {
			// Named, bounded, and not a gap: these rows stay in services[]
			// with load_state=not-found, and the note says what the absence
			// means so the reader does not mistake it for a stopped service.
			note("%d unit name(s) the manager knows have no unit file (load_state=not-found) and there is no service to judge: e.g. %s",
				g.missing, shortList(g.missingNames, 6))
		}

		// Source 5: causes, only where a finding deserves one.
		if len(out.Failed) > 0 || len(out.Violations) > 0 {
			var causeNotes []string
			causeProb, causeNotes = collectCauses(ctx, &out)
			notes = append(notes, causeNotes...)
		}
	} else {
		// ---- §6.1 source 6: unit files, when systemctl cannot answer ---
		if len(list.unitFiles) > 0 {
			// list-units failed but list-unit-files answered: the manager's
			// own unit-file state beats re-deriving it from the tree, and no
			// scan is needed.
			out.Source = sourceUnitFiles
			for _, name := range sortedKeys(list.unitFiles) {
				out.Services = append(out.Services, service{
					Name:          name,
					UnitFileState: ptr(list.unitFiles[name]),
				})
			}
			note("installed and enabled state comes from systemctl's own unit-file listing")
		} else {
			scan := svc.ScanUnitFiles(ctx)
			out.UnitScan = &scan.Stats
			scanStatsPtr = &scan.Stats
			// Counted whether or not any directory answered: a directory that
			// exists and refuses us is a gap, not a nonexistence (rule 8).
			if scan.Stats.Unreadable > 0 {
				note("%d configured unit director(y/ies) exist but could not be read", scan.Stats.Unreadable)
			}
			for _, name := range unionStrings(scan.Installed, sortedKeys(scan.Enabled)) {
				svcUnit := service{Name: name}
				if scan.Enabled[name] {
					svcUnit.UnitFileState = ptr("enabled")
				}
				out.Services = append(out.Services, svcUnit)
			}
			if len(scan.Stats.Dirs) > 0 {
				out.Source = sourceUnitFiles
				// §6.1.6 promises installed/enabled only. Saying which half
				// is missing is the difference between a fact and a gap.
				note("the file fallback reports installed and enabled state only: runtime state, disablement and static units are unknown (§6.1 source 6)")
				if scan.Stats.Truncated {
					addBudget(fmt.Sprintf(
						"our directory budget (%d entries per directory) cut the unit-file scan: the service list is a lower bound",
						svc.MaxDirEntries))
				}
			}
		}
	}

	if out.Source == sourceNone {
		code := nothingCode(list, scanStatsPtr)
		return finish(engine.Failed(code, nothingMessage(ctx, list, scanStatsPtr), nil), notes)
	}

	// Ranked problems: the first becomes the result's error, the others stay
	// visible as notes (SPECS.md §1.3 — an unexplained degradation is a
	// silent gap).
	var probs []problem
	budgetMsg := strings.Join(budgets, "; ")
	if out.Source == sourceSystemctl {
		if list.ufsErr != nil {
			probs = append(probs, problem{execCode(list.ufsErr),
				"systemctl list-unit-files failed: " + list.ufsErr.Error() +
					"; there is no unit-file state, so enabled services could not be identified"})
		}
		if showErr != nil {
			probs = append(probs, problem{execCode(showErr),
				"systemctl show failed: " + showErr.Error() +
					"; Type, RemainAfterExit and ConditionResult are unknown, so enabled-but-inactive units were not judged"})
		}
		if budgetMsg != "" {
			probs = append(probs, problem{engine.CodeBudget, budgetMsg})
		}
		if g.total() > 0 {
			probs = append(probs, problem{engine.CodeIncomplete, g.message()})
		}
		if causeProb != nil {
			probs = append(probs, problem{causeProb.code, causeProb.message})
		}
	} else {
		probs = append(probs, problem{runtimeCode(list), "runtime state unavailable: " + list.rowsErr.Error()})
		if len(out.Services) == 0 {
			probs = append(probs, problem{engine.CodeNoData,
				"no service unit file was found under the configured unit directories"})
		}
		if budgetMsg != "" {
			probs = append(probs, problem{engine.CodeBudget, budgetMsg})
		}
	}

	if len(probs) == 0 {
		return finish(engine.OK(out), notes)
	}
	res := engine.Partial(probs[0].code, probs[0].message, out)
	for _, p := range probs[1:] {
		notes = append(notes, p.message)
	}
	return finish(res, notes)
}

// finish attaches every note to the result.
func finish(res *engine.Result, notes []string) *engine.Result {
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// initGate skips when the prerequisite init collector did not place this host
// on systemd (SPECS.md §5, §6.1). Detection is its job; guessing here would
// invent service data on an OpenRC host.
func initGate(ctx *engine.Context) *engine.Result {
	if ctx.Facts == nil {
		return engine.Skipped(engine.CodeNotFound, "init system not detected")
	}
	switch sys := ctx.Facts.InitSystem(); sys {
	case svc.Systemd:
		return nil
	case "":
		return engine.Skipped(engine.CodeNotFound, "init system not detected")
	case svc.Unknown:
		// "unknown" means the init collector found no evidence either way.
		// That is not the same fact as "not systemd", and saying so would be
		// the guess facts exist to prevent.
		return engine.Skipped(engine.CodeNotFound,
			"init system reported as unknown: cannot tell whether systemd is in use")
	default:
		return engine.Skippedf(engine.CodeNotFound,
			"systemd is not the init system on this host (init_system=%s)", sys)
	}
}

// readListings runs §6.1.1–§6.1.3 and the activation listing, one command per
// source, in the order the spec lists them.
func readListings(ctx *engine.Context) listResult {
	r := listResult{
		rows:       map[string]row{},
		unitFiles:  map[string]string{},
		failed:     map[string]row{},
		activators: map[string]row{},
	}
	if ctx.Offline {
		r.offline = true
		r.rowsErr = errors.New("offline mode: systemctl is never executed against a mounted tree (SPECS.md §4)")
		return r
	}
	if ctx.Exec == nil {
		r.rowsErr = errors.New("no exec runner in this context")
		return r
	}
	bin := systemctlName(ctx)
	if _, err := ctx.Exec.LookPath(bin); err != nil {
		r.systemctlMissing = true
		r.rowsErr = fmt.Errorf("%s is not in the exec PATH: %w", bin, err)
		return r
	}

	// §6.1.1: what is loaded, running or not (--all includes the inactive).
	out, trunc, err := systemctlOut(ctx, bin,
		"list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
	r.truncated = trunc
	switch {
	case err != nil:
		r.rowsErr = fmt.Errorf("systemctl list-units failed: %w", err)
	default:
		r.rows = parseUnitRows(out)
		if len(r.rows) == 0 {
			// The command ran but nothing parseable came back: never "this
			// host has no services". Two very different causes — our own cap,
			// or format drift — and neither may be reported as the other.
			if trunc {
				r.rowsErr = errors.New("no complete line of the systemctl list-units output fit inside the exec output cap (our limit)")
			} else {
				r.rowsErr = errors.New("systemctl list-units carried no parseable service line (the output is not what this parser expects)")
			}
		}
	}

	// §6.1.2: what is installed, and in which state.
	// The activation types come along in the same call: §6.1's trigger
	// inventory is the union of what runs and what is installed, exactly as
	// services[] is — an enabled timer nobody has started is still a timer
	// this host declares. One listing, four types, and a service name can
	// never collide with a .timer/.socket/.path one.
	out, trunc, err = systemctlOut(ctx, bin,
		"list-unit-files", "--type=service", "--type=timer", "--type=socket",
		"--type=path", "--no-legend", "--no-pager", "--plain")
	r.truncated = r.truncated || trunc
	switch {
	case err != nil:
		r.ufsErr = fmt.Errorf("systemctl list-unit-files failed: %w", err)
	default:
		r.unitFiles = parseUnitFiles(out)
		if len(r.unitFiles) == 0 {
			if trunc {
				r.ufsErr = errors.New("no complete line of the systemctl list-unit-files output fit inside the exec output cap (our limit)")
			} else {
				r.ufsErr = errors.New("systemctl list-unit-files carried no parseable unit file line")
			}
		}
	}

	// §6.1.3: everything that failed, of every unit type. An empty answer is
	// a good answer here: this host has nothing failed. Both supplements are
	// useless without runtime state, so they are not paid for when
	// list-units did not answer.
	if r.rowsErr == nil {
		if out, trunc, err = systemctlOut(ctx, bin, "--failed", "--no-legend", "--no-pager"); err != nil {
			r.failedErr = fmt.Errorf("systemctl --failed failed: %w", err)
		} else {
			r.failed = parseUnitRows(out)
			// A cut here hides non-service failures, not the service list:
			// it is a note, not a claim about the services we did list.
			r.failedTrunc = trunc
		}

		// Activation states (§13 finding 2, "still to arbitrate"): a service
		// backed by an active timer, socket or path is healthy when it is
		// inactive. This is §6.1.1's own command with the types that do the
		// activating; without a trustworthy answer the exclusion cannot be
		// applied and no candidate is judged.
		if out, actTrunc, err := systemctlOut(ctx, bin,
			"list-units", "--type=timer,socket,path", "--all", "--no-legend", "--no-pager", "--plain"); err != nil {
			r.actErr = fmt.Errorf("systemctl list-units --type=timer,socket,path failed: %w", err)
		} else if actTrunc {
			// Our cap: triggers past the cut are unknown to us, not absent.
			r.actErr = errors.New("our exec output cap cut the timer/socket/path listing")
		} else if parsed := parseUnitRows(out); len(parsed) == 0 && strings.TrimSpace(out) != "" {
			// Non-empty but unparsable: drift, and the exclusion must not be
			// claimed from a listing we did not understand.
			r.actErr = errors.New("the timer/socket/path listing carried no parseable line")
		} else {
			r.activators = parsed
		}
	}
	return r
}

// systemctlOut runs one systemctl command and returns its stdout.
//
// When our output cap cut the stream, the last line is incomplete by
// construction — a fragment of a state field is not a state (AGENTS.md rule
// 8, the kernelmodules precedent). It is dropped here, once, so no parser
// downstream can mistake our own cut for the host's words.
func systemctlOut(ctx *engine.Context, name string, args ...string) (string, bool, error) {
	res, err := ctx.Exec.Run(ctx, name, args...)
	if err != nil {
		return "", false, err
	}
	out := string(res.Stdout)
	if res.Truncated {
		if i := strings.LastIndexByte(out, '\n'); i >= 0 {
			out = out[:i+1]
		} else {
			out = "" // not one complete line survived our cap
		}
	}
	return out, res.Truncated, nil
}

// systemctlName is the configured helper (keywords.yaml
// systemd.service_command), defaulting to systemctl.
func systemctlName(ctx *engine.Context) string {
	if ctx.Config != nil {
		if n := strings.TrimSpace(ctx.Config.Systemd.ServiceCommand); n != "" {
			return n
		}
	}
	return systemctlBin
}

// runtimeCode maps "there is no runtime state" to its machine-readable
// reason: our offline rule, an absent helper, or a helper that failed.
func runtimeCode(list listResult) engine.Code {
	switch {
	case list.offline:
		return engine.CodeOffline
	case list.systemctlMissing:
		return engine.CodeNotFound
	default:
		return execCode(list.rowsErr)
	}
}

// execCode keeps a deadline a deadline: hitting the collector's own deadline
// is a timeout, and reporting it as a host-side exec failure would send the
// analysis phase in the wrong direction.
func execCode(err error) engine.Code {
	if errors.Is(err, context.DeadlineExceeded) {
		return engine.CodeTimeout
	}
	return engine.CodeExecFailed
}

// nothingCode and nothingMessage explain a host where neither systemd's
// manager nor its unit files answered. They must never claim a directory does
// not exist when it exists and refused us: that is a permission, not an
// absence (AGENTS.md rule 8).
func nothingCode(list listResult, scan *scanStats) engine.Code {
	if scan != nil && len(scan.Dirs) == 0 && scan.Unreadable > 0 {
		return engine.CodePermission
	}
	return runtimeCode(list)
}

func nothingMessage(ctx *engine.Context, list listResult, scan *scanStats) string {
	parts := []string{"no systemd unit state could be established"}
	if list.rowsErr != nil {
		parts = append(parts, list.rowsErr.Error())
	}
	dirs := svc.UnitDirs(ctx)
	unreadable := scan != nil && len(scan.Dirs) == 0 && scan.Unreadable > 0
	switch {
	case len(dirs) == 0:
		parts = append(parts, "keywords.yaml configures no systemd.unit_dirs")
	case unreadable:
		parts = append(parts, fmt.Sprintf(
			"%d unit director(y/ies) exist but none could be read (%s)",
			scan.Unreadable, strings.Join(dirs, ", ")))
	default:
		parts = append(parts, "no unit directory exists under the audited root ("+strings.Join(dirs, ", ")+")")
	}
	return strings.Join(parts, "; ")
}

// buildViews merges the three listings into one view per known unit.
func buildViews(list listResult) map[string]*unitView {
	views := map[string]*unitView{}
	get := func(name string) *unitView {
		if v, ok := views[name]; ok {
			return v
		}
		v := &unitView{name: name}
		views[name] = v
		return v
	}
	for _, name := range sortedKeys(list.rows) {
		r := list.rows[name]
		v := get(name)
		v.load, v.active, v.sub = r.load, r.active, r.sub
	}
	// The failed listing reports units of every type; when list-units already
	// knew one, its row wins (both are the manager's answer).
	for _, name := range sortedKeys(list.failed) {
		if views[name] != nil && views[name].active != "" {
			continue
		}
		r := list.failed[name]
		v := get(name)
		v.load, v.active, v.sub = r.load, r.active, r.sub
	}
	for _, name := range sortedKeys(list.unitFiles) {
		get(name).ufs = list.unitFiles[name]
	}
	// An instance has no unit file of its own: `list-unit-files` lists the
	// template (`modprobe@.service`), never `modprobe@configfs.service`, and
	// systemd answers for the instance with the template's unit-file state.
	// §6.1 judges instances from `list-units`, so leaving the state empty made
	// them neither candidates nor judged: on a real host the eight
	// `modprobe@*` and `sshd@sshd-keygen` instances were counted as unjudged
	// for that reason alone. Resolving the template is a fact the manager
	// states, not a guess; an instance that has its own file is left alone.
	for _, name := range sortedKeys(views) {
		u := views[name]
		if u.ufs != "" {
			continue
		}
		tpl, ok := templateOf(name)
		if !ok {
			continue
		}
		if st, found := list.unitFiles[tpl]; found {
			u.ufs = st
		}
	}
	return views
}

// servicesOf renders the full service list, sorted by name.
func servicesOf(views map[string]*unitView) []service {
	out := make([]service, 0, len(views))
	for _, name := range sortedKeys(views) {
		u := views[name]
		s := service{Name: name}
		if u.load != "" {
			s.LoadState = ptr(u.load)
		}
		if a := u.activeState(); a != "" {
			s.ActiveState = ptr(a)
		}
		if sub := u.subState(); sub != "" {
			s.SubState = ptr(sub)
		}
		if fs := u.fileState(); fs != "" {
			s.UnitFileState = ptr(fs)
		}
		if u.ref != nil {
			s.MainPID = u.ref.mainPID
			s.ControlGroup = u.ref.controlGroup
		}
		out = append(out, s)
	}
	return out
}

// showTargets are the units whose §6.1.4 properties are needed: every enabled
// unit that is not running (or whose state is unknown), every failed unit,
// every unit in a restart loop, and **every unit that runs**.
//
// The last group is the inventory half. It is not there to decide anything —
// an active unit has nothing to judge — but it is the only place a pid and a
// cgroup come from, and without it `services[]` is a problem list rather than
// the root of the service graph (§3.1, §13 finding 10). A static or disabled
// unit that is nonetheless running (`dbus.service`) is in this group and in no
// other, which is precisely the coverage the rule alone cannot give.
func showTargets(views map[string]*unitView) ([]string, int) {
	var targets []string
	for _, name := range sortedKeys(views) {
		if isTemplate(name) {
			// `systemctl show getty@.service` is refused outright, and the
			// refusal would return nothing for the whole batch.
			continue
		}
		u := views[name]
		active, sub := u.activeState(), u.subState()
		switch {
		case active == "failed", sub == "auto-restart":
			targets = append(targets, name)
		case ufsEnabled(u.fileState()) && (active == "" || active == "inactive" || active == "activating"):
			targets = append(targets, name)
		case active == "active" || active == "reloading":
			// Running. `reloading` is `active` with a hung exec, and it holds
			// the same process.
			targets = append(targets, name)
		}
	}
	if len(targets) > maxShowUnits {
		return targets[:maxShowUnits], len(targets) - maxShowUnits
	}
	return targets, 0
}

// showResult is the outcome of §6.1.4.
type showResult struct {
	det       map[string]*detail
	refs      map[string]*runtimeRef
	notes     []string
	err       error // fatal: no properties at all
	extErr    error // NRestarts was refused, the §6.1.4 set succeeded
	truncated bool
}

// isTemplate reports a non-instantiated template unit name: one `@` with an
// empty instance, `getty@.service`.
//
// systemd accepts that as a *file* name — `list-unit-files` prints it with its
// enablement — but refuses it as a unit to act on: "Unit name … is neither a
// valid invocation ID nor unit name" (systemd/systemd#19305). It is also never
// runnable: `getty@tty1.service` is the unit, and list-units reports it.
// `strings.Contains(name, "@.")` only matches the empty instance, because any
// real instance puts its characters between the `@` and the dot.
func isTemplate(name string) bool {
	return strings.Contains(name, "@.")
}

// templateOf returns the template a unit name is an instance of. The instance
// sits between `@` and the type suffix: `modprobe@configfs.service` is an
// instance of `modprobe@.service`, and a template itself (`modprobe@.service`)
// has no instance part, so it is not one.
func templateOf(name string) (string, bool) {
	at := strings.Index(name, "@")
	if at < 0 {
		return "", false
	}
	rest := name[at+1:]
	dot := strings.LastIndex(rest, ".")
	if dot <= 0 {
		// No suffix, or an empty instance (`foo@.service`): that is the
		// template, not an instance of one.
		return "", false
	}
	return name[:at+1] + "." + rest[dot+1:], true
}

// templateNames lists the non-instantiated templates in a view set, sorted.
func templateNames(views map[string]*unitView) []string {
	var out []string
	for _, name := range sortedKeys(views) {
		if isTemplate(name) {
			out = append(out, name)
		}
	}
	return out
}

// shortList renders up to max names for a note, then "…": a note is evidence,
// not a listing, and a host with forty templates must not bury the sentence
// that explains them.
func shortList(names []string, max int) string {
	if len(names) <= max {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:max], ", ") + ", …"
}

// maxGapNames bounds the names a gap message may carry: enough to lead an
// operator to the units, few enough to stay a note.
const maxGapNames = 32

// maxShowDrops bounds how many units may be dropped from one `systemctl show`
// batch after systemd refused them by name. Three covers the real case (a
// template or two slipping past the filter) and keeps a broken systemctl from
// turning a single exec into an unbounded retry loop.
const maxShowDrops = 3

// showDetails runs `systemctl show` for the given units. It asks for §6.1.4's
// set plus NRestarts (§13 finding 1); if that combined call fails — an older
// systemd rejects a property it does not have — it retries with §6.1.4's set
// alone rather than losing everything.
func showDetails(ctx *engine.Context, units []string) showResult {
	res := showResult{det: map[string]*detail{}, refs: map[string]*runtimeRef{}}
	if len(units) == 0 {
		return res
	}
	if ctx.Offline {
		res.err = errors.New("offline mode: systemctl is never executed against a mounted tree (SPECS.md §4)")
		return res
	}
	if ctx.Exec == nil {
		res.err = errors.New("no exec runner in this context")
		return res
	}
	bin := systemctlName(ctx)
	args := func(props []string, names []string) []string {
		a := []string{"show", "--no-pager"}
		for _, p := range props {
			a = append(a, "-p", p)
		}
		return append(a, names...)
	}
	// One call answers for the whole batch, which is what makes a single
	// refused name so expensive: systemctl exits non-zero and returns nothing
	// for *any* unit — that is how 18 enabled units lost their properties on
	// one real host. `try` runs the extended set first and falls back to
	// §6.1.4's set alone (an older systemd rejects NRestarts); when both
	// refuse, the error names the unit systemd objected to.
	type attempt struct {
		out    string
		trunc  bool
		extErr error // the extended set was refused, §6.1.4's set succeeded
		err    error // nothing came back at all
	}
	try := func(names []string) attempt {
		out, trunc, err := systemctlOut(ctx, bin, args(showProperties, names)...)
		if err == nil {
			return attempt{out: out, trunc: trunc}
		}
		extErr := err
		out, trunc, err = systemctlOut(ctx, bin, args(coreProperties, names)...)
		if err != nil {
			return attempt{extErr: extErr, err: err}
		}
		return attempt{out: out, trunc: trunc, extErr: extErr}
	}

	// Drop the name systemd refused and start over, bounded: the point is to
	// save the properties of every name it *does* accept.
	remaining := units
	var a attempt
	for drops := 0; ; drops++ {
		a = try(remaining)
		if a.err == nil || drops >= maxShowDrops {
			break
		}
		bad := refusedUnit(a.err, remaining)
		if bad == "" || len(remaining) == 1 {
			break
		}
		remaining = withoutUnit(remaining, bad)
		res.notes = append(res.notes, fmt.Sprintf(
			"systemctl show refused %s as a unit name (%v); the batch was retried without it",
			bad, a.err))
	}
	if a.err != nil {
		res.err = a.err
		return res
	}
	res.truncated = a.trunc
	res.extErr = a.extErr
	det, refs, unparsed, noDelimiter := parseShow(a.out)
	res.det = det
	res.refs = refs
	if noDelimiter {
		res.notes = append(res.notes,
			"systemctl show returned properties but no Id= line to attribute them to: no unit properties were taken from this output")
	}
	if unparsed > 0 {
		res.notes = append(res.notes, fmt.Sprintf(
			"%d property value(s) from systemctl show were not understood and left null", unparsed))
	}
	if res.extErr != nil {
		res.notes = append(res.notes, fmt.Sprintf(
			"systemctl show with the extended property set failed (%v); the §6.1.4 set succeeded, so NRestarts is unknown",
			res.extErr))
	}
	return res
}

// refusedUnit names the unit systemd complained about, when it is one of the
// names we sent. systemctl prints it in its message ("Unit name X is neither a
// valid invocation ID nor unit name"), but rather than parse one phrasing the
// error is matched against our own list: the longest match wins, so a name
// that contains another one (bar@foo.service vs foo.service) drops the right
// of the two. Empty means the failure is not about a name — a dead bus, a
// missing binary — and dropping units would change nothing.
func refusedUnit(err error, names []string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	best := ""
	for _, n := range names {
		if n != "" && strings.Contains(msg, n) && len(n) > len(best) {
			best = n
		}
	}
	return best
}

// withoutUnit removes one name from a `systemctl show` batch.
func withoutUnit(names []string, drop string) []string {
	out := make([]string, 0, len(names)-1)
	for _, n := range names {
		if n != drop {
			out = append(out, n)
		}
	}
	return out
}

// coreProperties is §6.1.4 verbatim plus the identity line (see below). Id
// goes first so every block of the output can be attributed, whatever order
// systemd prints them in.
//
// `Id` is not decoration: a batched `systemctl show a b c …` returns one flat
// stream and something must say which unit each block belongs to. The spec's
// list has no identity property, the first implementation asked systemd for
// `Name` — which does not exist as a unit property — and a systemd that
// suppresses unknown/empty properties therefore returned blocks with no
// delimiter at all: on a real host, 18 enabled units came back "no properties"
// while `systemctl show` happily exited 0. `Id` is the unit's name in
// systemd.unit(5) and has been there since the D-Bus interface existed.
var coreProperties = []string{
	"Id", "ActiveState", "SubState", "UnitFileState", "Type", "RemainAfterExit",
	"Result", "ExecMainStatus", "ExecMainCode", "StatusText", "ConditionResult",
	"FragmentPath", "NeedDaemonReload",
	// The inventory half (§6.1): two more names in a call that is already
	// paid for, and the only place a unit's process and cgroup come from.
	"MainPID", "ControlGroup",
}

// showProperties is the core set plus NRestarts (systemd ≥ 235, §13
// finding 1), asked in the same call so a working host pays one exec.
// Listen joins the extended set rather than the core one: the socket half of §6.1
// needs it, and an old systemd that refuses a property fails this attempt and
// falls back to coreProperties, which costs NRestarts and the listeners with a
// note — never the whole batch.
var showProperties = append(append([]string{}, coreProperties...), "NRestarts", "Listen")

// parseShow turns `systemctl show` output into unit name → properties.
// One `systemctl show` group is one unit, and the identity line labels that
// group *wherever it sits inside it*.
//
// The order is not ours to choose, and it is not cosmetic. systemd 252 prints,
// for the property list of source 4:
//
//	Type=simple
//	MainPID=211
//	ControlGroup=/system.slice/pq-long.service
//	Id=pq-long.service
//	ActiveState=active
//
// `MainPID` and `ControlGroup` come *before* `Id=`, `ActiveState` after it. A
// parser that attaches each line to the unit named by the last identity line it
// has read therefore credits those two to the *previous* unit — measured on a
// fixture container: `pq-failed.service` published MainPID 211 and
// `control_group=/system.slice/pq-long.service`, both belonging to
// `pq-long.service`, while `pq-long` published null for the pair. Those two
// fields are the join of §3.1: attributed wrongly, every cgroup in the report
// joins the wrong service, and the mistake is silent because every other
// property happens to come after `Id=` and lands right.
//
// So the blank line that separates the groups is the unit boundary, and every
// line in a group attaches to that group's identity — first or last, `Id=` or
// the tolerated `Name=`. Three group shapes are handled:
//
//   - one identity: attach everything to it (the real shape, either order);
//   - several: no blank separation (a stripped transcript), so the streaming
//     rule applies inside the group and its leading lines attach to nobody;
//   - none: validated and discarded — a readable line with no unit to belong to
//     is understood, not unparsed, while an unreadable one still counts.
//
// noDelimiter keeps its meaning: properties arrived, no identity line did
// anywhere, nothing could be attached, and every unit looked as if it had no
// properties at all. That used to be silent (AGENTS.md rule 8).
func parseShow(out string) (map[string]*detail, map[string]*runtimeRef, int, bool) {
	byName := map[string]*detail{}
	refs := map[string]*runtimeRef{}
	unparsed := 0
	sawProperty := false

	entry := func(id string) (*detail, *runtimeRef) {
		d := byName[id]
		if d == nil {
			d = &detail{}
			byName[id] = d
		}
		r := refs[id]
		if r == nil {
			r = &runtimeRef{}
			refs[id] = r
		}
		return d, r
	}
	// attach counts only what could not be *understood*: a readable line that
	// merely had nobody to attach to is not unparsed.
	attach := func(d *detail, r *runtimeRef, key, val string) {
		if val == "" {
			return // systemd saying nothing: null, not "" (§1.3).
		}
		if !applyProperty(d, r, key, val) {
			unparsed++
		}
	}

	for _, group := range splitShowGroups(out) {
		type item struct {
			key, val string
			isID     bool
		}
		var items []item
		for _, line := range strings.Split(group, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			sawProperty = true
			key, val, found := strings.Cut(line, "=")
			if !found {
				unparsed++
				continue
			}
			if key == "Id" || key == "Name" {
				items = append(items, item{key: key, val: val, isID: true})
				continue
			}
			items = append(items, item{key: key, val: val})
		}
		if len(items) == 0 {
			continue
		}
		identities := 0
		for _, it := range items {
			if it.isID {
				identities++
			}
		}
		if identities == 1 {
			id := ""
			for _, it := range items {
				if it.isID {
					id = it.val
					break
				}
			}
			d, r := entry(id)
			for _, it := range items {
				if !it.isID {
					attach(d, r, it.key, it.val)
				}
			}
			continue
		}
		if identities == 0 {
			// Readable but unattributable: validated against a scratch block so
			// an unparsable value still counts, then discarded.
			d, r := &detail{}, &runtimeRef{}
			for _, it := range items {
				attach(d, r, it.key, it.val)
			}
			continue
		}
		// Several identities in one group: no blank separation to rely on, so
		// fall back to the streaming rule *inside this group*.
		var d *detail
		var r *runtimeRef
		for _, it := range items {
			if it.isID {
				d, r = entry(it.val)
				continue
			}
			if d == nil {
				ld, lr := &detail{}, &runtimeRef{}
				attach(ld, lr, it.key, it.val)
				continue
			}
			attach(d, r, it.key, it.val)
		}
	}
	return byName, refs, unparsed, sawProperty && len(byName) == 0
}

// splitShowGroups cuts the stream on blank lines. systemd separates unit
// blocks that way (verified against systemd 252 and its property list); when it
// does not, the whole output is one group and the identity rule above still
// decides what belongs to whom.
func splitShowGroups(out string) []string {
	var groups []string
	var cur []string
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				groups = append(groups, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		groups = append(groups, strings.Join(cur, "\n"))
	}
	return groups
}

// applyProperty stores one property, reporting whether the value was
// understood. Unknown keys are ignored: they are not a defect of this parser.
//
// Two of them land in `ref` rather than `detail`: they are the inventory half
// (§6.1), and `detail` is flattened into every finding.
func applyProperty(d *detail, ref *runtimeRef, key, val string) bool {
	switch key {
	case "ActiveState":
		d.ActiveState = val
	case "SubState":
		d.SubState = val
	case "UnitFileState":
		d.UnitFileState = ptr(val)
	case "Type":
		d.Type = ptr(val)
	case "Result":
		d.Result = ptr(val)
	case "StatusText":
		d.StatusText = ptr(val)
	case "FragmentPath":
		d.FragmentPath = ptr(val)
	case "RemainAfterExit":
		b, ok := parseBool(val)
		d.RemainAfterExit = b
		return ok
	case "ConditionResult":
		b, ok := parseBool(val)
		d.ConditionResult = b
		return ok
	case "NeedDaemonReload":
		b, ok := parseBool(val)
		d.NeedDaemonReload = b
		return ok
	case "ExecMainStatus":
		n, ok := parseInt(val)
		d.ExecMainStatus = n
		return ok
	case "ExecMainCode":
		n, ok := parseInt(val)
		d.ExecMainCode = n
		return ok
	case "NRestarts":
		n, ok := parseInt(val)
		d.NRestarts = n
		return ok
	case "MainPID":
		// systemd prints 0 for "this unit holds no process" — a oneshot, a
		// Type=forking unit between two forks, a socket-activated service
		// between two connections. The spec publishes `null` for that (§6.1),
		// so 0 is understood and stored as absent.
		n, ok := parseInt(val)
		if ok && n != nil && *n > 0 && ref != nil {
			ref.mainPID = n
		}
		return ok
	case "Listen":
		// One line per listen directive, so this is the one property that
		// accumulates instead of replacing. Only sockets carry it.
		if ref != nil {
			ref.listens = append(ref.listens, decodeListen(val))
		}
		return true
	case "ControlGroup":
		if ref != nil {
			ref.controlGroup = ptr(val)
		}
		return true
	}
	return true
}

// parseBool reads the yes/no (and true/false) spellings systemctl prints.
func parseBool(val string) (*bool, bool) {
	switch strings.ToLower(val) {
	case "yes", "true", "1":
		return ptr(true), true
	case "no", "false", "0":
		return ptr(false), true
	}
	return nil, false
}

func parseInt(val string) (*int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		return nil, false
	}
	return ptr(n), true
}

// ufsEnabled reports whether a unit-file state means "systemd starts this".
// §6.1's set is {enabled, linked}; the -runtime spellings are the same states
// for /run, which is wiped at reboot. masked, static, indirect, alias,
// generated, transient and disabled are everything else — the allowlist does
// the excluding the spec asks for (§6.1).
func ufsEnabled(state string) bool {
	switch state {
	case "enabled", "linked", "enabled-runtime", "linked-runtime":
		return true
	}
	return false
}

// judgeInputs is what judge may trust. Each field names the listing behind
// one half of the rule; when that listing did not answer, the decision that
// needs it is refused instead of guessed (SPECS.md §1.3).
type judgeInputs struct {
	activators map[string]string // name → active state, from the activation listing
	triggersOK bool              // that listing answered completely
	ufsKnown   bool              // list-unit-files answered
}

// judge applies §6.1's rule to one unit, or refuses to apply it (SPECS.md
// §1.3: facts are not guesses).
func judge(u *unitView, out *data, g *gaps, in judgeInputs) {
	active := u.activeState()
	sub := u.subState()
	isService := strings.HasSuffix(u.name, ".service")

	// §6.1: every failed unit is reported with its cause, enabled or not.
	if active == "failed" {
		out.Failed = append(out.Failed, finding{
			Name: u.name, Reason: reasonFailed, detail: u.detailOf(),
		})
		if !isService {
			// --failed also reports timers, mounts and paths: their failure
			// is all §6.1 asks of them (the should-run rule needs Type).
			return
		}
		// Fall through: a failed service is a candidate too, against the same
		// exceptions as an inactive one — §6.1 writes the rule against
		// ActiveState ∈ {inactive, failed}.
	} else if !isService {
		return
	} else if sub == "auto-restart" {
		// §13 finding 1 (still to arbitrate): a unit in auto-restart is
		// failing right now — neither inactive nor failed, which is why §6.1's
		// rule as written misses the most common real failure. It is reported
		// whatever its unit file says: a disabled unit that is still
		// restarting is a finding too. NRestarts enriches the report but gates
		// nothing: SubState is the manager itself saying "I am restarting a
		// unit that failed".
		out.Violations = append(out.Violations, finding{
			Name: u.name, Reason: reasonCrashLoop, detail: u.detailOf(),
		})
		return
	}

	ufs := u.fileState()
	switch {
	case active == "failed" && ufsEnabled(ufs):
		judgeCandidate(u, out, g, in, true)
	case active == "inactive" && ufsEnabled(ufs):
		judgeCandidate(u, out, g, in, false)
	case active == "" && ufsEnabled(ufs):
		g.noRuntime++
	case (active == "" || active == "inactive") && ufs == "" && in.ufsKnown && u.load == "not-found":
		// The manager knows the name and there is no file behind it: nothing
		// to judge, and nothing of ours is missing. `not-found` is systemd's
		// own word, so this is a fact about the host — usually a `Wants=` or
		// a leftover symlink naming a unit that is not installed — and it is
		// published as one instead of degrading the result.
		g.missing++
		if len(g.missingNames) < maxGapNames {
			g.missingNames = append(g.missingNames, u.name)
		}
	case (active == "" || active == "inactive") && ufs == "" && in.ufsKnown:
		// No source knows its unit-file state: a unit created at runtime has
		// no file to look up — nothing can say whether it should run. When
		// list-unit-files itself failed, in.ufsKnown is false and the
		// primary message carries that fact: counting it here would blame
		// the host for our failed exec (AGENTS.md rule 8).
		g.noUnitFile++
		if len(g.noUnitFileNames) < maxGapNames {
			g.noUnitFileNames = append(g.noUnitFileNames, u.name)
		}
	}
}

// judgeCandidate decides one enabled service that is inactive or failed:
// excused, healthy, or a violation. Every early return is a unit this
// collector refuses to call broken without the fact that would prove it.
func judgeCandidate(u *unitView, out *data, g *gaps, in judgeInputs, failed bool) {
	d := u.det
	if d == nil {
		// No properties: the oneshot exception and the condition bucket
		// cannot be applied, and guessing them would manufacture findings.
		g.noDetail++
		return
	}
	// §6.1: ConditionResult=false is "intentionally not started (condition
	// unmet)" — reported separately, never as a failure. Only an inactive
	// unit can be that: a failed one did try to start.
	if !failed && d.ConditionResult != nil && !*d.ConditionResult {
		out.Conditions = append(out.Conditions, finding{
			Name: u.name, Reason: reasonConditionUnmet, detail: u.detailOf(),
		})
		return
	}
	// §6.1: a completed oneshot is legitimately inactive. The exception is
	// written against ActiveState ∈ {inactive, failed}, so it excuses a
	// failed oneshot from should_run_violations as well — failed[] still
	// reports it with its cause, which is what §6.1 asks of failures.
	//
	// The excuse covers `Type=oneshot` only, so run-once services declared
	// another way are reported: the host that motivated this note carried
	// cloud-init-main.service (notify) and dmesg.service (idle), both
	// `enabled + inactive` after succeeding at boot (Result=success,
	// ExecMainStatus=0, "code=exited, status=0/SUCCESS"). Decision
	// (2026-11-27): keep reporting them rather than excusing
	// Result=success — every finding already carries result,
	// exec_main_status and the status tail, so the reader sees the success
	// on the same line, while excusing it would equally excuse a
	// Type=simple that exits 0 instead of working, which is the defect
	// this rule exists to catch. Revisit if the noise is ever measured to
	// cost more than that.
	switch {
	case d.Type == nil:
		g.unknownType++
		return
	case *d.Type == "oneshot":
		if d.RemainAfterExit == nil {
			g.unknownRemain++
			return
		}
		if !*d.RemainAfterExit {
			return // ran to completion: inactive is its normal end state
		}
	}
	// §13 finding 2 (still to arbitrate): an inactive unit with an active
	// timer, socket or path is healthy — activation, not a stopped daemon.
	// systemd's convention is <name>.timer/.socket/.path → <name>.service; an
	// explicit Unit=/Service= override lives outside that convention.
	if !failed {
		if !in.triggersOK {
			// The listing that would have ruled it out did not answer: an
			// unknown excuse is not an absent excuse, so this unit is counted
			// rather than reported (and a failed unit needs no excuse).
			g.unknownTrigger++
			return
		}
		if triggerActive(u.name, in.activators) {
			g.excluded++
			return
		}
	}
	reason := reasonEnabledInactive
	if failed {
		// The state field of this finding says "failed": the reason must not
		// say "inactive" (Phase 2 branches on reason strings).
		reason = reasonEnabledFailed
	}
	out.Violations = append(out.Violations, finding{
		Name: u.name, Reason: reason, detail: u.detailOf(),
	})
}

// triggerActive reports whether one of this service's activating units is
// active. The activation listing answered "not loaded" for anything absent,
// and a unit that is not loaded is not running.
func triggerActive(name string, activators map[string]string) bool {
	base := strings.TrimSuffix(name, ".service")
	if base == name {
		return false
	}
	for _, suffix := range []string{".timer", ".socket", ".path"} {
		if st, ok := activators[base+suffix]; ok && st == "active" {
			return true
		}
	}
	return false
}

// detailOf flattens everything known about a unit, preferring the listing
// (§6.1.1) over `systemctl show` when both answered — they are the same
// manager's answer milliseconds apart.
func (u *unitView) detailOf() detail {
	d := detail{
		ActiveState:   u.activeState(),
		SubState:      u.subState(),
		UnitFileState: ufsPtr(u.fileState()),
	}
	if u.det != nil {
		s := u.det
		d.Type = s.Type
		d.RemainAfterExit = s.RemainAfterExit
		d.Result = s.Result
		d.ExecMainStatus = s.ExecMainStatus
		d.ExecMainCode = s.ExecMainCode
		d.StatusText = s.StatusText
		d.ConditionResult = s.ConditionResult
		d.FragmentPath = s.FragmentPath
		d.NeedDaemonReload = s.NeedDaemonReload
		d.NRestarts = s.NRestarts
	}
	return d
}

func (u *unitView) activeState() string {
	if u.active != "" {
		return u.active
	}
	if u.det != nil {
		return u.det.ActiveState
	}
	return ""
}

func (u *unitView) subState() string {
	if u.sub != "" {
		return u.sub
	}
	if u.det != nil {
		return u.det.SubState
	}
	return ""
}

// fileState is the unit-file state: the listing (§6.1.2) first, then what
// `systemctl show` reported. A failed listing must not cost a finding its
// "enabled" half — show asked about that very unit and answered.
func (u *unitView) fileState() string {
	if u.ufs != "" {
		return u.ufs
	}
	if u.det != nil && u.det.UnitFileState != nil {
		return *u.det.UnitFileState
	}
	return ""
}

// ---- cause enrichment (§6.1.5) -----------------------------------------

// causeProblem is why the journal did not answer. It can coexist with a
// usable cause: systemctl status often explains a unit perfectly well while
// the journal refuses us, and §7 still wants that degradation reported.
type causeProblem struct {
	code    engine.Code
	message string
}

// rank orders problems by how telling they are; the most telling becomes the
// result's error.
func (p *causeProblem) rank() int {
	switch p.code {
	case engine.CodePermission:
		return 4
	case engine.CodeNotFound:
		return 3
	case engine.CodeExecFailed:
		return 2
	default:
		return 1
	}
}

// causeResult is one unit's cause attempt.
type causeResult struct {
	text    string        // "" when nothing usable came back
	why     string        // why text is "" (for notes)
	problem *causeProblem // set when the journal did not answer
	empty   bool          // the journal answered with no entries
	cut     bool          // our exec output cap cut one of the two streams
}

// collectCauses attaches journal (or status) tails to failed[] and
// violations[], failed first: the budget exists for the 3 a.m. case, and "a
// daemon is crashing" is that case.
func collectCauses(ctx *engine.Context, out *data) (*causeProblem, []string) {
	targets := causeTargets(out)
	if len(targets) == 0 {
		return nil, nil
	}
	lines := journalLines(ctx)

	var notes []string
	var problems []*causeProblem
	var misses []string
	collected, empty, cut := 0, 0, 0

	for i, name := range targets {
		if i >= maxCauseLookups {
			notes = append(notes, fmt.Sprintf(
				"causes collected for %d of %d unit(s) needing one (cause budget %d; failed units first)",
				collected, len(targets), maxCauseLookups))
			break
		}
		cr := unitCause(ctx, name, lines)
		if cr.problem != nil {
			problems = append(problems, cr.problem)
		}
		if cr.cut {
			cut++
		}
		if cr.text != "" {
			collected++
			attachCause(out, name, cr.text)
			// Only a unit whose cause actually came from the status fallback
			// belongs in this note: claiming it while the text is missing
			// would be two contradictory facts in one result.
			if cr.empty {
				empty++
			}
			continue
		}
		if len(misses) < 3 {
			misses = append(misses, name+": "+cr.why)
		}
	}
	if empty > 0 {
		notes = append(notes, fmt.Sprintf(
			"the journal had no entries for %d unit(s): their cause is the %s status tail",
			empty, systemctlName(ctx)))
	}
	if cut > 0 {
		notes = append(notes, fmt.Sprintf(
			"our exec output cap cut the cause of %d unit(s): the text we kept is partial", cut))
	}
	if len(misses) > 0 {
		notes = append(notes, "no cause text for "+strings.Join(misses, "; "))
	}

	var problem *causeProblem
	for _, p := range problems {
		if problem == nil || p.rank() > problem.rank() {
			problem = p
		}
	}
	if problem == nil && collected == 0 {
		problem = &causeProblem{
			code:    engine.CodeIncomplete,
			message: "no cause text came back from journalctl or systemctl status",
		}
	}
	return problem, notes
}

// unitCause runs §6.1.5: journalctl first, `systemctl status` as the
// fallback. Both are best effort; the journal's failure is recorded even
// when the fallback succeeds, because §7 wants a non-root audit to say so.
func unitCause(ctx *engine.Context, name string, lines int) causeResult {
	var res causeResult
	bin := systemctlName(ctx)

	var jErr error
	jMissing := false
	jCut := false
	if _, err := ctx.Exec.LookPath(journalctlBin); err != nil {
		jMissing = true
	} else {
		// -b (§13 finding 3): without it the "cause" may be three weeks old,
		// from another boot entirely.
		jres, err := ctx.Exec.RunOpts(ctx, journalctlBin,
			[]string{"-b", "-n", strconv.Itoa(lines), "--no-pager", "-u", name}, execx.Opts{})
		switch {
		case err != nil:
			jErr = err
		case jres.Truncated:
			// Our cap keeps the *head* of the stream — the oldest lines of
			// the window, the stale cause §13 finding 3 exists to prevent.
			// Our limit, our sentence: it is discarded, not reported.
			jCut = true
			res.cut = true
		default:
			if txt := journalText(string(jres.Stdout)); txt != "" {
				res.text = txt
				return res // the journal answered: no degradation at all
			}
			res.empty = true
		}
	}

	// Fallback: `systemctl status -n <lines>` runs unprivileged and prints
	// the same state the journal would lead with.
	var statusText string
	var sErr error
	if _, err := ctx.Exec.LookPath(bin); err != nil {
		sErr = err
	} else {
		sres, err := ctx.Exec.RunOpts(ctx, bin,
			[]string{"status", "-n", strconv.Itoa(lines), "--no-pager", name},
			// systemctl status exits 3 for an inactive unit and 4 for an
			// unknown one on recent systemd; those exits carry the answer.
			execx.Opts{AllowExit: []int{0, 1, 3, 4}})
		if err != nil {
			sErr = err
		} else {
			if sres.Truncated {
				// The head survived, and the head of `systemctl status` is
				// Loaded/Active/Result — what a cause needs most.
				res.cut = true
			}
			statusText = statusCause(sres.Stdout)
		}
	}
	res.text = statusText

	// The journal did not answer: record why, ranked for the result.
	switch {
	case jMissing && sErr != nil:
		res.problem = &causeProblem{
			code:    engine.CodeNotFound,
			message: "journalctl and " + bin + " status are not in the exec PATH: no cause was collected",
		}
	case jMissing && statusText == "":
		// The journal is absent and the fallback came back empty: claiming
		// "the cause is the status tail" here would assert a text nobody
		// produced (SPECS.md §1.3).
		code := engine.CodeIncomplete
		if sErr != nil {
			code = execCode(sErr)
		}
		res.problem = &causeProblem{
			code:    code,
			message: "journalctl is not in the exec PATH and the " + bin + " status fallback returned no text: no cause was collected",
		}
	case jMissing:
		res.problem = &causeProblem{
			code:    engine.CodeNotFound,
			message: "journalctl is not in the exec PATH: the cause is the " + bin + " status tail only",
		}
	case isPermission(jErr):
		msg := "journal unreadable without root"
		switch {
		case sErr != nil:
			msg += "; the " + bin + " status fallback failed: " + sErr.Error()
		case statusText == "":
			msg += "; the " + bin + " status fallback returned no text"
		default:
			msg += " (the cause is the " + bin + " status tail)"
		}
		res.problem = &causeProblem{code: engine.CodePermission, message: msg}
	case jCut:
		msg := "our exec output cap cut the journal tail (our limit, not the host's): the cause is the " + bin + " status tail"
		if statusText == "" {
			msg = "our exec output cap cut the journal tail and the " + bin + " status fallback returned no text: no cause was collected"
		}
		res.problem = &causeProblem{code: engine.CodeBudget, message: msg}
	case jErr != nil:
		msg := "journalctl failed: " + jErr.Error()
		if sErr != nil {
			msg += "; the " + bin + " status fallback failed: " + sErr.Error()
		}
		// A deadline is a timeout, not a host-side failure.
		res.problem = &causeProblem{code: execCode(jErr), message: msg}
	}

	if res.text == "" {
		var parts []string
		switch {
		case jMissing:
			parts = append(parts, "journalctl: not in the exec PATH")
		case jErr != nil:
			parts = append(parts, "journalctl: "+jErr.Error())
		case jCut:
			parts = append(parts, "journalctl: output cut by our exec output cap")
		case res.empty:
			parts = append(parts, "journalctl: no entries")
		}
		switch {
		case sErr != nil:
			parts = append(parts, bin+" status: "+sErr.Error())
		case statusText == "":
			parts = append(parts, bin+" status: no text")
		}
		res.why = strings.Join(parts, "; ")
	}
	return res
}

// journalText keeps the journal tail, dropping the marker systemd prints for
// an empty journal (it is an answer, not a cause). The *tail* is the newest
// part of the window and the part a cause needs; maxCauseLines bounds it in
// case keywords.yaml asks for an absurd window.
func journalText(out string) string {
	s := strings.TrimSpace(out)
	if s == "-- No entries --" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > maxCauseLines {
		lines = lines[len(lines)-maxCauseLines:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// statusCause is the `systemctl status` text kept as a cause. It keeps the
// *head*: the first lines are Loaded, Active and Result — the verdict — while
// the journal excerpt behind them is already bounded by -n.
func statusCause(out []byte) string {
	s := strings.TrimRight(string(out), "\n")
	if strings.TrimSpace(s) == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > maxCauseLines {
		lines = lines[:maxCauseLines]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// isPermission recognizes a refused read: execx surfaces the helper's own
// stderr, which is where journalctl writes the reason.
func isPermission(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "permission denied") || strings.Contains(s, "access denied")
}

// causeTargets orders the units that deserve a cause, within the budget:
// failed first, then violations, sorted inside each group, deduplicated — so
// the cut is deterministic (SPECS.md §1.6) and the same host always keeps
// the same causes.
func causeTargets(out *data) []string {
	seen := make(map[string]bool)
	var names []string
	for _, list := range [][]finding{out.Failed, out.Violations} {
		group := make([]string, 0, len(list))
		for _, f := range list {
			if seen[f.Name] {
				continue
			}
			seen[f.Name] = true
			group = append(group, f.Name)
		}
		sort.Strings(group)
		names = append(names, group...)
	}
	return names
}

// attachCause writes the same cause into every finding that names the unit:
// a unit can be both failed and a should-run violation.
func attachCause(out *data, name, cause string) {
	for _, list := range [][]finding{out.Violations, out.Failed} {
		for i := range list {
			if list[i].Name == name {
				c := cause
				list[i].Cause = &c
			}
		}
	}
}

// journalLines is keywords.yaml's journal_lines, with a safe default when
// the tunable is unset (an absent key must not turn into "-n 0") and a
// ceiling when it is absurd: one misconfigured key must not turn a cause
// into a megabyte of JSON. The ceiling is our own limit, applied before we
// ever ask the host for anything.
func journalLines(ctx *engine.Context) int {
	n := defaultJournalLines
	if ctx.Config != nil && ctx.Config.Systemd.JournalLines > 0 {
		n = ctx.Config.Systemd.JournalLines
	}
	if n > maxJournalLines {
		return maxJournalLines
	}
	return n
}

// ---- file fallback (§6.1.6) --------------------------------------------

// parseUnitRows parses §6.1.1's and §6.1.3's listings: UNIT LOAD ACTIVE SUB
// DESCRIPTION, one unit per line. A line whose first field is not a unit name
// is dropped: even with --no-legend some versions still print a summary line
// such as "123 loaded units listed." and reading "123" as a unit would be
// worse than dropping it. First occurrence wins, as in the openrc parser.
func parseUnitRows(out string) map[string]row {
	rows := map[string]row{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || !isUnitName(f[0]) {
			continue
		}
		if _, dup := rows[f[0]]; dup {
			continue
		}
		rows[f[0]] = row{load: f[1], active: f[2], sub: f[3]}
	}
	return rows
}

// parseUnitFiles parses §6.1.2: UNIT FILE STATE [VENDOR PRESET]. Only the
// first two fields matter; the state is kept verbatim ("enabled-runtime" is
// what systemd printed).
func parseUnitFiles(out string) map[string]string {
	files := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !isUnitName(f[0]) {
			continue
		}
		if _, dup := files[f[0]]; dup {
			continue
		}
		files[f[0]] = f[1]
	}
	return files
}

// isUnitName is deliberately strict: a unit name has a dot, with something
// on both sides of it.
func isUnitName(s string) bool {
	i := strings.LastIndexByte(s, '.')
	return i > 0 && i < len(s)-1
}

// ---- small helpers -----------------------------------------------------

// activationKind names a trigger unit's kind from the suffix systemd gives it.
// A name that is none of the three is not an activation unit, whatever a
// listing said.
func activationKind(name string) string {
	for _, k := range []string{"socket", "timer", "path"} {
		if strings.HasSuffix(name, "."+k) {
			return k
		}
	}
	return ""
}

// triggersOf publishes §6.1's inventory half for the activation units.
//
// The listing §13 finding 2 already reads enumerates them (name, active, sub);
// one `systemctl show` over those names adds the unit-file state, the cgroup
// and — for a socket — the `Listen` values. It is the same call shape as the
// service batch, for the units the rule consults and never published: a
// consumer holding a `disabled` service that is nonetheless `active` needs the
// socket that starts it (§6.9's ssh case), and that row is here.
func triggersOf(ctx *engine.Context, activators map[string]row, files map[string]string,
	note func(string, ...any)) []trigger {
	out := []trigger{}
	// Union of the two sources, the way services[] is built: the runtime
	// listing knows the units systemd has loaded, the unit-file listing knows
	// the ones this host declares — an enabled timer nobody started yet is in
	// the second and not the first, and it is still a timer.
	union := map[string]bool{}
	// A template (`pg_dump@.timer`) is a unit *file*, never a unit: systemd
	// refuses it to `systemctl show`, and one refused name takes the whole
	// batch's properties with it — measured on a real host, where five
	// templates cost every socket its `listens[]`. The service half filters
	// them for the same reason (§6.1.2's template note).
	for _, table := range []map[string]row{activators} {
		for name := range table {
			if activationKind(name) != "" && !isTemplate(name) {
				union[name] = true
			}
		}
	}
	for name := range files {
		if activationKind(name) != "" && !isTemplate(name) {
			union[name] = true
		}
	}
	names := sortedKeys(union)
	if len(names) == 0 {
		return out
	}
	if len(names) > maxShowUnits {
		note("our own show budget (%d activation units) left %d unit(s) without properties: their triggers[] rows carry the listing's state and null elsewhere, and the cut is alphabetical",
			maxShowUnits, len(names)-maxShowUnits)
		names = names[:maxShowUnits]
	}
	sr := showDetails(ctx, names)
	for _, n := range sr.notes {
		note("%s", n)
	}
	if sr.err != nil {
		note("systemctl show did not answer for the activation units (%v): their rows carry the listing's state and null everywhere else",
			sr.err)
	}
	for _, name := range names {
		kind := activationKind(name)
		if kind == "" {
			continue
		}
		r := activators[name]
		t := trigger{
			Name:        name,
			Kind:        kind,
			ActiveState: stateOrNil(r.active),
			SubState:    stateOrNil(r.sub),
		}
		// list-unit-files knows the state of a unit systemd has not loaded:
		// the runtime listing is silent for it, the file listing is not.
		t.UnitFileState = stateOrNil(files[name])
		if det := sr.det[name]; det != nil {
			if det.ActiveState != "" {
				t.ActiveState = ptr(det.ActiveState)
			}
			if det.SubState != "" {
				t.SubState = ptr(det.SubState)
			}
			if det.UnitFileState != nil {
				t.UnitFileState = det.UnitFileState
			}
		}
		if ref := sr.refs[name]; ref != nil {
			t.ControlGroup = ref.controlGroup
			if kind == "socket" && len(ref.listens) > 0 {
				t.Listens = ref.listens
			}
		}
		if kind == "socket" && t.Listens == nil {
			// A socket with no Listen is odd but real (a unit still loading):
			// asked and empty is `[]`, never a missing key.
			t.Listens = []listen{}
		}
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// stateOrNil keeps §1.3's "empty is not a value" rule for a state string.
func stateOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return ptr(s)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	for _, k := range a {
		seen[k] = true
	}
	for _, k := range b {
		seen[k] = true
	}
	return sortedKeys(seen)
}

// ptr returns a pointer to a copy: fields are pointers because absent must
// never be confused with a value (SPECS.md §1.3).
func ptr[T any](v T) *T { return &v }

func ufsPtr(state string) *string {
	if state == "" {
		return nil
	}
	return ptr(state)
}
