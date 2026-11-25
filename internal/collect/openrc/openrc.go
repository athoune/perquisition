// Package openrc collects OpenRC runlevels and per-service state (SPECS.md §6.2).
//
// Source order follows the spec: /etc/runlevels is the truth for *should run*
// (files, no exec), `rc-status` is the truth for *is running* (one unprivileged
// exec), and /run/openrc state files are the fallback when that exec is
// unavailable (offline --root image, stripped PATH, minimal host).
//
// Two things this package knows so nothing has to rediscover them:
//
//   - SPECS.md §6.2 spells the flags `rc-status --no-color`, but OpenRC has no
//     such long option — only `-C` / `--nocolor` — and an unknown long option
//     exits with a usage error. The collector passes -C, plus -a (rc-status's
//     --all, the counterpart of the systemd collector's `list-units --all`) so
//     a single exec covers every runlevel and the dynamic groups instead of
//     only the current one.
//   - OpenRC keeps a completed oneshot marked "started" (unlike systemd), so
//     no oneshot exception is needed here: an enabled service reading
//     "stopped", "inactive", "failed", "crashed" or "unsupervised" is
//     genuinely not running.
//
// Anything whose state could not be established is never judged: it is counted
// in the result instead (SPECS.md §1.3, "facts are not guesses").
package openrc

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "openrc",
		Summary: "OpenRC runlevels and service state (Alpine)",
		// rc-status runs unprivileged (SPECS.md §7) and the /run/openrc
		// fallback reads an image, so neither Privileged nor RuntimeOnly.
		Priority: 50,
	}
}

// Paths inside the audited root. stateSource values for data.StateSource.
const (
	runlevelsDir  = "/etc/runlevels"
	svcDir        = "/run/openrc"
	softlevelFile = "softlevel"

	stateRCStatus  = "rc-status"
	stateRunOpenRC = "run_openrc"
	stateNone      = "none"
)

// initSystemName is the init_system value the prerequisite init collector
// publishes; detection is its job, not ours (SPECS.md §5).
const initSystemName = "openrc"

const (
	// maxDirEntries budgets every ReadDir this collector makes. A runlevel or
	// state directory holds at most one entry per service; the budget exists so
	// a crafted tree cannot turn the scan into an unbounded one (SPECS.md §1.4).
	maxDirEntries = 8192
	// maxCauseLookups caps `rc-service <unit> status` invocations per audit.
	// Every enabled service broken at once is exactly when the probe must not
	// spend its collector deadline on serial execs.
	maxCauseLookups = 5
	// causeTailLines is the tail kept of a status command's output.
	causeTailLines = 20
)

// deadStates is the "should run but doesn't" set (SPECS.md §6.2): an enabled
// service in one of these states is a violation. Transitions (starting,
// stopping, scheduled) are deliberately absent — a service mid-flight is not a
// finding — and unknown states never enter it.
var deadStates = map[string]bool{
	"stopped":      true,
	"inactive":     true,
	"failed":       true,
	"crashed":      true,
	"unsupervised": true,
}

// failedStates are always reported with a cause, enabled or not.
var failedStates = map[string]bool{
	"failed":       true,
	"crashed":      true,
	"unsupervised": true,
}

// knownStates is everything rc-status can print as a service state. Lines
// whose bracketed word is not in this set (" * Caching service dependencies
// ... [ ok ]") are chatter, not services.
var knownStates = map[string]bool{
	"started":      true,
	"stopped":      true,
	"starting":     true,
	"stopping":     true,
	"inactive":     true,
	"hotplugged":   true,
	"failed":       true,
	"scheduled":    true,
	"crashed":      true,
	"unsupervised": true,
	"wasinactive":  true,
}

type data struct {
	// CurrentRunlevel is /run/openrc/softlevel. Null when OpenRC never wrote
	// it — null means "the file did not answer", not "no runlevel".
	CurrentRunlevel *string `json:"current_runlevel"`
	// StateSource says where per-service state came from: rc-status (exec),
	// run_openrc (state files), or none (no runtime state at all).
	StateSource string `json:"state_source"`
	// Runlevels is the should-run set, straight from /etc/runlevels.
	Runlevels []runlevel `json:"runlevels"`
	// Services is the union of enabled services and everything the state
	// source knows about, sorted by name. State "" means unknown.
	Services []service `json:"services"`
	// Violations: enabled and in a dead state.
	Violations []finding `json:"should_run_violations"`
	// Failed: a bad state, enabled or not (crashed daemons are often the
	// unassigned manual ones).
	Failed []finding `json:"failed"`
}

// runlevel is one directory under /etc/runlevels. Entries are symlinks to
// /etc/init.d/*, except that a symlink resolving to a directory is a stacked
// runlevel (default/boot -> ../boot), not a service.
type runlevel struct {
	Name     string   `json:"name"`
	Services []string `json:"services"`
	Stacked  []string `json:"stacked"`
}

type service struct {
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Runlevels []string `json:"runlevels"`
	// State is the reported OpenRC state; "" when no source reported one.
	State string `json:"state"`
}

// finding is one entry of should_run_violations[] and of failed[]. Cause is
// the tail of `rc-service <name> status`; null when it could not be collected
// (budget, offline mode, missing binary).
type finding struct {
	Name      string   `json:"name"`
	Runlevels []string `json:"runlevels"`
	State     string   `json:"state"`
	Cause     *string  `json:"cause"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	if gate := initGate(ctx); gate != nil {
		return gate
	}

	out := data{
		StateSource: stateNone,
		Runlevels:   []runlevel{},
		Services:    []service{},
		Violations:  []finding{},
		Failed:      []finding{},
	}
	var stateDiag []string
	budgetMsg := ""

	// 1. Should-run set: files under /etc/runlevels, no exec (SPECS.md §6.2).
	scan, scanErr := scanRunlevels(ctx)
	levelsFound := scanErr == nil
	if levelsFound {
		out.Runlevels = scan.Levels
	}
	if scan.Truncated {
		budgetMsg = scanBudgetMsg()
	}

	// 2. softlevel is what OpenRC itself writes when it runs; it doubles as the
	// boot marker for the file fallback and as the current runlevel.
	softPath := path.Join(svcDir, softlevelFile)
	softRaw, softTruncated, softErr := ctx.Root.ReadFileLimited(softPath, 4096)
	booted := softErr == nil && !softTruncated
	if s := strings.TrimSpace(string(softRaw)); booted && s != "" {
		out.CurrentRunlevel = &s
	}

	// 3. Running state: rc-status first, /run/openrc second.
	var state map[string]string
	if ctx.Offline {
		stateDiag = append(stateDiag, "offline mode: rc-status is never executed against a mounted tree")
	} else {
		parsed, truncated, err := rcStatusState(ctx)
		if truncated && budgetMsg == "" {
			budgetMsg = "rc-status output exceeded the exec output cap"
		}
		switch {
		case err != nil:
			stateDiag = append(stateDiag, "rc-status failed: "+err.Error())
		case len(parsed) == 0 && levelsFound:
			// The command ran but nothing parseable came back: format drift,
			// not "this host has no services". Falling back is honest;
			// believing an empty parse would silently report zero violations.
			stateDiag = append(stateDiag, "rc-status output carried no parseable service line")
		default:
			state, out.StateSource = parsed, stateRCStatus
		}
	}
	if state == nil {
		markers, usable, truncated := fileState(ctx, booted)
		if truncated && budgetMsg == "" {
			budgetMsg = scanBudgetMsg()
		}
		if usable {
			state, out.StateSource = markers, stateRunOpenRC
		} else {
			stateDiag = append(stateDiag,
				svcDir+" is absent or unusable (it needs softlevel plus at least one service state directory)")
		}
	}

	// 4. Merge: union of enabled services and everything the state source knows.
	unknown := 0
	for _, name := range unionKeys(scan.Enabled, state) {
		levels := scan.Enabled[name]
		st, ok := state[name]
		if !ok && out.StateSource == stateRunOpenRC {
			// OpenRC's own default: in a booted RC_SVCDIR a service with no
			// marker is stopped (rc_service_state() answers the same way).
			st, ok = "stopped", true
		}
		if !ok {
			unknown++
		}
		out.Services = append(out.Services, service{
			Name:      name,
			Enabled:   levels != nil,
			Runlevels: copyStrings(levels),
			State:     st,
		})
		if !ok {
			continue // never judged on an absent fact
		}
		if levels != nil && deadStates[st] {
			out.Violations = append(out.Violations, finding{
				Name: name, Runlevels: copyStrings(levels), State: st,
			})
		}
		if failedStates[st] {
			out.Failed = append(out.Failed, finding{
				Name: name, Runlevels: copyStrings(levels), State: st,
			})
		}
	}

	// 5. Causes: one bounded round of `rc-service <unit> status` tails.
	causeNotes := collectCauses(ctx, &out)

	// 6. Assemble the primary reason; everything else becomes a note.
	var gaps []string
	if unknown > 0 {
		gaps = append(gaps, fmt.Sprintf("%d enabled service(s) have no reported state and were not judged", unknown))
	}
	if scan.Unreadable > 0 {
		gaps = append(gaps, fmt.Sprintf("%d runlevel directory(ies) could not be read", scan.Unreadable))
	}

	var res *engine.Result
	usedBudget, usedGaps := false, false
	switch {
	case !levelsFound && state == nil:
		parts := []string{}
		if scanErr != nil {
			parts = append(parts, "no "+runlevelsDir+": "+scanErr.Error())
		}
		parts = append(parts, stateDiag...)
		res = engine.Failed(engine.CodeNotFound, strings.Join(parts, "; "), nil)
	case state == nil:
		res = engine.Partial(engine.CodeNotFound,
			"runtime state unavailable: "+strings.Join(stateDiag, "; "), out)
	case !levelsFound:
		res = engine.Partial(engine.CodeNotFound, "no "+runlevelsDir+": "+scanErr.Error(), out)
	case budgetMsg != "":
		res = engine.Partial(engine.CodeBudget, budgetMsg, out)
		usedBudget = true
	case len(gaps) > 0:
		res = engine.Partial(engine.CodeIncomplete, strings.Join(gaps, "; "), out)
		usedGaps = true
	default:
		res = engine.OK(out)
	}

	// Notes: anything the primary message did not carry (SPECS.md §1.3 — an
	// unexplained partial is a silent gap).
	if state != nil {
		for _, d := range stateDiag {
			res = res.WithNote(d)
		}
	}
	if state != nil && out.StateSource == stateRunOpenRC {
		res = res.WithNote("file-based state cannot tell a crashed daemon from a started one (that needs rc-status)")
	}
	// A null current_runlevel is only honest if the reason reaches the reader:
	// "no runlevel" and "we could not read the file that names it" are
	// different facts (SPECS.md §1.3).
	if state != nil {
		switch {
		case softErr != nil:
			res = res.WithNotePath("softlevel is absent or unreadable: the current runlevel is unknown", softPath)
		case softTruncated:
			res = res.WithNotePath("softlevel exceeds its read budget: the current runlevel is unknown", softPath)
		case out.CurrentRunlevel == nil:
			res = res.WithNotePath("softlevel is empty: the current runlevel is unknown", softPath)
		}
	}
	if state != nil && (ctx.Root.Exists(path.Join(svcDir, "rc.starting")) || ctx.Root.Exists(path.Join(svcDir, "rc.stopping"))) {
		res = res.WithNote("runlevel transition in progress (rc.starting/rc.stopping): states may be transient")
	}
	if len(gaps) > 0 && !usedGaps {
		res = res.WithNote(strings.Join(gaps, "; "))
	}
	if budgetMsg != "" && !usedBudget {
		res = res.WithNote(budgetMsg)
	}
	for _, n := range causeNotes {
		res = res.WithNote(n)
	}
	return res
}

// initGate skips when the prerequisite init collector did not place this host
// on OpenRC (SPECS.md §5, §6.2). Detection is its job; guessing here would
// invent runlevel data on a systemd host.
func initGate(ctx *engine.Context) *engine.Result {
	if ctx.Facts == nil {
		return engine.Skipped(engine.CodeNotFound, "init system not detected")
	}
	switch sys := ctx.Facts.InitSystem(); sys {
	case initSystemName:
		return nil
	case "":
		return engine.Skipped(engine.CodeNotFound, "init system not detected")
	case "unknown":
		// The init collector answers "unknown" when it found no evidence
		// either way (SPECS.md §5). That is not the same fact as "not
		// OpenRC", and saying so would be the guess facts exist to prevent.
		return engine.Skipped(engine.CodeNotFound,
			"init system reported as unknown: cannot tell whether OpenRC is in use")
	case "busybox":
		// SPECS.md §6.2: legacy busybox init without OpenRC is a skip, with
		// sysvinit support explicitly out of scope for now.
		return engine.Skipped(engine.CodeUnsupported,
			"busybox init without OpenRC is not supported yet (legacy sysvinit-style host)")
	default:
		return engine.Skippedf(engine.CodeNotFound,
			"openrc is not the init system on this host (init_system=%s)", sys)
	}
}

// runlevelScan is the should-run set read from /etc/runlevels.
type runlevelScan struct {
	Levels []runlevel
	// Enabled maps a service name to the runlevels it is enabled in. Keys are
	// only ever ranged over after sorting; values are appended in runlevel
	// order, which ReadDir already sorted.
	Enabled    map[string][]string
	Truncated  bool
	Unreadable int
}

// scanRunlevels reads the two levels deep of /etc/runlevels. The error is
// about /etc/runlevels itself; an unreadable runlevel inside is counted, not
// fatal (SPECS.md §1.3: one permission error must not abort an audit).
func scanRunlevels(ctx *engine.Context) (runlevelScan, error) {
	scan := runlevelScan{Levels: []runlevel{}, Enabled: map[string][]string{}}
	entries, err := ctx.Root.ReadDir(runlevelsDir)
	if err != nil {
		return scan, err
	}
	if len(entries) > maxDirEntries {
		entries = entries[:maxDirEntries]
		scan.Truncated = true
	}
	for _, e := range entries {
		levelPath := path.Join(runlevelsDir, e.Name())
		if !ctx.Root.IsDir(levelPath) {
			continue // a stray file in /etc/runlevels is not a runlevel
		}
		level := runlevel{Name: e.Name(), Services: []string{}, Stacked: []string{}}
		svcEntries, err := ctx.Root.ReadDir(levelPath)
		if err != nil {
			scan.Unreadable++
			continue
		}
		if len(svcEntries) > maxDirEntries {
			svcEntries = svcEntries[:maxDirEntries]
			scan.Truncated = true
		}
		for _, se := range svcEntries {
			child := path.Join(levelPath, se.Name())
			if ctx.Root.IsDir(child) {
				level.Stacked = append(level.Stacked, se.Name())
				continue
			}
			// Includes dangling symlinks: an enabled service whose script was
			// deleted is a service (a broken one), not a stacked runlevel.
			level.Services = append(level.Services, se.Name())
			scan.Enabled[se.Name()] = append(scan.Enabled[se.Name()], e.Name())
		}
		scan.Levels = append(scan.Levels, level)
	}
	return scan, nil
}

// rcStatusState runs `rc-status -a -C` and parses its stdout. -C is
// --nocolor; combined with a non-tty stdout this guarantees plain
// " name ... [ state ]" lines (libeinfo falls back to the non-colour branch of
// _eend when isatty() is false, so no cursor-movement escapes either).
func rcStatusState(ctx *engine.Context) (map[string]string, bool, error) {
	res, err := ctx.Exec.Run(ctx, "rc-status", "-a", "-C")
	if err != nil {
		return nil, false, err
	}
	return parseRCStatus(string(res.Stdout)), res.Truncated, nil
}

// parseRCStatus turns rc-status output into service -> state. First
// occurrence wins, which makes the result deterministic; runlevel headers
// ("Runlevel: default", "Stacked Runlevel: boot") carry no state and are
// ignored on purpose — membership comes from /etc/runlevels, not from here.
func parseRCStatus(out string) map[string]string {
	state := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		open := strings.LastIndexByte(line, '[')
		closing := strings.LastIndexByte(line, ']')
		if open < 0 || closing < open {
			continue
		}
		inner := strings.Fields(line[open+1 : closing])
		if len(inner) == 0 {
			continue
		}
		st := strings.ToLower(inner[0])
		if !knownStates[st] {
			continue // e.g. " * Caching service dependencies ... [ ok ]"
		}
		name := strings.Fields(line[:open])
		if len(name) == 0 {
			continue
		}
		if _, dup := state[name[0]]; !dup {
			state[name[0]] = st
		}
	}
	return state
}

// fileState reads /run/openrc directly — the fallback for hosts and images
// where rc-status cannot run. It only answers when the tree proves OpenRC
// actually ran: softlevel must exist and at least one service state directory
// must be present. A bare touch of softlevel (a common container hack) would
// otherwise read as "every enabled service is stopped" and mass-produce
// violations.
//
// The returned map is a superset of rc-status's answer: names found in any
// state directory, classified the way rc-status's print_service() would.
func fileState(ctx *engine.Context, booted bool) (map[string]string, bool, bool) {
	if !booted {
		return nil, false, false
	}
	members := map[string]map[string]bool{}
	anyDir := false
	truncated := false
	for _, dir := range stateDirs {
		entries, err := ctx.Root.ReadDir(path.Join(svcDir, dir))
		if err != nil {
			continue
		}
		anyDir = true
		if len(entries) > maxDirEntries {
			entries = entries[:maxDirEntries]
			truncated = true
		}
		for _, e := range entries {
			m := members[e.Name()]
			if m == nil {
				m = map[string]bool{}
				members[e.Name()] = m
			}
			m[dir] = true
		}
	}
	if !anyDir {
		return nil, false, truncated
	}
	out := make(map[string]string, len(members))
	for _, name := range sortedKeys(members) {
		out[name] = classify(members[name])
	}
	return out, true, truncated
}

// stateDirs are RC_SVCDIR's service state directories. There is no "stopped"
// directory: stopped is the absence of a marker (rc_service_state() default).
var stateDirs = []string{
	"stopping", "starting", "inactive", "started",
	"scheduled", "failed", "hotplugged", "wasinactive",
}

// classify mirrors rc-status's print_service() precedence exactly: stopping,
// starting, inactive, started, scheduled, failed, else stopped. wasinactive
// and hotplugged are never printed by rc-status — they fall through to
// "stopped" there too.
func classify(m map[string]bool) string {
	switch {
	case m["stopping"]:
		return "stopping"
	case m["starting"]:
		return "starting"
	case m["inactive"]:
		return "inactive"
	case m["started"]:
		return "started"
	case m["scheduled"]:
		return "scheduled"
	case m["failed"]:
		return "failed"
	default:
		return "stopped"
	}
}

// collectCauses attaches `rc-service <name> status` tails to violations and
// failed services, bounded by maxCauseLookups. It never fails the collector:
// a missing binary, offline mode or a refused command all end as notes.
func collectCauses(ctx *engine.Context, out *data) []string {
	names := causeTargets(out)
	if len(names) == 0 {
		return nil
	}

	if ctx.Offline {
		return []string{"offline mode: causes not collected (rc-service is never executed against a mounted tree)"}
	}
	if _, err := ctx.Exec.LookPath("rc-service"); err != nil {
		return []string{"rc-service is not in the exec PATH: no causes collected"}
	}

	var notes []string
	collected, failed := 0, 0
	var lastErr error
	for i, name := range names {
		if i >= maxCauseLookups {
			notes = append(notes, fmt.Sprintf(
				"causes collected for %d of %d service(s) needing one (rc-service budget %d; failed services first)",
				collected, len(names), maxCauseLookups))
			break
		}
		cause, err := serviceCause(ctx, name)
		if err != nil {
			failed++
			lastErr = err
			continue
		}
		collected++
		attachCause(out, name, cause)
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("rc-service status failed for %d service(s): %v", failed, lastErr))
	}
	return notes
}

// causeTargets orders the services that deserve a cause, within the budget of
// maxCauseLookups. Failed and crashed services come first: the budget exists
// for the 3 a.m. case, and "a daemon is crashing" is that case — an enabled-
// but-stopped service further down the alphabet is not. Each group is sorted,
// so the cut is deterministic (SPECS.md §1.6) and the same host always keeps
// the same causes.
func causeTargets(out *data) []string {
	seen := make(map[string]bool)
	var names []string
	for _, list := range [][]finding{out.Failed, out.Violations} {
		group := make([]string, 0, len(list))
		for _, f := range list {
			if seen[f.Name] {
				continue // already counted under a more telling group
			}
			seen[f.Name] = true
			group = append(group, f.Name)
		}
		sort.Strings(group)
		names = append(names, group...)
	}
	return names
}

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

// serviceCause runs `rc-service <name> status` and keeps the tail of both
// streams: stopped prints on stdout, crashed on stderr (eerror), so a
// stdout-only capture would lose exactly the interesting case.
func serviceCause(ctx *engine.Context, name string) (string, error) {
	res, err := ctx.Exec.RunOpts(ctx, "rc-service", []string{name, "status"}, execx.Opts{
		// OpenRC's _status(): 0 started, 3 stopped, 4 stopping, 8 starting,
		// 16 inactive, 32 crashed; plus 1/2 for "does not exist" and script
		// errors, which are answers too ("service `x' does not exist").
		AllowExit: []int{0, 1, 2, 3, 4, 8, 16, 32},
	})
	if err != nil {
		return "", err
	}
	return tail(res.Stdout, res.Stderr), nil
}

// tail keeps the last causeTailLines lines of each non-empty stream.
func tail(stdout, stderr []byte) string {
	var parts []string
	for _, b := range [][]byte{stdout, stderr} {
		s := strings.TrimRight(string(b), "\n")
		if strings.TrimSpace(s) == "" {
			continue
		}
		lines := strings.Split(s, "\n")
		if len(lines) > causeTailLines {
			lines = lines[len(lines)-causeTailLines:]
		}
		parts = append(parts, strings.Join(lines, "\n"))
	}
	return strings.Join(parts, "\n")
}

// unionKeys returns the sorted union of two maps' keys, built only from
// sorted key lists: that is what keeps every array in data deterministic
// (SPECS.md §1.6).
func unionKeys(a map[string][]string, b map[string]string) []string {
	seen := map[string]bool{}
	for _, k := range sortedKeys(a) {
		seen[k] = true
	}
	for _, k := range sortedKeys(b) {
		seen[k] = true
	}
	return sortedKeys(seen)
}

func scanBudgetMsg() string {
	return fmt.Sprintf("directory scan hit its entry budget (%d entries per directory)", maxDirEntries)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// copyStrings returns a non-nil sorted copy: JSON arrays in data are never
// null and never depend on map iteration order.
func copyStrings(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}
