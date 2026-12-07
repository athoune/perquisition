// Package kernelmodules reports what the kernel has loaded and what it
// compiled in (SPECS.md §6.8).
//
// The two sources answer different questions: /proc/modules is the loader's
// view and only knows modules that were loaded (at boot or later), while
// /sys/module lists those plus every built-in module. A name present in
// /sys/module and absent from /proc/modules is built-in, and the collector
// says so explicitly rather than dropping it: "not in /proc/modules" does not
// mean "not present".
//
// Non-root is complete (SPECS.md §7): /proc/modules, /sys/module and the
// parameter files are world-readable on a standard host. Anything that is not
// degrades to partial with a machine-readable reason instead of pretending —
// and a host with no module view at all is a *skip*, not an error: a kernel
// built without CONFIG_MODULES never creates /proc/modules, and calling that a
// failure is blaming the host for a fact (the live host that asked for this).
package kernelmodules

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// Budgets (SPECS.md §1.4). Nothing here walks, but every read is bounded.
const (
	// maxValueBytes is the §6.8 bound: a parameter value larger than 4 KB is
	// skipped rather than buffered. It is a documented bound, so a skipped
	// value is a note and a counter, not a degraded status.
	maxValueBytes = 4 << 10
	// maxParams bounds the number of parameter values read per audit.
	maxParams = 20_000
)

// maxModules bounds the /sys/module listing. The kernel caps the module count
// long before this; the cap exists so a hostile tree cannot make the probe
// allocate without limit. It is a var, like maxProcModules, so a test can
// exercise the cap without committing a 10 000-entry fixture.
var maxModules = 10_000

// maxProcModules is the read budget for /proc/modules. It is a var so a test
// can exercise truncation without committing a 4 MiB fixture.
var maxProcModules int64 = 4 << 20

// Reasons are ranked so a result carries the most telling explanation when
// several things went wrong: input we could not understand beats input we
// stopped reading, which beats input the user may not read, which beats a
// subsystem that is simply absent.
const (
	rankParse = iota + 1
	rankBudget
	rankPermission
	rankIncomplete
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "kernelmodules",
		Summary:     "Loaded and built-in kernel modules with parameters",
		RuntimeOnly: true,
		Privileged:  false,
		Priority:    50,
	}
}

// reason is one degradation. The first one after ranking becomes the result's
// Error; the others are attached as notes, because several simultaneous
// problems are still several problems (SPECS.md §1.3).
type reason struct {
	rank int
	code engine.Code
	msg  string
}

type data struct {
	// Modules is every module the kernel exposes, sorted by name: the loaded
	// ones from /proc/modules plus the built-in ones only /sys/module knows.
	Modules []module `json:"modules"`
	// LoadedCount and BuiltInCount cross-check the split: a consumer must not
	// have to count array entries to notice a source went missing. They are
	// null when /proc/modules could not be read: a kernel built without
	// CONFIG_MODULES does not create the file at all, and the split is then
	// exactly the fact the missing loader view would have stated (SPECS.md §6.8).
	LoadedCount  *int `json:"loaded_count"`
	BuiltInCount *int `json:"built_in_count"`
	// ParametersSkipped counts values above the 4 KB bound of §6.8.
	ParametersSkipped int `json:"parameters_skipped_too_large"`
	// ParametersUnreadable counts parameter files or directories this user
	// may not read.
	ParametersUnreadable int `json:"parameters_unreadable"`
	// MalformedProcLines counts /proc/modules lines that did not parse and
	// were dropped: a parser that silently swallows lines is a security lie.
	MalformedProcLines int `json:"malformed_proc_lines"`
}

type module struct {
	Name string `json:"name"`
	// BuiltIn is the §6.8 distinction: true when /sys/module knows the name
	// and /proc/modules does not — the kernel compiled it in — and false when
	// the loader listed it. Null when the loader view was unreadable: sysfs
	// names the module, nothing states whether it was loaded, and an attribute
	// layout is not a statement (the `coresize` temptation, refused in §6.8).
	BuiltIn *bool `json:"built_in"`
	// SizeBytes, RefCount, State and UsedBy come from /proc/modules. They are
	// null for built-in modules: the loader never recorded a load for code
	// the kernel was born with. Null means "not applicable", never 0.
	SizeBytes *uint64 `json:"size_bytes"`
	RefCount  *int64  `json:"refcount"`
	State     *string `json:"state"`
	// UsedBy is null for built-in modules (the kernel does not report their
	// dependents) and [] for a loaded module that nothing depends on: "none"
	// and "unknown" are different facts (SPECS.md §3).
	UsedBy []string `json:"used_by"`
	// Parameters are the values under /sys/module/<name>/parameters, sorted
	// by name. null = not readable here (or budget exhausted before the
	// scan), [] = the module has no parameters.
	Parameters []parameter `json:"parameters"`
}

type parameter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	procMods, malformed, truncated, procErr := readProcModules(ctx)
	sysNames, sysOverBudget, sysErr := readSysModules(ctx)

	if procErr != nil && sysErr != nil {
		// Neither source answers: there is no module view on this host. A
		// kernel built without CONFIG_MODULES does not create /proc/modules,
		// and that is a fact about the host, not a failure of the probe — the
		// live host that produced this branch answered error/not_found for a
		// legitimate absence (SPECS.md §6.8).
		return engine.Skippedf(engine.CodeNotFound,
			"no kernel module view on this host: /proc/modules (%s) and /sys/module (%s) are both unreadable",
			errReason(procErr), errReason(sysErr))
	}
	if procErr == nil && len(procMods) == 0 && malformed > 0 {
		return engine.Failed(engine.CodeParseFailed,
			fmt.Sprintf("/proc/modules could not be understood: none of its %d lines parsed", malformed), nil)
	}
	// loaderKnown is the §6.8 split of three trees: the loader view answered
	// (present, possibly empty), it is missing while sysfs answers, or neither
	// answered (returned above). Only the first may state what is loaded.
	loaderKnown := procErr == nil

	out := data{
		Modules:            make([]module, 0, len(procMods)+len(sysNames)),
		MalformedProcLines: malformed,
	}
	if loaderKnown {
		loaded := len(procMods)
		out.LoadedCount = &loaded
	}
	var reasons []reason
	var notes []string
	if !loaderKnown {
		reasons = append(reasons, reason{rankIncomplete, engine.CodeIncomplete, fmt.Sprintf(
			"/proc/modules is not readable (%s): which modules are loaded, and the loaded modules' size, refcount, state and dependents, are unknown; the sysfs rows are published with built_in null",
			errReason(procErr))})
	}
	if malformed > 0 {
		reasons = append(reasons, reason{rankParse, engine.CodeParseFailed,
			fmt.Sprintf("%d malformed lines in /proc/modules were dropped", malformed)})
	}
	if n := missingRefcounts(procMods); n > 0 {
		// The null is the host's fact, not a limit of ours, so it is named
		// once here instead of leaving a reader to wonder which of the two
		// produced it.
		notes = append(notes, fmt.Sprintf(
			"the kernel printed no refcount for %d loaded module(s) (the `-` column of /proc/modules): refcount is null for them, never 0",
			n))
	}
	if truncated {
		reasons = append(reasons, reason{rankBudget, engine.CodeBudget,
			fmt.Sprintf("/proc/modules was cut at the %d-byte read budget: module counts are a lower bound", maxProcModules)})
	}

	sysSet := make(map[string]bool, len(sysNames))
	for _, name := range sysNames {
		sysSet[name] = true
	}
	if sysErr != nil {
		reasons = append(reasons, reason{rankIncomplete, engine.CodeIncomplete,
			"/sys/module is not readable: built-in modules and all parameters are unknown"})
	}
	if sysOverBudget {
		reasons = append(reasons, reason{rankBudget, engine.CodeBudget,
			fmt.Sprintf("/sys/module listing was cut at the %d-module budget", maxModules)})
	}

	out.Modules = append(out.Modules, procMods...)
	inProc := make(map[string]bool, len(procMods))
	for _, m := range procMods {
		inProc[m.Name] = true
	}
	// Present in /sys/module, absent from /proc/modules: built-in (§6.8). With
	// no loader view, the name is published and the split is not claimed.
	builtIns := 0
	for _, name := range sysNames {
		if inProc[name] {
			continue
		}
		if loaderKnown {
			builtIn := true
			out.Modules = append(out.Modules, module{Name: name, BuiltIn: &builtIn})
			builtIns++
		} else {
			out.Modules = append(out.Modules, module{Name: name})
		}
	}
	if loaderKnown {
		out.BuiltInCount = &builtIns
	}
	sort.Slice(out.Modules, func(i, j int) bool { return out.Modules[i].Name < out.Modules[j].Name })

	// Loaded but invisible in sysfs: their parameters cannot be collected.
	// Two different causes, two different sentences: a name the kernel really
	// does not expose (should not happen on a live host) is not the same fact
	// as a name that fell outside a listing we cut ourselves — claiming the
	// first when the second is true is the misattribution this collector
	// exists to avoid (SPECS.md §1.3).
	if sysErr == nil {
		var missing []string
		for _, m := range procMods {
			if !sysSet[m.Name] {
				missing = append(missing, m.Name)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			switch {
			case sysOverBudget:
				notes = append(notes, fmt.Sprintf(
					"%d loaded modules fall outside the /sys/module listing, which stopped at the %d-module budget: their parameters are unknown: %s",
					len(missing), maxModules, joinNames(missing, 5)))
			default:
				notes = append(notes, fmt.Sprintf(
					"%d loaded modules have no /sys/module entry, their parameters are unknown: %s",
					len(missing), joinNames(missing, 5)))
			}
		}
	}

	// Parameters, one sysfs directory per module, across a shared budget.
	budget := 0
	budgetHit := false
	var unreadable []unreadableEntry
	for i := range out.Modules {
		if !sysSet[out.Modules[i].Name] {
			continue
		}
		if budget >= maxParams {
			budgetHit = true
			break
		}
		scan := readParameters(ctx, out.Modules[i].Name, &budget)
		out.ParametersSkipped += scan.tooLarge
		unreadable = append(unreadable, scan.unreadable...)
		if scan.stopped {
			// Leave this module's parameters null: a half-scanned list
			// reads like a complete one, which is exactly the silent gap
			// §1.3 forbids.
			budgetHit = true
			break
		}
		out.Modules[i].Parameters = scan.values
	}
	if budgetHit {
		reasons = append(reasons, reason{rankBudget, engine.CodeBudget,
			fmt.Sprintf("parameter budget of %d values exhausted: remaining modules report no parameters", maxParams)})
	}
	if len(unreadable) > 0 {
		out.ParametersUnreadable = len(unreadable)
		code, msg := unreadableReason(unreadable)
		reasons = append(reasons, reason{rankPermission, code, msg})
	}
	if out.ParametersSkipped > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d parameter values over the %d-byte bound were skipped (SPECS.md §6.8)",
			out.ParametersSkipped, maxValueBytes))
	}

	if len(reasons) == 0 {
		res := engine.OK(out)
		for _, n := range notes {
			res = res.WithNote(n)
		}
		return res
	}
	ranked := rankReasons(reasons)
	res := engine.Partial(ranked[0].code, ranked[0].msg, out)
	for _, r := range ranked[1:] {
		res = res.WithNote(r.msg)
	}
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// rankReasons orders explanations from the most telling to the least. Today's
// append order happens to already be ranked, but that is an accident of the
// call sites: the sort is what makes "the most telling reason becomes the
// error, the others become notes" a contract, and it is tested on
// deliberately unordered input.
func rankReasons(reasons []reason) []reason {
	out := append([]reason(nil), reasons...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].rank < out[j].rank })
	return out
}

// readProcModules parses /proc/modules, one line per loaded module:
//
//	name size refcount used-by state [address]
//
// used-by is a comma-separated list without spaces, or "-" when nothing
// depends on the module. Trailing fields (the address, kernel flags) are
// ignored: they vary per boot and must not enter the output (SPECS.md §1.6).
// When maxProcModules cut the read, the trailing fragment of the last line is
// dropped before parsing: a piece of a line is not a line.
// missingRefcounts counts loaded modules whose refcount the kernel printed as
// `-`: null for each of them, and a note's job to explain once.
func missingRefcounts(mods []module) int {
	n := 0
	for _, m := range mods {
		if m.RefCount == nil {
			n++
		}
	}
	return n
}

func readProcModules(ctx *engine.Context) (mods []module, malformed int, truncated bool, err error) {
	b, truncated, err := ctx.Root.ReadFileLimited("/proc/modules", maxProcModules)
	if err != nil {
		return nil, 0, false, err
	}
	lines := strings.Split(string(b), "\n")
	if truncated && len(lines) > 0 && lines[len(lines)-1] != "" {
		// Our own budget cut the last line short: that fragment is a piece
		// of a line, not a line. Parsing it would report a state of "Liv"
		// as fact, or count it as malformed and blame the kernel's file for
		// a cut we made — the budget reason already says what happened.
		lines = lines[:len(lines)-1]
	}
	mods = []module{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			malformed++
			continue
		}
		size, errSize := strconv.ParseUint(fields[1], 10, 64)
		if errSize != nil {
			malformed++
			continue
		}
		// A `-` in the refcount column is the kernel's own spelling for "I do
		// not track references for this module": Docker Desktop's build prints
		// it for its out-of-tree modules, and a file where *every* line says
		// it still names five modules with their sizes and their states.
		// Null, never 0 — 0 would be a claim about references the kernel
		// declined to state (§1.3), and calling the line malformed threw the
		// names away instead (AGENTS rule 8: the unparsable fragment is ours
		// to describe, not the host's file to be judged).
		var refcount *int64
		if fields[2] != "-" {
			v, errRef := strconv.ParseInt(fields[2], 10, 64)
			if errRef != nil {
				malformed++
				continue
			}
			refcount = &v
		}
		var usedBy []string
		if fields[3] == "-" {
			usedBy = []string{} // reported with no dependents: [] not null
		} else {
			usedBy = strings.Split(fields[3], ",")
			sort.Strings(usedBy)
		}
		state := fields[4]
		loaded := false
		mods = append(mods, module{
			Name:      fields[0],
			BuiltIn:   &loaded,
			SizeBytes: &size,
			RefCount:  refcount,
			State:     &state,
			UsedBy:    usedBy,
		})
	}
	return mods, malformed, truncated, nil
}

// readSysModules lists the names under /sys/module. ReadDir output is already
// sorted by the root (SPECS.md §1.6); overBudget reports the module-count cap.
func readSysModules(ctx *engine.Context) (names []string, overBudget bool, err error) {
	entries, err := ctx.Root.ReadDir("/sys/module")
	if err != nil {
		return nil, false, err
	}
	names = make([]string, 0, len(entries))
	for _, e := range entries {
		if len(names) >= maxModules {
			return names, true, nil
		}
		// Module entries are directories. A symlink is tolerated because a
		// distribution may link one; anything else is not a module.
		if e.IsDir() || (e.Type()&fs.ModeSymlink != 0 && ctx.Root.IsDir("/sys/module/"+e.Name())) {
			names = append(names, e.Name())
		}
	}
	return names, false, nil
}

// unreadableEntry is one parameter path the probe could not read.
//
// Ref is `module/parameter` below `/sys/module` — never an absolute host
// path: a path that varies with the audited root tells a reader of the report
// nothing (AGENTS.md rule 5), while the pair points straight at the file an
// operator has to look at. Reason is the errno alone ("permission denied"),
// not the whole error, which repeats the path. Permission records what the
// kernel actually said, because "not readable by this user" is a claim about
// the cause and a read that failed for another reason is not privilege.
type unreadableEntry struct {
	Ref        string
	Reason     string
	Permission bool
}

// errReason is the cause an error carries, without its path.
func errReason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// unreadableReason explains one batch of unreadable parameter paths: the code
// follows the evidence (permission_denied only when every failure was one),
// and the paths are named — a count is not a diagnosis, and the old message
// "1 module parameter entries are not readable by this user" left the
// operator grepping /sys by hand.
func unreadableReason(entries []unreadableEntry) (engine.Code, string) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Ref < entries[j].Ref })

	allPermission := true
	kinds := map[string]bool{}
	refs := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.Permission {
			allPermission = false
			kinds[e.Reason] = true
		}
		refs = append(refs, e.Ref)
	}

	if allPermission {
		return engine.CodePermission, fmt.Sprintf(
			"%d module parameter entries are not readable by this user: %s",
			len(entries), joinNames(refs, 5))
	}
	// Not a privilege problem: say what failed instead of blaming the user.
	reasons := make([]string, 0, len(kinds))
	for k := range kinds {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	return engine.CodeIncomplete, fmt.Sprintf(
		"%d module parameter entries could not be read (%s): %s",
		len(entries), strings.Join(reasons, ", "), joinNames(refs, 5))
}

// paramScan is one module's parameter directory. values is nil only when the
// directory itself could not be read (unknown); an empty non-nil slice means
// the module has no parameters.
type paramScan struct {
	values     []parameter
	tooLarge   int
	unreadable []unreadableEntry
	stopped    bool
}

// readParameters reads /sys/module/<name>/parameters through the shared
// budget. Values over maxValueBytes are skipped by design (§6.8); a path that
// cannot be read is kept with its error so the gap reaches the envelope
// instead of disappearing behind a count.
func readParameters(ctx *engine.Context, name string, budget *int) paramScan {
	dir := "/sys/module/" + name + "/parameters"
	entries, err := ctx.Root.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return paramScan{values: []parameter{}} // no parameters: an answer, not a gap
		}
		return paramScan{unreadable: []unreadableEntry{{
			Ref:        name + "/parameters",
			Reason:     errReason(err),
			Permission: errors.Is(err, fs.ErrPermission),
		}}}
	}

	out := paramScan{values: []parameter{}}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if *budget >= maxParams {
			out.stopped = true
			out.values = nil
			return out
		}
		*budget++
		b, truncated, err := ctx.Root.ReadFileLimited(dir+"/"+e.Name(), maxValueBytes)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // raced with an unload: the module simply left
			}
			out.unreadable = append(out.unreadable, unreadableEntry{
				Ref:        name + "/" + e.Name(),
				Reason:     errReason(err),
				Permission: errors.Is(err, fs.ErrPermission),
			})
			continue
		}
		if truncated {
			out.tooLarge++
			continue
		}
		out.values = append(out.values, parameter{
			Name:  e.Name(),
			Value: strings.TrimSpace(string(b)),
		})
	}
	sort.Slice(out.values, func(i, j int) bool { return out.values[i].Name < out.values[j].Name })
	return out
}

// joinNames renders at most n names for a human note: notes are context, not
// data (SPECS.md §3), so one long list must not flood the envelope.
func joinNames(names []string, n int) string {
	if len(names) > n {
		return strings.Join(names[:n], ", ") + fmt.Sprintf(" and %d more", len(names)-n)
	}
	return strings.Join(names, ", ")
}
