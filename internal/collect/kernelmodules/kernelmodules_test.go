package kernelmodules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// Two loaded modules: one with no dependents, one with two (listed in kernel
// order, which the collector must sort).
const procModulesFixture = `ext4 458752 1 - Live 0xffffffffc0234000
nf_conntrack 172032 2 xt_conntrack,iptable_filter Live 0xffffffffc01f5000
`

func TestLoadedAndBuiltInModulesAreDistinguished(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules":                                procModulesFixture,
		"/sys/module/ext4/parameters/debug":            "N\n",
		"/sys/module/nf_conntrack/parameters/hashsize": "16384\n",
		// usbcore exists only in /sys/module: the kernel built it in.
		"/sys/module/usbcore/parameters/usbfs_snoop": "Y\n",
	})

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)

	if deref(out.LoadedCount) != 2 || deref(out.BuiltInCount) != 1 {
		t.Fatalf("counts = %s loaded / %s built-in", show(out.LoadedCount), show(out.BuiltInCount))
	}
	if len(out.Modules) != 3 {
		t.Fatalf("got %d modules, want 3 (sorted by name)", len(out.Modules))
	}
	for i, want := range []string{"ext4", "nf_conntrack", "usbcore"} {
		if out.Modules[i].Name != want {
			t.Fatalf("modules[%d] = %q, want %q (output must be sorted)", i, out.Modules[i].Name, want)
		}
	}

	ext4 := out.Modules[0]
	if ext4.BuiltIn == nil || *ext4.BuiltIn {
		t.Error("ext4 comes from /proc/modules: it is loaded, not built-in")
	}
	if ext4.SizeBytes == nil || *ext4.SizeBytes != 458752 {
		t.Errorf("size_bytes = %v, want 458752", ext4.SizeBytes)
	}
	if ext4.RefCount == nil || *ext4.RefCount != 1 {
		t.Errorf("refcount = %v, want 1", ext4.RefCount)
	}
	if ext4.State == nil || *ext4.State != "Live" {
		t.Errorf("state = %v, want Live", ext4.State)
	}
	if ext4.UsedBy == nil || len(ext4.UsedBy) != 0 {
		t.Errorf("used_by = %v, want [] (no dependents is a fact, not unknown)", ext4.UsedBy)
	}
	if len(ext4.Parameters) != 1 || ext4.Parameters[0].Value != "N" {
		t.Errorf("parameters = %+v", ext4.Parameters)
	}

	nf := out.Modules[1]
	if nf.UsedBy == nil || len(nf.UsedBy) != 2 ||
		nf.UsedBy[0] != "iptable_filter" || nf.UsedBy[1] != "xt_conntrack" {
		t.Errorf("used_by = %v, want sorted [iptable_filter xt_conntrack]", nf.UsedBy)
	}

	usbcore := out.Modules[2]
	if usbcore.BuiltIn == nil || !*usbcore.BuiltIn {
		t.Error("a /sys/module-only name must be reported as built-in (SPECS.md §6.8)")
	}
	if usbcore.SizeBytes != nil || usbcore.RefCount != nil || usbcore.State != nil || usbcore.UsedBy != nil {
		t.Errorf("built-in module must carry nulls, got %+v", usbcore)
	}
	if len(usbcore.Parameters) != 1 || usbcore.Parameters[0].Name != "usbfs_snoop" {
		t.Errorf("built-in parameters = %+v", usbcore.Parameters)
	}

	// Null vs empty is the contract with Phase 2: marshal it, do not trust
	// the struct alone.
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	js := string(b)
	for _, want := range []string{`"size_bytes":null`, `"used_by":null`, `"used_by":[]`, `"built_in":true`} {
		if !strings.Contains(js, want) {
			t.Errorf("output lacks %s: %s", want, js)
		}
	}
}

// Neither source: there is no module view on this host, and a probe that
// answered "nothing to read" has not failed. A kernel without CONFIG_MODULES
// has no /proc/modules at all, which is what the first live module-less host
// produced (SPECS.md §6.8): the old code called it an error.
func TestNoModuleViewIsASkip(t *testing.T) {
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want skipped/not_found", res.Status, res.Error)
	}
	for _, want := range []string{"/proc/modules", "/sys/module"} {
		if !strings.Contains(res.Error.Message, want) {
			t.Errorf("message %q does not name %s", res.Error.Message, want)
		}
	}
}

// The loader view is missing but sysfs answers: every name is published, the
// split is not claimed, and the parameters are still collected. A kernel
// without CONFIG_MODULES is this tree; so is a procfs that hides the file, and
// the two are deliberately not told apart (SPECS.md §6.8).
func TestSysfsWithoutLoaderViewIsPartialAndNullSplit(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/usbcore/parameters/usbfs_snoop": "N\n",
		"/sys/module/ext4/parameters/debug":          "0\n",
	})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "/proc/modules") {
		t.Errorf("message %q does not name the missing source", res.Error.Message)
	}
	out := res.Data.(data)
	if out.LoadedCount != nil || out.BuiltInCount != nil {
		t.Errorf("counts = %v/%v, want null: the split is the loader view's to state",
			out.LoadedCount, out.BuiltInCount)
	}
	if len(out.Modules) != 2 {
		t.Fatalf("modules = %+v, want the two sysfs names", out.Modules)
	}
	for _, m := range out.Modules {
		if m.BuiltIn != nil {
			t.Errorf("%s: built_in = %v, want null", m.Name, *m.BuiltIn)
		}
		if m.SizeBytes != nil || m.State != nil || m.UsedBy != nil {
			t.Errorf("%s: loader fields = %+v, want null", m.Name, m)
		}
		if m.Parameters == nil {
			t.Errorf("%s: parameters are readable and must be published", m.Name)
		}
	}
}

func deref(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

func show(p *int) string {
	if p == nil {
		return "null"
	}
	return strconv.Itoa(*p)
}

func TestMissingSysModuleIsPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules": "ext4 458752 1 - Live 0x0\n",
	})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	if deref(out.LoadedCount) != 1 || deref(out.BuiltInCount) != 0 {
		t.Errorf("counts = %s/%s", show(out.LoadedCount), show(out.BuiltInCount))
	}
	if out.Modules[0].Parameters != nil {
		t.Errorf("parameters must be null when /sys/module is unreadable, got %+v",
			out.Modules[0].Parameters)
	}
}

// A loaded module missing from an otherwise readable /sys/module is a race or
// a restriction, not a fatal error: the parameters are unknown, and the note
// says which modules are affected.
func TestLoadedModuleWithoutSysfsEntryIsNoted(t *testing.T) {
	// nf_conntrack is loaded but has no /sys/module entry in this fixture.
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules":                     procModulesFixture,
		"/sys/module/ext4/parameters/debug": "N\n",
	})

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if !hasNote(res, "no /sys/module entry") {
		t.Errorf("missing orphaned-module note: %v", res.Notes)
	}
	out := res.Data.(data)
	if out.Modules[0].Parameters == nil {
		t.Error("ext4 is in sysfs: its parameters must be read")
	}
	if out.Modules[1].Parameters != nil {
		t.Error("nf_conntrack has no sysfs entry: parameters must stay null")
	}
}

func TestOversizedParameterValueIsSkipped(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules":                   "ext4 458752 1 - Live 0x0\n",
		"/sys/module/ext4/parameters/big": strings.Repeat("x", maxValueBytes+1),
	})

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	// The 4 KB bound is documented design (§6.8): a note and a counter, not
	// a degraded status.
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.ParametersSkipped != 1 {
		t.Errorf("parameters_skipped_too_large = %d, want 1", out.ParametersSkipped)
	}
	if len(out.Modules[0].Parameters) != 0 {
		t.Errorf("the oversized value must not be buffered: %+v", out.Modules[0].Parameters)
	}
	if !hasNote(res, "skipped") {
		t.Errorf("missing skip note: %v", res.Notes)
	}
}

func TestUnreadableParameterDegradesToPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file: permission cannot be simulated")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules":                      "ext4 458752 1 - Live 0x0\n",
		"/sys/module/ext4/parameters/secret": "value\n",
	})
	secret := filepath.Join(dir, "sys", "module", "ext4", "parameters", "secret")
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	// The entry is named, not counted: "1 module parameter entries are not
	// readable" told an operator nothing about which file to look at.
	if !strings.Contains(res.Error.Message, "ext4/secret") {
		t.Errorf("message must name the unreadable entry: %q", res.Error.Message)
	}
	out := res.Data.(data)
	if out.ParametersUnreadable != 1 {
		t.Errorf("parameters_unreadable = %d, want 1", out.ParametersUnreadable)
	}
	if deref(out.LoadedCount) != 1 || out.Modules[0].SizeBytes == nil {
		t.Error("the readable data must still be delivered with the partial result")
	}
}

// A read that fails for a reason other than privilege is not a privilege
// problem: the code follows the evidence, and the message says what failed
// instead of blaming the user (AGENTS.md rule 8).
func TestUnreadableDirectoryIsIncompleteNotPermission(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules":           "ext4 458752 1 - Live 0x0\n",
		"/sys/module/ext4/notdir": "x\n",
	})
	// /sys/module/ext4/parameters points at a regular file: readdir then
	// fails with ENOTDIR on any POSIX system, root or not.
	enginetest.Symlink(t, dir, "/sys/module/ext4/notdir", "/sys/module/ext4/parameters")

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "ext4/parameters") {
		t.Errorf("message must name the path that failed: %q", res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "could not be read") {
		t.Errorf("a non-permission failure must not be reported as permission: %q", res.Error.Message)
	}
	out := res.Data.(data)
	if out.ParametersUnreadable != 1 {
		t.Errorf("parameters_unreadable = %d, want 1", out.ParametersUnreadable)
	}
	if deref(out.LoadedCount) != 1 {
		t.Error("the readable data must still be delivered with the partial result")
	}
}

func TestMalformedProcLinesDegradeToPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules": "ext4 458752 1 - Live 0x0\ngarbage line\n",
	})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("got %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.MalformedProcLines != 1 {
		t.Errorf("malformed_proc_lines = %d, want 1", out.MalformedProcLines)
	}
	if deref(out.LoadedCount) != 1 || out.Modules[0].Name != "ext4" {
		t.Errorf("the parseable module must survive: %+v", out.Modules)
	}
}

// A /proc/modules where nothing parses means the format is not what we think:
// no usable data at all is an error, not a partial success.
func TestWhollyUnparsableProcModulesIsAnError(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules": "one two three four five six\n",
	})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusError || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("got %s/%v, want error/parse_error", res.Status, res.Error)
	}
}

func TestProcModulesTruncationIsABudgetStop(t *testing.T) {
	old := maxProcModules
	// Budget lands inside the second line: the first line fits whole, the
	// fragment of the second must not be reported at all.
	maxProcModules = int64(len("ext4 458752 1 - Live 0x0\n") + 5)
	t.Cleanup(func() { maxProcModules = old })

	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules": "ext4 458752 1 - Live 0x0\nnf_conntrack 1 - Live 0x0\n",
	})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	out := res.Data.(data)
	if deref(out.LoadedCount) != 1 || out.Modules[0].Name != "ext4" {
		t.Errorf("the lines that did fit must be reported: %+v", out.Modules)
	}
}

// Our own budget cut /proc/modules mid-line. The fragment must be dropped:
// parsed as-is, "... iptable_filter Liv" would come back as a module in state
// "Liv", and counted as malformed it would blame the kernel's file for a cut
// we made ourselves — the budget reason is the true one.
func TestFragmentFromBudgetCutIsDroppedNotParsed(t *testing.T) {
	old := maxProcModules
	// Cut inside the second line's state field, right after "Liv".
	maxProcModules = int64(strings.Index(procModulesFixture, "Live 0xffffffffc01f5000") + 3)
	t.Cleanup(func() { maxProcModules = old })

	dir := enginetest.Tree(t, map[string]string{"/proc/modules": procModulesFixture})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.MalformedProcLines != 0 {
		t.Errorf("malformed_proc_lines = %d: our own cut is a budget stop, not a kernel error",
			out.MalformedProcLines)
	}
	if deref(out.LoadedCount) != 1 || out.Modules[0].Name != "ext4" {
		t.Errorf("only the intact line must be reported: %+v", out.Modules)
	}
	if st := out.Modules[0].State; st == nil || *st != "Live" {
		t.Errorf("state = %v, want Live", st)
	}
}

// The ranking is a contract, not an accident of append order: feed it the
// reasons backwards and the most telling explanation must still come first.
// It also documents that today's call sites happen to append in rank order,
// which is why only this direct test can catch a regression in the sort.
func TestRankReasonsPutsTheMostTellingFirst(t *testing.T) {
	reasons := []reason{
		{rankIncomplete, engine.CodeIncomplete, "sysfs listing unavailable"},
		{rankPermission, engine.CodePermission, "parameter unreadable"},
		{rankBudget, engine.CodeBudget, "read budget hit"},
		{rankParse, engine.CodeParseFailed, "line unparsable"},
	}
	got := rankReasons(reasons)
	want := []engine.Code{
		engine.CodeParseFailed, engine.CodeBudget, engine.CodePermission, engine.CodeIncomplete,
	}
	for i, code := range want {
		if got[i].code != code {
			t.Fatalf("rank %d = %s, want %s", i, got[i].code, code)
		}
	}
	if reasons[0].code != engine.CodeIncomplete {
		t.Error("rankReasons must not reorder the caller's slice in place")
	}
}

// Two simultaneous problems: our budget cut /proc/modules (rank budget) and
// /sys/module is unreadable (rank incomplete). The envelope must carry the
// budget as the error and the sysfs gap as a note, not the reverse.
func TestBudgetReasonOutranksMissingSysModule(t *testing.T) {
	old := maxProcModules
	maxProcModules = int64(strings.Index(procModulesFixture, "Live 0xffffffffc01f5000") + 3)
	t.Cleanup(func() { maxProcModules = old })

	dir := enginetest.Tree(t, map[string]string{"/proc/modules": procModulesFixture})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if !hasNote(res, "/sys/module is not readable") {
		t.Errorf("the sysfs gap must survive as a note: %v", res.Notes)
	}
}

// A capped /sys/module listing is a cut we made, not proof that a loaded
// module is absent from sysfs. The note must say "outside the listing", never
// "has no /sys/module entry" (SPECS.md §1.3).
func TestCappedSysModuleListingDoesNotClaimAbsence(t *testing.T) {
	old := maxModules
	maxModules = 2
	t.Cleanup(func() { maxModules = old })

	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules":                "zzz 458752 1 - Live 0x0\n",
		"/sys/module/aaa/parameters/x": "1\n",
		"/sys/module/bbb/parameters/y": "2\n",
		"/sys/module/ccc/parameters/z": "3\n",
	})

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if hasNote(res, "have no /sys/module entry") {
		t.Errorf("the cap is ours: the note must not claim the kernel hides the module: %v", res.Notes)
	}
	if !hasNote(res, "fall outside the /sys/module listing") {
		t.Errorf("missing cut-listing note: %v", res.Notes)
	}
	out := res.Data.(data)
	if deref(out.BuiltInCount) != 2 {
		t.Errorf("built_in_count = %s, want 2 (the entries the listing did reach)", show(out.BuiltInCount))
	}
	if len(out.Modules) != 3 || out.Modules[2].Name != "zzz" {
		t.Fatalf("modules = %+v, want aaa, bbb, zzz sorted", out.Modules)
	}
	if out.Modules[2].Parameters != nil {
		t.Errorf("zzz falls outside the listing: parameters must stay null, got %+v",
			out.Modules[2].Parameters)
	}
}

// A kernel built with no loadable-module support still answers: /proc/modules
// is empty (a fact), /sys/module carries the built-ins.
func TestEmptyProcModulesWithBuiltInsIsOK(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules": "",
		"/sys/module/usbcore/parameters/usbfs_snoop": "Y\n",
	})
	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if deref(out.LoadedCount) != 0 || deref(out.BuiltInCount) != 1 ||
		out.Modules[0].BuiltIn == nil || !*out.Modules[0].BuiltIn {
		t.Errorf("counts = %s/%s, modules = %+v", show(out.LoadedCount), show(out.BuiltInCount), out.Modules)
	}
}

// The metadata is a contract with the engine, not a comment: --root relies on
// RuntimeOnly, the release check relies on Stub being gone.
func TestMetaDeclaresTheRuntimeContract(t *testing.T) {
	meta := enginetest.Lookup(t, "kernelmodules").Meta()
	if meta.Stub {
		t.Error("Stub must be deleted once Collect does something")
	}
	if !meta.RuntimeOnly {
		t.Error("/proc and /sys are runtime data: --root must skip this collector")
	}
	if meta.Prerequisite {
		t.Error("kernelmodules publishes no facts for other collectors")
	}
	if meta.Exclusive {
		t.Error("kernelmodules has no measurement window; it must share its wave")
	}
	if meta.Summary == "" {
		t.Error("Meta.Summary is required for --list-collectors")
	}
}

func hasNote(res *engine.Result, substr string) bool {
	for _, note := range res.Notes {
		if strings.Contains(note.Message, substr) {
			return true
		}
	}
	return false
}

// Docker Desktop's build prints `-` in the refcount column of /proc/modules for
// its out-of-tree modules (selfowner, shiftfs, rosetta, grpcfuse, fakeowner —
// five lines, every one of them). Parsing refcount as an integer rejected all
// five, so a container on that host reported `error/parse_error` — "none of
// its 5 lines parsed" — while the kernel had just named five modules with their
// sizes and their states. A column the kernel did not fill is not a broken
// line: it is a null, and 0 would be a claim the kernel declined to make.
func TestMissingRefcountIsAnAnswerNotAMalformedLine(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/modules": "selfowner 32768 - - Live 0x0000000000000000 (O)\n" +
			"shiftfs 32768 - - Live 0x0000000000000000 (O)\n",
		"/sys/module/selfowner/parameters/dummy": "1\n",
		"/sys/module/shiftfs/parameters/dummy":   "1\n",
	})

	c := enginetest.Lookup(t, "kernelmodules")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v); the kernel named two modules", res.Status, res.Error)
	}
	out := res.Data.(data)

	if out.MalformedProcLines != 0 {
		t.Errorf("malformed_proc_lines = %d, want 0: a `-` refcount is a value, not a broken line",
			out.MalformedProcLines)
	}
	if deref(out.LoadedCount) != 2 {
		t.Fatalf("loaded = %s, want 2: %+v", show(out.LoadedCount), out.Modules)
	}
	for _, m := range out.Modules {
		if m.RefCount != nil {
			t.Errorf("%s.refcount = %d, want null: the kernel printed `-`",
				m.Name, *m.RefCount)
		}
		if m.SizeBytes == nil || *m.SizeBytes != 32768 {
			t.Errorf("%s.size_bytes = %v, want 32768", m.Name, m.SizeBytes)
		}
		if m.State == nil || *m.State != "Live" {
			t.Errorf("%s.state = %v, want Live", m.Name, m.State)
		}
		if m.UsedBy == nil || len(m.UsedBy) != 0 {
			t.Errorf("%s.used_by = %v, want [] (the kernel printed `-`)", m.Name, m.UsedBy)
		}
	}

	// The null is explained once, as the host's fact rather than our gap.
	named := false
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "refcount") {
			named = true
		}
	}
	if !named {
		t.Errorf("notes = %+v, want the missing refcount named", res.Notes)
	}

	// And the null reaches the envelope, not only the struct.
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"refcount":null`) {
		t.Errorf("output lacks \"refcount\":null: %s", b)
	}
}
