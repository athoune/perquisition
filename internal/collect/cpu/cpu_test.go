package cpu

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// fixtureRoot is the committed fixture tree (testdata/roots/cpu/<case>/),
// reachable as a root directly: collectors read through fsx, so a checked-in
// directory is a host (SPECS.md §11).
const fixtureRoot = "../../../testdata/roots/cpu/"

// minimalCPUInfo is a healthy one-processor file for the in-code cases where a
// committed fixture would only hide the missing piece.
const minimalCPUInfo = `processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 60
model name	: Intel(R) Pentium(R) Dual-Core  E5300  @ 2.60GHz
stepping	: 3
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov
`

func TestX86IdentityTopologyAndHints(t *testing.T) {
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, fixtureRoot+"x86", enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(res.Notes) != 0 {
		t.Errorf("a complete host must produce no notes, got %v", res.Notes)
	}

	out := res.Data.(data)
	if out.CPUInfo == nil {
		t.Fatal("cpuinfo is null on a host that has one")
	}
	info := out.CPUInfo
	if info.Layout != "per_core" {
		t.Errorf("layout = %q, want per_core", info.Layout)
	}
	if info.LogicalCPUs == nil || *info.LogicalCPUs != 2 {
		t.Errorf("logical_cpus = %v, want 2", info.LogicalCPUs)
	}
	assertStr(t, info.ModelName, "Intel(R) Core(TM) i7-8550U CPU @ 1.80GHz", "model_name")
	assertStr(t, info.Vendor, "GenuineIntel", "vendor")
	assertInt(t, info.Family, 6, "family")
	assertInt(t, info.Model, 142, "model")
	assertInt(t, info.Stepping, 10, "stepping")
	assertStr(t, info.Microcode, "0xf0", "microcode")
	if info.Implementer != nil || info.Part != nil {
		t.Errorf("ARM fields must be null on x86, got %v/%v", info.Implementer, info.Part)
	}
	if info.ModelNames != nil {
		t.Errorf("model_names must be unset when there is one name, got %v", info.ModelNames)
	}

	if !sortedUnique(info.Flags) {
		t.Errorf("flags must be sorted and deduplicated: %v", info.Flags)
	}
	for _, want := range []string{"fpu", "hypervisor", "vmx", "avx2"} {
		if !contains(info.Flags, want) {
			t.Errorf("flags missing %q", want)
		}
	}
	if info.Hints == nil {
		t.Fatal("hints must be derived when flags exist")
	}
	if !info.Hints.Hypervisor {
		t.Error("the hypervisor flag must surface as a hint")
	}
	if !contains(info.Hints.Virtualization, "vmx") {
		t.Errorf("virtualization flags = %v, want vmx", info.Hints.Virtualization)
	}

	if out.Sys == nil {
		t.Fatal("sys is null on a host that has sysfs")
	}
	if out.Sys.Online == nil || *out.Sys.Online != "0-1" {
		t.Errorf("online = %v, want 0-1", out.Sys.Online)
	}
	assertInt(t, out.Sys.OnlineCount, 2, "online_count")
	assertInt(t, out.Sys.PresentCount, 2, "present_count")
	if out.Sys.Topology == nil {
		t.Fatal("topology is null although cpu0/cpu1 expose it")
	}
	assertInt(t, out.Sys.Topology.Packages, 1, "topology.packages")
	assertInt(t, out.Sys.Topology.Cores, 2, "topology.cores")

	for _, want := range []string{"/proc/cpuinfo", "/sys/devices/system/cpu/online"} {
		if !contains(out.Files, want) {
			t.Errorf("files missing %q: %v", want, out.Files)
		}
	}
}

// The ARM fixture is big.LITTLE: two parts, "Features" instead of "flags", no
// model name at all. Every x86 field must come back null, not zero.
func TestARMReportsHeterogeneousCores(t *testing.T) {
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, fixtureRoot+"arm", enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := res.Data.(data)
	info := out.CPUInfo
	if info == nil {
		t.Fatal("cpuinfo is null")
	}
	if info.ModelName != nil || info.Vendor != nil || info.Family != nil ||
		info.Model != nil || info.Stepping != nil || info.Microcode != nil {
		t.Errorf("x86 fields must be null on ARM, got %+v", info)
	}
	assertStr(t, info.Implementer, "0x41", "implementer")
	assertStr(t, info.Part, "0xd05", "part")
	assertInt(t, info.LogicalCPUs, 2, "logical_cpus")
	if !contains(info.Flags, "asimd") {
		t.Errorf("the Features key must feed flags: %v", info.Flags)
	}
	if info.Hints == nil || info.Hints.Hypervisor {
		t.Errorf("no hypervisor flag here, hints = %+v", info.Hints)
	}

	if !hasNote(res, "2 distinct CPU parts") {
		t.Errorf("big.LITTLE parts must be reported: %v", res.Notes)
	}
	// cpuN directories without topology must say so instead of reporting 0.
	if !hasNote(res, "no readable topology") {
		t.Errorf("missing topology note: %v", res.Notes)
	}
}

// The old ARM summary layout enumerates no processor: logical_cpus stays null
// and the cross-check says why it did not happen.
func TestSummaryLayoutHasNoCountToCrossCheck(t *testing.T) {
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, fixtureRoot+"arm-summary", enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := res.Data.(data)
	info := out.CPUInfo
	if info.Layout != "summary" {
		t.Errorf("layout = %q, want summary", info.Layout)
	}
	if info.LogicalCPUs != nil {
		t.Errorf("logical_cpus must be null in summary layout, got %v", info.LogicalCPUs)
	}
	assertStr(t, info.ModelName, "ARMv6-compatible processor rev 7 (v6l)", "model_name from Processor")
	assertStr(t, info.Part, "0x926", "part")

	if !hasNote(res, "summary layout") {
		t.Errorf("the skipped cross-check must be explained: %v", res.Notes)
	}
	if !hasNote(res, "no cpuN directory") {
		t.Errorf("missing note about absent cpuN directories: %v", res.Notes)
	}
}

// /proc/cpuinfo is absent in some containers; the spec calls for partial, not
// ok and not an error (SPECS.md §6.4).
func TestMissingCPUInfoIsPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/devices/system/cpu/online":  "0-1\n",
		"/sys/devices/system/cpu/present": "0-1\n",
	})
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.CPUInfo != nil {
		t.Error("cpuinfo must be null when the file is absent")
	}
	if out.Sys == nil {
		t.Error("sys must still be reported")
	}
	if !hasNote(res, "CPU identity unavailable") {
		t.Errorf("the gap must be explained: %v", res.Notes)
	}
}

func TestMissingSysIsPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/proc/cpuinfo": minimalCPUInfo})
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.CPUInfo == nil || out.Sys != nil {
		t.Errorf("want cpuinfo only, got %+v", out)
	}
	if !hasNote(res, "not cross-checked") {
		t.Errorf("the skipped cross-check must be explained: %v", res.Notes)
	}
}

// The conformance suite runs every collector against an empty root; for an
// implemented collector that must be an explicit error, never a stub skip.
func TestNothingToReadIsAnError(t *testing.T) {
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusError || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
}

// Two accounts of the same machine that disagree: reported, not resolved.
func TestCountMismatchIsReported(t *testing.T) {
	twoCPUs := minimalCPUInfo + `
processor	: 1
vendor_id	: GenuineIntel
cpu family	: 6
model		: 60
model name	: Intel(R) Pentium(R) Dual-Core  E5300  @ 2.60GHz
stepping	: 3
`
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                   twoCPUs,
		"/sys/devices/system/cpu/online":  "0-3\n",
		"/sys/devices/system/cpu/present": "0-3\n",
	})
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("a mismatch is a note, not a status change, got %s", res.Status)
	}
	if !hasNote(res, "mismatch") || !hasNote(res, "2 processors") || !hasNote(res, "says 4") {
		t.Errorf("mismatch note missing or wrong: %v", res.Notes)
	}
}

// One cpuN publishes a full topology and its sibling does not: the counts must
// not pass a lower bound off as exact (SPECS.md §1.3, §6.4).
func TestPartiallyReadableTopologyIsNotedAsLowerBound(t *testing.T) {
	twoCPUs := minimalCPUInfo + `
processor	: 1
vendor_id	: GenuineIntel
cpu family	: 6
model		: 60
model name	: Intel(R) Pentium(R) Dual-Core  E5300  @ 2.60GHz
stepping	: 3
`
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                                             twoCPUs,
		"/sys/devices/system/cpu/online":                            "0-1\n",
		"/sys/devices/system/cpu/present":                           "0-1\n",
		"/sys/devices/system/cpu/cpu0/topology/core_id":             "0\n",
		"/sys/devices/system/cpu/cpu0/topology/physical_package_id": "0\n",
		// cpu1 exists but exposes only half its topology: a restricted sysfs,
		// or a kernel that does not publish the attribute for that CPU.
		"/sys/devices/system/cpu/cpu1/topology/core_id": "1\n",
	})
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("partial topology is a note, not a status change, got %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Sys == nil || out.Sys.Topology == nil {
		t.Fatal("cpu0 topology is readable: topology must be reported")
	}
	assertInt(t, out.Sys.Topology.Cores, 1, "topology.cores")
	assertInt(t, out.Sys.Topology.Packages, 1, "topology.packages")
	if !hasNote(res, "1 of 2 cpuN directories") || !hasNote(res, "lower bound") {
		t.Errorf("partial coverage must be explained: %v", res.Notes)
	}
}

// Absent and unreadable must not share an error code: Phase 2 branches on it
// to tell "run this again as root" from "this host has no such file".
func TestUnreadableCPUInfoIsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file: permission cannot be simulated")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                   minimalCPUInfo,
		"/sys/devices/system/cpu/online":  "0\n",
		"/sys/devices/system/cpu/present": "0\n",
	})
	if err := os.Chmod(filepath.Join(dir, "proc", "cpuinfo"), 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if out := res.Data.(data); out.Sys == nil {
		t.Error("sysfs is readable: it must still be reported")
	}
}

// The read budget is a contract: a truncated file is reported as truncated,
// never parsed into a plausible-looking half answer.
func TestOversizedCPUInfoIsBudgetLimited(t *testing.T) {
	big := strings.Repeat("processor\t: 0\nvendor_id\t: GenuineIntel\n\n", 8000)
	if len(big) <= cpuinfoMaxBytes {
		t.Fatalf("fixture is only %d bytes, the budget is %d", len(big), cpuinfoMaxBytes)
	}
	dir := enginetest.Tree(t, map[string]string{"/proc/cpuinfo": big})
	c := enginetest.Lookup(t, "cpu")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
}

// A file that reads fine but says nothing we understand must not pass as ok.
func TestUnusableCPUInfoIsPartial(t *testing.T) {
	for name, raw := range map[string]string{
		"no block":     "this is not a cpuinfo file\nno colon on these lines\n",
		"unknown keys": "something\t: else\nanother\t: thing\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := enginetest.Tree(t, map[string]string{"/proc/cpuinfo": raw})
			c := enginetest.Lookup(t, "cpu")
			res := enginetest.Run(t, c, dir, enginetest.Options{})
			if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
				t.Fatalf("got %s/%v", res.Status, res.Error)
			}
			if out, ok := res.Data.(data); ok && out.CPUInfo != nil {
				t.Error("unusable input must leave cpuinfo null")
			}
		})
	}
}

// Everything in Meta is what the engine schedules on; the tests pin the
// declarations that belong to this collector (the shared ones are pinned in
// internal/collect/all).
func TestMetaMatchesTheContract(t *testing.T) {
	meta := enginetest.Lookup(t, "cpu").Meta()
	if meta.Stub {
		t.Error("cpu is implemented; Meta.Stub must be gone")
	}
	if !meta.RuntimeOnly {
		t.Error("cpu reads /proc and /sys: it is runtime-only and must be skipped by --root")
	}
	if meta.Prerequisite || meta.Exclusive {
		t.Error("cpu is a normal fan-out collector")
	}
	if meta.Priority == 0 || meta.Priority >= 90 {
		t.Errorf("priority = %d, want the normal band", meta.Priority)
	}
}

func TestCountCPURanges(t *testing.T) {
	cases := []struct {
		in    string
		want  int
		valid bool
	}{
		{"0", 1, true},
		{"0-1", 2, true},
		{"0-3,8-9", 6, true},
		{"0, 2-3", 3, true},      // {0, 2, 3}
		{"1-0", 0, false},        // reversed
		{"", 0, false},           // empty
		{"0,", 0, false},         // empty item
		{"a-b", 0, false},        // not a range
		{"-1", 0, false},         // negative
		{"0-99999999", 0, false}, // implausible: hostile input, not a CPU list
	}
	for _, tc := range cases {
		got, ok := countCPURanges(tc.in)
		if ok != tc.valid || (tc.valid && got != tc.want) {
			t.Errorf("countCPURanges(%q) = %d, %v; want %d, %v", tc.in, got, ok, tc.want, tc.valid)
		}
	}
}

func assertStr(t *testing.T, got *string, want, field string) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %q", field, got, want)
	}
}

func assertInt(t *testing.T, got *int, want int, field string) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %d", field, got, want)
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

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func sortedUnique(list []string) bool {
	for i := 1; i < len(list); i++ {
		if list[i-1] >= list[i] {
			return false
		}
	}
	return true
}
