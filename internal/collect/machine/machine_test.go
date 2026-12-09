package machine

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// TestOutcomeOf pins the mapping of a read error onto sources[].outcome. The
// table is the shared contract of internal/outcomes: a local change that
// reintroduces a divergent copy fails here first.
func TestOutcomeOf(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"read", nil, outcomeRead},
		{"absent", fs.ErrNotExist, outcomeAbsent},
		{"not a directory is absent, not a host failure", syscall.ENOTDIR, outcomeAbsent},
		{"denied", fs.ErrPermission, outcomeDenied},
		{"failed", errors.New("input/output error"), outcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := outcomeOf(tc.err); got != tc.want {
				t.Fatalf("outcomeOf(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// fixtureRoot is the committed fixture tree (testdata/roots/machine/<case>/).
// Collectors read through fsx, so a checked-in directory is a host
// (SPECS.md §11).
const fixtureRoot = "../../../testdata/roots/machine/"

// collect runs the collector with the contract checks of enginetest.Run plus
// the one power a fixture test needs here: the exec PATH is pinned to an empty
// directory by default. On a host that actually has systemd-detect-virt, the
// real binary would answer about the *host*, not the fixture, quietly turning
// a fixture test into a machine-dependent one.
func collect(t *testing.T, dir string, opts enginetest.Options, mutate func(*engine.Context)) *engine.Result {
	t.Helper()
	c := enginetest.Lookup(t, "machine")
	ctx := enginetest.Context(t, dir, opts)
	ctx.Exec.Path = []string{t.TempDir()}
	if mutate != nil {
		mutate(ctx)
	}
	res := c.Collect(ctx)
	if res == nil {
		t.Fatal("Collect returned nil")
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("invalid result: %v", err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatalf("result is not JSON-marshalable: %v", err)
	}
	return res
}

// fakeBin installs an executable script named name in a fresh directory and
// returns that directory, to be used as the exec PATH.
func fakeBin(t *testing.T, name, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
	return dir
}

func noteText(res *engine.Result) string {
	var b strings.Builder
	for _, n := range res.Notes {
		b.WriteString(n.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

func findSource(t *testing.T, out data, sourceName, path string) source {
	t.Helper()
	for _, s := range out.Sources {
		if s.Source != sourceName {
			continue
		}
		if path == "" && s.Path == nil {
			return s
		}
		if s.Path != nil && *s.Path == path {
			return s
		}
	}
	t.Fatalf("no source %s/%q in %+v", sourceName, path, out.Sources)
	return source{}
}

func assertPtr(t *testing.T, got *string, want, field string) {
	t.Helper()
	if want == "" {
		if got != nil {
			t.Errorf("%s = %q, want null", field, *got)
		}
		return
	}
	if got == nil {
		t.Errorf("%s = null, want %q", field, want)
		return
	}
	if *got != want {
		t.Errorf("%s = %q, want %q", field, *got, want)
	}
}

func assertConfidence(t *testing.T, out data, want string) {
	t.Helper()
	if out.Confidence != want {
		t.Errorf("confidence = %q, want %q", out.Confidence, want)
	}
}

func TestMeta(t *testing.T) {
	meta := enginetest.Lookup(t, "machine").Meta()
	if meta.Name != "machine" {
		t.Fatalf("name = %q", meta.Name)
	}
	if meta.Stub {
		t.Fatal("Meta.Stub must be gone once Collect is implemented")
	}
	if meta.Summary == "" {
		t.Fatal("Meta.Summary is required for --list-collectors")
	}
	if !meta.RuntimeOnly {
		t.Fatal("machine reads /sys and /proc: it must be RuntimeOnly (SPECS.md §6.13)")
	}
	if meta.Privileged || meta.Prerequisite || meta.Exclusive {
		t.Fatalf("unexpected Meta flags: %+v", meta)
	}
	if meta.Priority != 10 {
		t.Fatalf("priority = %d, want 10 (cheap identity)", meta.Priority)
	}
}

func TestOfflineIsSkippedWithTheEngineCode(t *testing.T) {
	res := enginetest.Run(t, enginetest.Lookup(t, "machine"), fixtureRoot+"kvm",
		enginetest.Options{Offline: true})
	if res.Status != engine.StatusSkipped || res.Error == nil || res.Error.Code != engine.CodeOffline {
		t.Fatalf("got %s/%v, want skipped/offline_mode", res.Status, res.Error)
	}
}

// A KVM guest: QEMU DMI, the hypervisor flag and virtio. The file tiers agree
// on "VM" but cannot name KVM, and systemd-detect-virt is unavailable — the
// one gap the spec allows, published as unknown plus a note.
func TestKVMGuestIsAVMWithoutGuessingTheHypervisor(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeVM {
		t.Fatalf("type = %q, want vm", out.Type)
	}
	assertPtr(t, out.Hypervisor, hvUnknown, "hypervisor")
	if out.Platform != nil {
		t.Errorf("platform = %q, want null", *out.Platform)
	}
	assertConfidence(t, out, confHigh) // DMI + proc + sysfs

	assertPtr(t, out.DMI.SysVendor, "QEMU", "dmi.sys_vendor")
	assertPtr(t, out.DMI.ProductName, "Standard PC (Q35 + ICH9, 2009)", "dmi.product_name")
	assertPtr(t, out.DMI.ChassisVendor, "QEMU", "dmi.chassis_vendor")
	assertPtr(t, out.DMI.ProductSerial, "", "dmi.product_serial")

	if s := findSource(t, out, srcDMI, "class/dmi/id/sys_vendor"); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "QEMU" {
		t.Errorf("DMI source = %+v, want the raw vendor as evidence", s)
	}
	if s := findSource(t, out, srcSysfs, "block"); s.Value == nil || *s.Value != "vda" {
		t.Errorf("block source = %+v, want the virtio-shaped device", s)
	}
	if s := findSource(t, out, srcSysfs, "bus/virtio/devices"); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "1" {
		t.Errorf("virtio source = %+v, want one device", s)
	}

	if msg := noteText(res); !strings.Contains(msg, "KVM") || !strings.Contains(msg, "systemd-detect-virt") {
		t.Errorf("the unknown hypervisor must be explained by a note naming the KVM/QEMU gap, got %q", msg)
	}

	if s := findSource(t, out, srcProc, "cpuinfo"); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "hypervisor" {
		t.Errorf("cpuinfo source = %+v, want read/hypervisor", s)
	}
	if s := findSource(t, out, srcSysfs, "class/net/eth0/address"); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "52:54:00" {
		t.Errorf("NIC source = %+v, want the OUI only", s)
	}
}

func TestEC2PlatformIsPublishedAndConfirmedByExec(t *testing.T) {
	res := collect(t, fixtureRoot+"ec2", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt", "#!/bin/sh\nprintf 'kvm\\n'\n")}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeVM {
		t.Fatalf("type = %q, want vm", out.Type)
	}
	assertPtr(t, out.Platform, platformEC2, "platform")
	assertPtr(t, out.Hypervisor, hvKVM, "hypervisor")
	assertConfidence(t, out, confHigh)

	s := findSource(t, out, srcExec, "")
	if s.Outcome != outcomeRead || s.Value == nil || *s.Value != "kvm" {
		t.Errorf("exec source = %+v, want read/kvm", s)
	}
	if s.Path != nil {
		t.Errorf("exec path = %q, want null", *s.Path)
	}
}

// The exec tier is what separates KVM from QEMU emulation: same files, two
// different answers, and the file sources never guess between them.
func TestExecSeparatesKVMFromQEMU(t *testing.T) {
	for _, tc := range []struct {
		word string
		want string
	}{
		{"kvm", hvKVM},
		{"qemu", hvQEMU},
	} {
		t.Run(tc.word, func(t *testing.T) {
			res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, func(ctx *engine.Context) {
				ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt",
					"#!/bin/sh\nprintf '"+tc.word+"\\n'\n")}
			})
			out := res.Data.(data)
			assertPtr(t, out.Hypervisor, tc.want, "hypervisor")
			assertConfidence(t, out, confHigh)
			if strings.Contains(noteText(res), "stay") {
				t.Errorf("a named hypervisor must not keep the KVM/QEMU caveat: %q", noteText(res))
			}
		})
	}
}

// A container word is evidence about the audit's environment, never about the
// machine underneath: the DMI and /proc tiers keep the verdict.
func TestContainerWordIsRecordedButNeverBecomesAHypervisor(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt", "#!/bin/sh\nprintf 'docker\\n'\n")}
	})
	out := res.Data.(data)
	if out.Type != typeVM {
		t.Fatalf("type = %q, want vm", out.Type)
	}
	assertPtr(t, out.Hypervisor, hvUnknown, "hypervisor")
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "docker" {
		t.Errorf("exec source = %+v, want read/docker", s)
	}
	if msg := noteText(res); !strings.Contains(msg, "container") {
		t.Errorf("the container word must be explained in a note, got %q", msg)
	}
}

// A positive bare-metal claim: hardware-vendor DMI, a readable flag that is
// absent, and no VM-shaped sysfs signal. No exec is consulted.
func TestPhysicalHostIsBareMetal(t *testing.T) {
	res := collect(t, fixtureRoot+"physical", enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeBaremetal {
		t.Fatalf("type = %q, want baremetal", out.Type)
	}
	if out.Hypervisor != nil {
		t.Errorf("hypervisor = %q, want null on bare metal", *out.Hypervisor)
	}
	if out.Platform != nil {
		t.Errorf("platform = %q, want null", *out.Platform)
	}
	assertConfidence(t, out, confHigh)

	if s := findSource(t, out, srcProc, "cpuinfo"); s.Value == nil || *s.Value != "no hypervisor flag" {
		t.Errorf("the absent flag must be published as negative evidence, got %+v", s)
	}
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeNotAttempted {
		t.Errorf("exec = %s, want not_attempted on a conclusive file verdict", s.Outcome)
	}
	assertPtr(t, out.DMI.ProductSerial, "ABC1234", "dmi.product_serial")
}

// A hardened host without /sys/class/dmi: the flag alone proves a VM, names
// nothing, and the spec calls that confidence low — not a silent bare metal.
func TestFlagOnlyHostIsAVMWithLowConfidence(t *testing.T) {
	res := collect(t, fixtureRoot+"flag-only", enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeVM {
		t.Fatalf("type = %q, want vm", out.Type)
	}
	assertPtr(t, out.Hypervisor, hvUnknown, "hypervisor")
	assertConfidence(t, out, confLow)
	for _, f := range []*string{
		out.DMI.SysVendor, out.DMI.ProductName, out.DMI.ProductVersion,
		out.DMI.BoardVendor, out.DMI.BiosVendor, out.DMI.ChassisVendor,
		out.DMI.ProductSerial, out.DMI.ProductUUID,
	} {
		if f != nil {
			t.Errorf("DMI field = %q, want null when /sys/class/dmi is absent", *f)
		}
	}
}

// Hardware-vendor DMI with the hypervisor flag: the conflict is the finding.
// Never bare metal, never vm — unknown, with both values in a note.
func TestHardwareVendorPlusFlagIsAConflict(t *testing.T) {
	res := collect(t, fixtureRoot+"conflict", enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeUnknown {
		t.Fatalf("type = %q, want unknown", out.Type)
	}
	assertPtr(t, out.Hypervisor, hvUnknown, "hypervisor")
	assertConfidence(t, out, confLow)
	msg := noteText(res)
	for _, want := range []string{"Dell", "hypervisor flag", "disagree"} {
		if !strings.Contains(msg, want) {
			t.Errorf("conflict note must carry %q, got %q", want, msg)
		}
	}
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeNotAttempted {
		t.Errorf("exec = %s, want not_attempted: a fourth opinion cannot arbitrate a DMI/CPUID conflict", s.Outcome)
	}
}

// A platform stamp names the provisioning source, not the machine type: a
// bare-metal cloud instance carries one too. Without a VM marker, the flag or
// a hardware vendor, the type stays unknown while the platform is published.
func TestPlatformStampAloneDoesNotProveVirtualization(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                     "processor\t: 0\nflags\t\t: fpu vmx\n",
		"/sys/class/dmi/id/sys_vendor":      "Amazon EC2\n",
		"/sys/class/dmi/id/product_name":    "m5.metal\n",
		"/sys/class/dmi/id/product_version": "Not Specified\n",
		"/sys/block/nvme0n1/dev":            "259:0\n",
		"/sys/class/net/ens5/address":       "02:1a:2b:3c:4d:5e\n",
	})
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeUnknown {
		t.Fatalf("type = %q, want unknown: a platform stamp is not a VM marker", out.Type)
	}
	assertPtr(t, out.Platform, platformEC2, "platform")
	assertPtr(t, out.Hypervisor, hvUnknown, "hypervisor")
	assertConfidence(t, out, confNone)
}

// A marker with several substrings requires all of them: that is what keeps
// "Microsoft Corporation" + "Virtual Machine" from firing on a Surface laptop.
func TestMarkerRequiresEverySubstring(t *testing.T) {
	values := []dmiValue{
		{field: "sys_vendor", value: "Microsoft Corporation"},
		{field: "product_name", value: "Virtual Machine"},
	}
	if evidence, ok := matchAll([]string{"Microsoft Corporation", "Virtual Machine"}, values); !ok {
		t.Error("the Hyper-V marker must fire when both halves are present")
	} else if !strings.Contains(evidence, "sys_vendor") || !strings.Contains(evidence, "product_name") {
		t.Errorf("evidence = %q, want both fields named", evidence)
	}
	if _, ok := matchAll([]string{"Microsoft Corporation", "Surface"}, values); ok {
		t.Error("a marker must not fire on one of its substrings")
	}
}

// VirtualBox presents two DMI fingerprints and an OUI; all three name oracle,
// so the sources agree and the collector does not need the exec tier.
func TestVirtualBoxOUIAndDMIAgree(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                  "processor\t: 0\nflags\t\t: fpu\n",
		"/sys/class/dmi/id/sys_vendor":   "innotek GmbH\n",
		"/sys/class/dmi/id/product_name": "VirtualBox\n",
		"/sys/block/sda/dev":             "8:0\n",
		"/sys/class/net/enp0s3/address":  "08:00:27:aa:bb:cc\n",
	})
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeVM {
		t.Fatalf("type = %q, want vm", out.Type)
	}
	assertPtr(t, out.Hypervisor, hvOracle, "hypervisor")
	assertConfidence(t, out, confHigh)
}

// A TUN/WireGuard interface has no 48-bit Ethernet address. That is an
// answer, not a gap: turning it into `partial` would blame a normal host for
// an interface that simply has no OUI to check (AGENTS.md rule 8).
func TestInterfacesWithoutAMACAreNotAGap(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                     "processor\t: 0\nflags\t\t: fpu vmx\n",
		"/sys/class/dmi/id/sys_vendor":      "Dell Inc.\n",
		"/sys/class/dmi/id/product_name":    "PowerEdge R640\n",
		"/sys/block/sda/dev":                "8:0\n",
		"/sys/class/net/eth0/address":       "00:14:22:aa:bb:cc\n",
		"/sys/class/net/tailscale0/address": "",
		// A 20-byte InfiniBand-style address is not an Ethernet OUI either.
		"/sys/class/net/ib0/address": "80:00:02:08:fe:80:00:00:00:00:00:00:00:00:00:00:00:00:00:20\n",
	})
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a MAC-less interface is not a gap", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeBaremetal {
		t.Errorf("type = %q, want baremetal", out.Type)
	}
	for _, path := range []string{"class/net/tailscale0/address", "class/net/ib0/address"} {
		s := findSource(t, out, srcSysfs, path)
		if s.Outcome != outcomeRead || s.Value != nil {
			t.Errorf("%s = %+v, want read with no value", path, s)
		}
		if s.Detail == nil {
			t.Errorf("%s: the reason must be in detail", path)
		}
	}
}

// Every consulted source publishes an outcome from the closed vocabulary, and
// the array is sorted by (source, path).
func TestEverySourceHasAnOutcomeAndIsSorted(t *testing.T) {
	for _, name := range []string{"kvm", "ec2", "physical", "flag-only", "conflict"} {
		t.Run(name, func(t *testing.T) {
			res := collect(t, fixtureRoot+name, enginetest.Options{}, nil)
			out := res.Data.(data)
			if len(out.Sources) == 0 {
				t.Fatal("sources[] is empty: silence is not an answer")
			}
			valid := map[string]bool{
				outcomeRead: true, outcomeAbsent: true, outcomeDenied: true,
				outcomeUnparsable: true, outcomeNotAttempted: true, outcomeFailed: true,
			}
			for _, s := range out.Sources {
				if !valid[s.Outcome] {
					t.Errorf("source %+v has an outcome outside the vocabulary", s)
				}
			}
			if !sort.SliceIsSorted(out.Sources, func(i, j int) bool {
				if out.Sources[i].Source != out.Sources[j].Source {
					return out.Sources[i].Source < out.Sources[j].Source
				}
				return pathOf(out.Sources[i]) < pathOf(out.Sources[j])
			}) {
				t.Errorf("sources[] is not sorted: %+v", out.Sources)
			}
			for _, s := range out.Sources {
				if s.Source == srcExec {
					if s.Path != nil {
						t.Errorf("exec source path = %q, want null", *s.Path)
					}
					continue
				}
				if s.Path == nil || *s.Path == "" {
					t.Errorf("source %+v has no path", s)
				}
				if strings.HasPrefix(*s.Path, "/") {
					t.Errorf("source path %q must be root-relative", *s.Path)
				}
			}
		})
	}
}

// Only the OUI is published, never the full MAC (SPECS.md §6.13).
func TestFullMACNeverLeavesTheCollector(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, nil)
	body := enginetest.JSON(t, res)
	for _, secret := range []string{"12:34:56", "52:54:00:12:34:56"} {
		if strings.Contains(body, secret) {
			t.Errorf("the audit leaks the full MAC (%s)", secret)
		}
	}
	if !strings.Contains(body, "52:54:00") {
		t.Error("the OUI should be published as evidence")
	}
}

// A live host whose /proc/cpuinfo cannot be read: the flag is unknowable, and
// that gap is ours to report (SPECS.md §6.13).
func TestUnreadableCPUInfoIsPartial(t *testing.T) {
	dir := t.TempDir()
	// A directory where the file should be: any read returns EISDIR, which is
	// not "absent" and not "permission denied" — the third, honest failure.
	if err := os.MkdirAll(filepath.Join(dir, "proc", "cpuinfo"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	if s := findSource(t, out, srcProc, "cpuinfo"); s.Outcome != outcomeFailed {
		t.Errorf("cpuinfo outcome = %s, want failed", s.Outcome)
	}
	if out.Type != typeUnknown {
		t.Errorf("type = %q, want unknown when the flag is unknowable", out.Type)
	}
	assertConfidence(t, out, confNone)
	msg := res.Error.Message + "\n" + noteText(res)
	if !strings.Contains(msg, "cpuinfo") {
		t.Errorf("the gap must name /proc/cpuinfo, got %q", msg)
	}
}

// An absent /proc/cpuinfo is still a gap on a live host: the spec is explicit
// that a host without it leaves nothing to evaluate the flag against.
func TestAbsentCPUInfoIsPartial(t *testing.T) {
	res := collect(t, t.TempDir(), enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	if s := findSource(t, out, srcProc, "cpuinfo"); s.Outcome != outcomeAbsent {
		t.Errorf("cpuinfo outcome = %s, want absent", s.Outcome)
	}
}

// A cpuinfo cut by our own budget before its flags line: absence of the flag
// is not conclusive, so the source is unparsable — never "no virtualization".
func TestTruncatedCPUInfoBeforeTheFlagsLineIsPartial(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for b.Len() < maxCPUInfoBytes+1024 {
		b.WriteString("processor\t: 0\n")
	}
	b.WriteString("flags\t\t: fpu hypervisor\n")
	if err := os.MkdirAll(filepath.Join(dir, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proc", "cpuinfo"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	s := findSource(t, out, srcProc, "cpuinfo")
	if s.Outcome != outcomeUnparsable {
		t.Errorf("cpuinfo outcome = %s, want unparsable", s.Outcome)
	}
	if s.Detail == nil || !strings.Contains(*s.Detail, "budget") {
		t.Errorf("the detail must name our own budget, got %+v", s.Detail)
	}
}

// A flags line read before the cut still answers the question: truncation is a
// note, not a status change.
func TestTruncatedCPUInfoAfterTheFlagsLineKeepsTheAnswer(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("flags\t\t: fpu hypervisor\n")
	for b.Len() < maxCPUInfoBytes+1024 {
		b.WriteString("processor\t: 0\n")
	}
	if err := os.MkdirAll(filepath.Join(dir, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proc", "cpuinfo"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeVM {
		t.Fatalf("type = %q, want vm", out.Type)
	}
	if !strings.Contains(noteText(res), "budget") {
		t.Errorf("the cut must be reported as a note, got %q", noteText(res))
	}
}

// The 0400 DMI serials are null without root and the status is unaffected
// (SPECS.md §6.13, §7).
func TestRootOnlySerialsAreNullWithANote(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the 0400 serials; this test covers the unprivileged path")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                    "processor\t: 0\nflags\t\t: fpu\n",
		"/sys/class/dmi/id/sys_vendor":     "Dell Inc.\n",
		"/sys/class/dmi/id/product_name":   "PowerEdge R640\n",
		"/sys/class/dmi/id/product_serial": "ABC1234\n",
		"/sys/class/dmi/id/product_uuid":   "4c4c4544-0042-3110-8043-b4c04f313233\n",
		"/sys/block/sda/dev":               "8:0\n",
	})
	for _, name := range []string{"product_serial", "product_uuid"} {
		if err := os.Chmod(filepath.Join(dir, "sys", "class", "dmi", "id", name), 0); err != nil {
			t.Fatal(err)
		}
	}
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: the serials do not change the verdict", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Type != typeBaremetal {
		t.Errorf("type = %q, want baremetal", out.Type)
	}
	if out.DMI.ProductSerial != nil || out.DMI.ProductUUID != nil {
		t.Error("the 0400 serials must be null without root")
	}
	if msg := noteText(res); !strings.Contains(msg, "0400") {
		t.Errorf("the denial must be explained by a note, got %q", msg)
	}
	s := findSource(t, out, srcDMI, "class/dmi/id/product_serial")
	if s.Outcome != outcomeDenied {
		t.Errorf("serial outcome = %s, want denied", s.Outcome)
	}
}

// A helper that runs and fails is a source that should have answered: partial,
// never a silent downgrade to the file verdict.
func TestExecFailureIsPartial(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt", "#!/bin/sh\nexit 2\n")}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeFailed {
		t.Errorf("exec outcome = %s, want failed", s.Outcome)
	}
}

// An empty stdout with exit 0 is not an answer.
func TestExecEmptyOutputIsUnparsable(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt", "#!/bin/sh\nexit 0\n")}
	})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	out := res.Data.(data)
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeUnparsable {
		t.Errorf("exec outcome = %s, want unparsable", s.Outcome)
	}
}

// systemd-detect-virt exit 1 is "no virtualization": an answer, not a failure.
func TestExecExitOneIsAnAnswer(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt", "#!/bin/sh\nprintf 'none\\n'\nexit 1\n")}
	})
	// Files say VM, the helper says none: the conflict is the finding.
	out := res.Data.(data)
	if out.Type != typeUnknown {
		t.Fatalf("type = %q, want unknown after a conflicting exec answer", out.Type)
	}
	assertConfidence(t, out, confLow)
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "none" {
		t.Errorf("exec source = %+v, want read/none", s)
	}
	if !strings.Contains(noteText(res), "no virtualization") {
		t.Errorf("the disagreement must be explained, got %q", noteText(res))
	}
}

// A word outside the vocabulary is evidence, not a hypervisor.
func TestExecUnknownWordIsRecordedNotMapped(t *testing.T) {
	res := collect(t, fixtureRoot+"kvm", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeBin(t, "systemd-detect-virt", "#!/bin/sh\nprintf 'bochs\\n'\n")}
	})
	out := res.Data.(data)
	assertPtr(t, out.Hypervisor, hvUnknown, "hypervisor")
	if s := findSource(t, out, srcExec, ""); s.Outcome != outcomeRead || s.Value == nil || *s.Value != "bochs" {
		t.Errorf("exec source = %+v, want read/bochs", s)
	}
	if !strings.Contains(noteText(res), "bochs") {
		t.Errorf("the unmapped word must be explained, got %q", noteText(res))
	}
}

// The NIC cap is ours: hitting it is a gap, and the sentence says so rather
// than blaming the host (AGENTS.md rule 8).
func TestNICBudgetIsReportedAsOurLimit(t *testing.T) {
	old := maxNICs
	maxNICs = 1
	t.Cleanup(func() { maxNICs = old })

	dir := enginetest.Tree(t, map[string]string{
		"/proc/cpuinfo":                       "flags\t\t: fpu hypervisor\n",
		"/sys/class/net/eth0/address":         "52:54:00:00:00:01\n",
		"/sys/class/net/eth1/address":         "52:54:00:00:00:02\n",
		"/sys/class/dmi/id/sys_vendor":        "Dell Inc.\n",
		"/sys/class/dmi/id/product_name":      "PowerEdge R640\n",
		"/sys/block/sda/dev":                  "8:0\n",
		"/sys/bus/virtio/devices/virtio0/dev": "0\n",
	})
	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if !strings.Contains(res.Error.Message, "budget") {
		t.Errorf("the error must name the budget, got %q", res.Error.Message)
	}
}
