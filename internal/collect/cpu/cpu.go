// Package cpu reports what the processor is: identity, topology and feature
// flags (SPECS.md §6.4).
//
// /proc/cpuinfo has no schema: keys are architecture dependent ("model name"
// on x86, "Processor" on ARM; "flags" versus "Features"), the file is
// sometimes one block per processor and sometimes a single summary block, and
// a field the kernel does not know is absent — so every identity field is a
// pointer and absent is null, never 0. The parse is only trusted together
// with the /sys view: a mismatch between the enumerated processors and the
// online list is reported as a note, not silently averaged away.
package cpu

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"

	"github.com/athoune/perquisition/internal/engine"
)

// cpuinfoMaxBytes bounds the /proc/cpuinfo read. The largest real file the
// parser must handle is a few dozen KiB (hundreds of cores); 256 KiB leaves
// room while keeping a hostile /proc from becoming an unbounded read
// (SPECS.md §1.4).
const cpuinfoMaxBytes = 256 << 10

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "cpu",
		Summary:     "CPU model, topology and feature flags",
		RuntimeOnly: true,
		Privileged:  false,
		Priority:    50,
	}
}

type data struct {
	// Files lists the artifacts that answered, sorted for reproducibility.
	// The per-CPU files under /sys/devices/system/cpu/cpuN/topology/ are
	// summarized by Sys.Topology and deliberately not listed one by one: on a
	// 192-core machine they would dominate the envelope.
	Files []string `json:"files"`

	// CPUInfo is null when /proc/cpuinfo is absent or unusable; the reason is
	// the result's error, never implicit.
	CPUInfo *cpuInfo `json:"cpuinfo"`
	// Sys is null when /sys/devices/system/cpu is not present in the audited tree.
	Sys *sysCPU `json:"sys"`
}

// cpuInfo is the deduplicated identity of the processor: one answer for the
// machine, not one per core (SPECS.md §6.4).
type cpuInfo struct {
	// Layout is "per_core" (one block per enumerated processor) or "summary"
	// (a single block describing the package, common on older ARM).
	Layout string `json:"layout"`
	// LogicalCPUs is the number of enumerated processor blocks. Null in
	// summary layout: the kernel did not say, and 0 would be a lie.
	LogicalCPUs *int `json:"logical_cpus"`

	ModelName   *string `json:"model_name"`  // "model name" (x86), "Processor" (ARM)
	Vendor      *string `json:"vendor"`      // x86 vendor_id
	Family      *int    `json:"family"`      // x86 cpu family
	Model       *int    `json:"model"`       // x86 numeric model id, not the name
	Stepping    *int    `json:"stepping"`    // x86 stepping
	Microcode   *string `json:"microcode"`   // x86 microcode revision, as printed
	Implementer *string `json:"implementer"` // ARM CPU implementer (hex)
	Part        *string `json:"part"`        // ARM CPU part (hex)

	// ModelNames carries every distinct model name found across blocks, sorted.
	// Set only when the machine reports more than one (heterogeneous cores);
	// ModelName then holds the primary block's value.
	ModelNames []string `json:"model_names,omitempty"`

	// Flags is the sorted union across blocks: the full list, x86 "flags" or
	// ARM "Features", never assumed by architecture. Null when the kernel
	// printed no flag line.
	Flags []string `json:"flags"`
	// Hints are derived from Flags; null when there were none to derive from.
	Hints *hints `json:"hints"`
}

// hints is what the flags say about virtualisation (SPECS.md §6.4).
type hints struct {
	Hypervisor bool `json:"hypervisor"`
	// Virtualization lists the virtualisation flags present (vmx, svm, hyperv,
	// kvm, xen, virt, hyp), sorted. Null when none.
	Virtualization []string `json:"virtualization_flags"`
}

// recognized reports whether the parse produced anything an auditor can use.
// A /proc/cpuinfo that answers nothing must not come back as status ok.
func (i *cpuInfo) recognized() bool {
	return i.LogicalCPUs != nil || i.ModelName != nil || i.Vendor != nil ||
		i.Family != nil || i.Model != nil || i.Stepping != nil ||
		i.Microcode != nil || i.Implementer != nil || i.Part != nil ||
		len(i.Flags) > 0
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	out := data{}
	var notes []string

	raw, truncated, readErr := ctx.Root.ReadFileLimited("/proc/cpuinfo", cpuinfoMaxBytes)
	cpuRead := readErr == nil
	if cpuRead {
		out.Files = append(out.Files, "/proc/cpuinfo")
	}

	sys, sysFiles, sysNotes := readSysCPU(ctx)
	out.Sys = sys
	out.Files = append(out.Files, sysFiles...)
	notes = append(notes, sysNotes...)
	// No array leaves a collector unsorted (SPECS.md §1.6): the envelope must
	// be byte-identical across runs, bookkeeping included.
	sort.Strings(out.Files)

	if cpuRead {
		if truncated {
			return withNotes(engine.Partialf(engine.CodeBudget, out,
				"/proc/cpuinfo is larger than %d bytes; refusing to parse a truncated file",
				cpuinfoMaxBytes), notes)
		}
		info, unusable, parseNotes := parseCPUInfo(string(raw))
		notes = append(notes, parseNotes...)
		if unusable != "" {
			return withNotes(engine.Partialf(engine.CodeParseFailed, out,
				"/proc/cpuinfo could not be used: %s", unusable), notes)
		}
		out.CPUInfo = info
	}

	notes = append(notes, crossCheck(out)...)

	// Absent and unreadable are different facts, and Phase 2 branches on the
	// code (SPECS.md §7): "permission_denied" tells the operator to retry as
	// root, "not_found" tells them the file is not there at all.
	missingCode := engine.CodeNotFound
	if errors.Is(readErr, fs.ErrPermission) {
		missingCode = engine.CodePermission
	}

	switch {
	case out.CPUInfo == nil && out.Sys == nil:
		return withNotes(engine.Failed(missingCode,
			"neither /proc/cpuinfo nor /sys/devices/system/cpu is readable on this host", nil), notes)
	case out.CPUInfo == nil:
		return withNotes(engine.Partial(missingCode,
			"/proc/cpuinfo is not readable on this host", out),
			append(notes, "CPU identity unavailable: only the /sys CPU topology was read"))
	case out.Sys == nil:
		return withNotes(engine.Partial(engine.CodeNotFound,
			"/sys/devices/system/cpu is not readable on this host", out),
			append(notes, "logical CPU count not cross-checked against /sys"))
	default:
		return withNotes(engine.OK(out), notes)
	}
}

// crossCheck compares the processors enumerated by /proc/cpuinfo with the /sys
// online list (fallback: present). A mismatch is a note, never a status
// change: both files are the kernel's own accounts of different views, and
// the operator needs to see the disagreement rather than have it resolved for
// them (SPECS.md §6.4).
func crossCheck(out data) []string {
	if out.CPUInfo == nil || out.Sys == nil {
		return nil
	}
	count, source := out.Sys.OnlineCount, "/sys online list"
	if count == nil {
		count, source = out.Sys.PresentCount, "/sys present list"
	}
	switch {
	case out.CPUInfo.LogicalCPUs == nil:
		return []string{"summary layout: /proc/cpuinfo enumerates no processors; nothing to cross-check against /sys"}
	case count == nil:
		return []string{"logical CPU count not cross-checked: no countable online/present list under /sys/devices/system/cpu"}
	case *count == *out.CPUInfo.LogicalCPUs:
		return nil
	default:
		return []string{fmt.Sprintf(
			"logical CPU count mismatch: /proc/cpuinfo enumerates %d processors, the %s says %d",
			*out.CPUInfo.LogicalCPUs, source, *count)}
	}
}

func withNotes(res *engine.Result, notes []string) *engine.Result {
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}
