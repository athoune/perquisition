package cpu

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// block is one blank-line-separated section of /proc/cpuinfo. Keys are kept
// verbatim ("model name", "CPU part"): nothing is normalised at parse time,
// because the architecture-specific key *is* the information (SPECS.md §6.4).
type block map[string]string

// parseCPUInfo turns the raw file into one deduplicated answer.
//
// unusable is non-empty when the file was read but cannot answer anything: an
// empty file (no block) or a block whose keys the parser does not know. The
// caller turns that into partial/parse_error — an all-null cpuinfo with status
// ok would be a silent gap (SPECS.md §1.3).
func parseCPUInfo(raw string) (info *cpuInfo, unusable string, notes []string) {
	blocks := splitBlocks(raw)
	if len(blocks) == 0 {
		return nil, "no processor block", nil
	}
	info, notes = buildCPUInfo(blocks)
	if !info.recognized() {
		return nil, "no recognized processor field", notes
	}
	return info, "", notes
}

// splitBlocks splits the file on blank lines and cuts each "key : value" line
// at its first colon. Lines without a colon (there should be none) are
// dropped; a repeated key keeps its first non-empty value.
func splitBlocks(raw string) []block {
	var out []block
	cur := block{}
	flush := func() {
		if len(cur) > 0 {
			out = append(out, cur)
			cur = block{}
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if prev := cur[key]; prev == "" {
			cur[key] = strings.TrimSpace(value)
		}
	}
	flush()
	return out
}

// buildCPUInfo deduplicates the blocks into a single identity.
//
// Two layouts exist: per-core blocks (every block carries a numeric
// "processor" index) and a summary block (one block describing the package).
// Both may coexist on old SMP ARM; identity then comes from the lowest
// processor index, with a fallback scan for fields that block does not carry.
func buildCPUInfo(blocks []block) (*cpuInfo, []string) {
	type enumerated struct {
		index int
		b     block
	}
	var per []enumerated
	var loose []block
	for _, b := range blocks {
		if v, ok := b["processor"]; ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				per = append(per, enumerated{index: n, b: b})
				continue
			}
		}
		loose = append(loose, b)
	}
	// File order is the kernel's, but nothing in the output may depend on it.
	sort.Slice(per, func(i, j int) bool { return per[i].index < per[j].index })

	ordered := make([]block, 0, len(blocks))
	for _, p := range per {
		ordered = append(ordered, p.b)
	}
	ordered = append(ordered, loose...)

	info := &cpuInfo{Layout: "summary"}
	if len(per) > 0 {
		info.Layout = "per_core"
		n := len(per)
		info.LogicalCPUs = &n
	}

	// "model name" is x86, "Processor" is the ARM summary block: try both,
	// never assume one.
	info.ModelName = firstFieldStr(ordered, "model name", "Processor")
	info.Vendor = firstFieldStr(blocks, "vendor_id")
	info.Family = firstFieldInt(blocks, "cpu family")
	info.Model = firstFieldInt(blocks, "model")
	info.Stepping = firstFieldInt(blocks, "stepping")
	info.Microcode = firstFieldStr(blocks, "microcode")
	info.Implementer = firstFieldStr(blocks, "CPU implementer")
	info.Part = firstFieldStr(blocks, "CPU part")

	var notes []string

	// Heterogeneous cores (big.LITTLE) report different names or parts per
	// block. The singular fields keep the primary block's value — a first
	// value picked from a sorted set would be arbitrary — and the note carries
	// the disagreement.
	if names := distinctField(blocks, "model name", "Processor"); len(names) > 1 {
		info.ModelNames = names
		notes = append(notes, fmt.Sprintf(
			"/proc/cpuinfo reports %d distinct model names: %s",
			len(names), joinCapped(names)))
	}
	if parts := distinctField(blocks, "CPU part"); len(parts) > 1 {
		notes = append(notes, fmt.Sprintf(
			"/proc/cpuinfo reports %d distinct CPU parts: %s",
			len(parts), joinCapped(parts)))
	}

	// Flags: x86 says "flags", ARM says "Features" — take whichever key each
	// block carries and union across blocks.
	set := make(map[string]struct{})
	for _, b := range blocks {
		v, ok := b["flags"]
		if !ok {
			v, ok = b["Features"]
		}
		if !ok {
			continue
		}
		for _, f := range strings.Fields(v) {
			set[f] = struct{}{}
		}
	}
	if len(set) > 0 {
		list := make([]string, 0, len(set))
		for f := range set {
			list = append(list, f)
		}
		// The kernel's flag order is not a contract; a set has no order, and
		// an unsorted array would break reproducibility (SPECS.md §1.6).
		sort.Strings(list)
		info.Flags = list
		info.Hints = deriveHints(list)
	}

	return info, notes
}

// virtualizationFlags are the flag names that mean "this CPU can virtualise"
// or "this CPU runs under a hypervisor". The list is deliberately closed:
// everything else stays a plain flag without an interpretation.
var virtualizationFlags = map[string]bool{
	"vmx":    true, // Intel VT-x
	"svm":    true, // AMD-V
	"hyperv": true, // Microsoft Hyper-V enlightenment
	"kvm":    true, // KVM paravirt
	"xen":    true, // Xen paravirt
	"virt":   true, // ARM virtualisation (arm32)
	"hyp":    true, // ARM virtualisation extensions (EL2)
}

func deriveHints(flags []string) *hints {
	h := &hints{}
	var virt []string
	for _, f := range flags {
		if f == "hypervisor" {
			h.Hypervisor = true
		}
		if virtualizationFlags[f] {
			virt = append(virt, f)
		}
	}
	// Null when none: the kernel listed no virtualisation flag, which is not
	// the same fact as "no virtualisation flags exist".
	h.Virtualization = virt
	return h
}

// firstFieldStr returns the first non-empty value among the given keys,
// scanning blocks in order. Null means no block carried the key.
func firstFieldStr(blocks []block, keys ...string) *string {
	for _, b := range blocks {
		for _, key := range keys {
			if v := strings.TrimSpace(b[key]); v != "" {
				return &v
			}
		}
	}
	return nil
}

// firstFieldInt parses the first block whose value for key is a number. A
// present-but-unnumbered value ("unknown") is skipped rather than reported as
// 0: absent is null, never 0 (SPECS.md §6.4).
func firstFieldInt(blocks []block, key string) *int {
	for _, b := range blocks {
		v := strings.TrimSpace(b[key])
		if v == "" {
			continue
		}
		if n, err := strconv.Atoi(v); err == nil {
			return &n
		}
	}
	return nil
}

// distinctField returns the sorted distinct non-empty values each block carries
// for the first of the given keys.
func distinctField(blocks []block, keys ...string) []string {
	seen := make(map[string]struct{})
	for _, b := range blocks {
		for _, key := range keys {
			if v := strings.TrimSpace(b[key]); v != "" {
				seen[v] = struct{}{}
				break
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// joinCapped keeps a note readable when a host reports dozens of variants.
func joinCapped(values []string) string {
	const max = 6
	if len(values) <= max {
		return strings.Join(values, ", ")
	}
	return strings.Join(values[:max], ", ") + fmt.Sprintf("... (%d total)", len(values))
}
