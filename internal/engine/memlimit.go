package engine

import "runtime/debug"

// MemoryLimitBytes is the soft ceiling handed to the Go runtime (SPECS.md §4).
//
// It is a soft limit: the GC trades CPU for heap instead of letting the OOM
// killer take the process. That matters more than it looks — a killed probe
// emits no JSON at all, which is the one failure mode an audit tool cannot
// afford. With syft gone the expected peak is in the tens of MB; this ceiling
// is insurance against a pathological allocation, not a design constraint.
const MemoryLimitBytes = 200 << 20

// applyMemoryLimit installs the ceiling. debug.SetMemoryLimit panics on a
// negative value only, so this cannot fail at runtime.
func applyMemoryLimit() {
	debug.SetMemoryLimit(MemoryLimitBytes)
}
