//go:build linux

package engine

import "testing"

// TestPeakRSSBytesIsAnAnswer is the regression guard for the bug that made
// `peak_rss_bytes` null on every Linux host: VmHWM carries a " kB" suffix, and
// handing the whole value to strconv.ParseInt failed silently, so the §4
// memory budget was never measured and §11's gate asserted nothing.
//
// A field-by-field test of parseKilobytes is not enough here: the contract is
// that a Linux probe can always report its own high-water mark, whatever the
// kernel printed. Running this is part of the golden container pass.
func TestPeakRSSBytesIsAnAnswer(t *testing.T) {
	if selfProcStatus() == nil {
		t.Skip("no /proc/self/status: not a Linux environment that can answer")
	}
	peak := peakRSSBytes()
	if peak == nil {
		t.Fatal("peakRSSBytes() = nil on a host with a readable /proc/self/status; the memory budget would go unmeasured")
	}
	if *peak <= 0 {
		t.Fatalf("peakRSSBytes() = %d, want a positive high-water mark", *peak)
	}
	// A Go probe is never smaller than a few hundred kilobytes and never
	// larger than the 200 MB ceiling of §4 at this point in its life. Guarding
	// both ends catches a unit mistake (bytes read as kilobytes, or the
	// reverse) as well as a truncated parse.
	const (
		minPlausible = 128 << 10
		maxPlausible = 1 << 30
	)
	if *peak < minPlausible || *peak > maxPlausible {
		t.Fatalf("peakRSSBytes() = %d bytes, outside the plausible range: a unit conversion is wrong", *peak)
	}
}
