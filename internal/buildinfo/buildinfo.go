// Package buildinfo carries the identity of the binary.
//
// The values below are placeholders for `go run`; release builds overwrite
// Version, Commit and BuiltAt with -ldflags -X. -buildvcs is deliberately off
// (SPECS.md §8): it records vcs.modified=true on a dirty tree, which breaks
// reproducibility, and it needs git at build time.
package buildinfo

// Name is the probe name reported in the envelope. It is also the binary name.
const Name = "perquisition"

var (
	Version = "0.0.0-dev"
	Commit  = "unknown"
	BuiltAt = "unknown"
)
