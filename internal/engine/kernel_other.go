//go:build !linux && !darwin

package engine

// kernelRelease is empty on platforms without a cheap stdlib source. The field
// is reported as "" rather than guessed.
func kernelRelease() string { return "" }
