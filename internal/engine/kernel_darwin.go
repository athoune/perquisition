//go:build darwin

package engine

import "syscall"

// kernelRelease exists so the probe is runnable on the developer's machine.
// Release targets are linux/amd64 and linux/arm64 (SPECS.md §9).
func kernelRelease() string {
	s, err := syscall.Sysctl("kern.osrelease")
	if err != nil {
		return ""
	}
	return s
}
