//go:build linux

package engine

import (
	"os"
	"strings"
)

// kernelRelease reports the kernel the probe is running on. It is
// self-introspection, not auditing: in --root mode the image has no kernel, and
// audit.mode says so.
func kernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
