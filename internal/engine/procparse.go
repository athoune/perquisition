package engine

import (
	"strconv"
	"strings"
)

// parseKilobytes reads a /proc value that carries its unit, which is the shape
// every memory field of /proc/self/status has for real: "VmHWM:	   12345 kB".
//
// This is the bug that made peak_rss_bytes null on every Linux host until
// 2026-11-27: the value was handed to ParseInt whole, the trailing " kB"
// failed the parse, and the failure was indistinguishable from "the kernel has
// no answer". The memory gate of §11 was therefore measuring nothing, which is
// the exact failure mode this project forbids — a null that reads as a fact.
//
// A missing unit is accepted (the field is still a number of kilobytes); a
// negative or unparsable one is not.
func parseKilobytes(v string) (int64, bool) {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
