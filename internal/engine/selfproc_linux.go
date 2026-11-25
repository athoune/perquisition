//go:build linux

package engine

import (
	"bufio"
	"bytes"
	"os"
	"sort"
	"strconv"
	"strings"
)

// selfProcStatus parses the probe's own /proc/self/status.
//
// This is the one place the probe reads an absolute OS path instead of going
// through fsx.Root, and it is deliberate: in --root mode the audited tree is an
// image with no /proc, while the question ("what can this process do?") is about
// the running probe. Self-introspection is not subject auditing.
func selfProcStatus() map[string]string {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil
	}
	out := make(map[string]string, 48)
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[key] = strings.TrimSpace(value)
	}
	return out
}

// selfCapEff decodes the effective capability mask.
func selfCapEff() (*string, []string) {
	hexMask, ok := selfProcStatus()["CapEff"]
	if !ok {
		return nil, nil
	}
	mask, err := strconv.ParseUint(hexMask, 16, 64)
	if err != nil {
		return nil, nil
	}
	names := make([]string, 0, 8)
	for bit, name := range capabilityNames {
		if mask&(1<<uint(bit)) != 0 {
			names = append(names, name)
		}
	}
	// Stable order: the map iteration order above is random.
	sort.Strings(names)
	return &hexMask, names
}

// peakRSSBytes returns VmHWM in bytes: the high-water mark, which is what a
// memory budget is actually about (SPECS.md §4).
func peakRSSBytes() *int64 {
	kb, err := strconv.ParseInt(selfProcStatus()["VmHWM"], 10, 64)
	if err != nil {
		return nil
	}
	b := kb * 1024
	return &b
}

// capabilityNames is the Linux capability table up to CAP_CHECKPOINT_RESTORE.
// Names come from the kernel's own spelling so a reader can compare with
// `capsh --decode`.
var capabilityNames = map[int]string{
	0:  "CAP_CHOWN",
	1:  "CAP_DAC_OVERRIDE",
	2:  "CAP_DAC_READ_SEARCH",
	3:  "CAP_FOWNER",
	4:  "CAP_FSETID",
	5:  "CAP_KILL",
	6:  "CAP_SETGID",
	7:  "CAP_SETUID",
	8:  "CAP_SETPCAP",
	9:  "CAP_LINUX_IMMUTABLE",
	10: "CAP_NET_BIND_SERVICE",
	11: "CAP_NET_BROADCAST",
	12: "CAP_NET_ADMIN",
	13: "CAP_NET_RAW",
	14: "CAP_IPC_LOCK",
	15: "CAP_IPC_OWNER",
	16: "CAP_SYS_MODULE",
	17: "CAP_SYS_RAWIO",
	18: "CAP_SYS_CHROOT",
	19: "CAP_SYS_PTRACE",
	20: "CAP_SYS_PACCT",
	21: "CAP_SYS_ADMIN",
	22: "CAP_SYS_BOOT",
	23: "CAP_SYS_NICE",
	24: "CAP_SYS_RESOURCE",
	25: "CAP_SYS_TIME",
	26: "CAP_SYS_TTY_CONFIG",
	27: "CAP_MKNOD",
	28: "CAP_LEASE",
	29: "CAP_AUDIT_WRITE",
	30: "CAP_AUDIT_CONTROL",
	31: "CAP_SETFCAP",
	32: "CAP_MAC_OVERRIDE",
	33: "CAP_MAC_ADMIN",
	34: "CAP_SYSLOG",
	35: "CAP_WAKE_ALARM",
	36: "CAP_BLOCK_SUSPEND",
	37: "CAP_AUDIT_READ",
	38: "CAP_PERFMON",
	39: "CAP_BPF",
	40: "CAP_CHECKPOINT_RESTORE",
}
