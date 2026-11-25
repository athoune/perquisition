package cpu

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// sysCPU is the kernel's availability view of the CPUs, and the cross-check
// for /proc/cpuinfo: cpuinfo enumerates what is running, /sys says what the
// machine has (SPECS.md §6.4).
type sysCPU struct {
	// Online and Present are the kernel range lists verbatim ("0-3,8").
	Online  *string `json:"online"`
	Present *string `json:"present"`
	// Counts are the parsed sizes of those lists; null when the list could not
	// be counted, never 0.
	OnlineCount  *int `json:"online_count"`
	PresentCount *int `json:"present_count"`
	// Topology aggregates the per-CPU topology directories; null when they are
	// not readable.
	Topology *topology `json:"topology"`
}

// topology counts physical packages and cores across every cpuN directory that
// exposes topology. Threads are not reported: /proc/cpuinfo's LogicalCPUs
// already is the thread count, and a second one would invite a cross-check
// between two copies of the same number.
type topology struct {
	// Packages is the number of distinct physical_package_id values.
	Packages *int `json:"packages"`
	// Cores is the number of distinct (package, core_id) pairs: physical
	// cores, not threads.
	Cores *int `json:"cores"`
}

// readSysCPU reads /sys/devices/system/cpu. It returns the files it actually
// read so the caller can report them; nil, nil, nil means sysfs is not there.
func readSysCPU(ctx *engine.Context) (*sysCPU, []string, []string) {
	const base = "/sys/devices/system/cpu"
	if !ctx.Root.IsDir(base) {
		return nil, nil, nil
	}
	out := &sysCPU{}
	files := []string{base}
	var notes []string

	if v, ok := readTrimmed(ctx, base+"/online"); ok {
		files = append(files, base+"/online")
		out.Online = &v
		if n, valid := countCPURanges(v); valid {
			out.OnlineCount = &n
		} else {
			notes = append(notes, "the online CPU list is not a countable range list: "+strconv.Quote(v))
		}
	} else {
		notes = append(notes, base+"/online is not readable (hotplug interface missing)")
	}

	if v, ok := readTrimmed(ctx, base+"/present"); ok {
		files = append(files, base+"/present")
		out.Present = &v
		if n, valid := countCPURanges(v); valid {
			out.PresentCount = &n
		} else {
			notes = append(notes, "the present CPU list is not a countable range list: "+strconv.Quote(v))
		}
	}

	topo, topoNotes := readTopology(ctx, base)
	out.Topology = topo
	notes = append(notes, topoNotes...)

	return out, files, notes
}

// readTopology aggregates /sys/devices/system/cpu/cpuN/topology/. A cpuN
// directory without readable topology (offline CPUs on some kernels, restricted
// sysfs) is skipped rather than counted as core 0 twice.
func readTopology(ctx *engine.Context, base string) (*topology, []string) {
	entries, err := ctx.Root.ReadDir(base)
	if err != nil {
		return nil, []string{"cannot list " + base + ": " + err.Error()}
	}
	cpuDirs := 0
	unread := 0
	packages := make(map[int]struct{})
	cores := make(map[[2]int]struct{}) // {physical_package_id, core_id}
	for _, e := range entries {
		if !e.IsDir() || !isCPUName(e.Name()) {
			continue
		}
		cpuDirs++
		topoDir := base + "/" + e.Name() + "/topology"
		core, okCore := readNonNegativeInt(ctx, topoDir+"/core_id")
		pkg, okPkg := readNonNegativeInt(ctx, topoDir+"/physical_package_id")
		if !okCore || !okPkg {
			unread++
			continue
		}
		packages[pkg] = struct{}{}
		cores[[2]int{pkg, core}] = struct{}{}
	}
	switch {
	case cpuDirs == 0:
		return nil, []string{"no cpuN directory under " + base + "; CPU topology not reported"}
	case len(cores) == 0:
		return nil, []string{"no readable topology under " + base + "/cpuN/topology"}
	}
	// A subset is not the whole: counting the readable cpuN directories while
	// silently dropping the others would publish a lower bound as an exact
	// count, the same lie as a truncated listing reported as complete
	// (SPECS.md §1.3).
	var notes []string
	if unread > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d of %d cpuN directories expose no readable topology: package and core counts are a lower bound",
			unread, cpuDirs))
	}
	return &topology{Packages: intPtr(len(packages)), Cores: intPtr(len(cores))}, notes
}

// isCPUName reports whether a directory entry is a cpuN directory (not
// "cpufreq", not "cpuhotplug").
func isCPUName(name string) bool {
	digits := strings.TrimPrefix(name, "cpu")
	if digits == name || digits == "" {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// countCPURanges counts CPUs in a kernel range list such as "0-3,8-9".
// Implausible lists (negative, reversed, or more than maxCPUs CPUs) are
// invalid, not counted: a hostile /proc or /sys must not become an
// allocation (SPECS.md §1.4).
func countCPURanges(s string) (int, bool) {
	const maxCPUs = 1 << 16
	total := 0
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return 0, false
		}
		loS, hiS, isRange := strings.Cut(item, "-")
		lo, err := strconv.Atoi(strings.TrimSpace(loS))
		if err != nil || lo < 0 {
			return 0, false
		}
		hi := lo
		if isRange {
			hi, err = strconv.Atoi(strings.TrimSpace(hiS))
			if err != nil || hi < lo {
				return 0, false
			}
		}
		total += hi - lo + 1
		if total > maxCPUs || total < 0 {
			return 0, false
		}
	}
	return total, true
}

// readTrimmed reads a small sysfs attribute and returns its trimmed content.
func readTrimmed(ctx *engine.Context, path string) (string, bool) {
	b, _, err := ctx.Root.ReadFileLimited(path, 4096)
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", false
	}
	return s, true
}

func readNonNegativeInt(ctx *engine.Context, path string) (int, bool) {
	s, ok := readTrimmed(ctx, path)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func intPtr(n int) *int { return &n }
