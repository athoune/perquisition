// Package init detects PID 1, the init system and containerisation.
//
// It runs first and publishes its result as a shared fact (SPECS.md §5), because
// half the other collectors need to know whether they even apply. Its verdicts
// are conservative: "unknown" is a valid answer and is preferred over a guess
// that would silently change another collector's behaviour.
package init

import (
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/facts"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "init",
		Summary: "PID 1, init system and container detection",
		// Priority 0 and Prerequisite: everything else may consume the facts.
		Priority:     0,
		Prerequisite: true,
	}
}

type data struct {
	PID1        *string  `json:"pid1"`
	PID1Exe     *string  `json:"pid1_exe"`
	InitSystem  string   `json:"init_system"`
	IsContainer bool     `json:"is_container"`
	Signals     []string `json:"signals"`
}

// Init systems we can name. Anything else is "unknown" on purpose.
const (
	systemd  = "systemd"
	openrc   = "openrc"
	sysvinit = "sysvinit"
	busybox  = "busybox"
	unknown  = "unknown"
)

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	var signals []string

	pid1 := readTrimmed(ctx, "/proc/1/comm", 256)
	var pid1Exe *string
	if link, err := ctx.Root.Readlink("/proc/1/exe"); err == nil {
		pid1Exe = &link
	}

	container, containerSignals := detectContainer(ctx)
	signals = append(signals, containerSignals...)

	system := detectInitSystem(ctx, pid1, &signals)

	out := data{
		PID1:        pid1,
		PID1Exe:     pid1Exe,
		InitSystem:  system,
		IsContainer: container,
		Signals:     signals,
	}
	if out.Signals == nil {
		out.Signals = []string{}
	}

	// Facts must be published even when the result is partial: a consumer that
	// runs after us uses them either way.
	ctx.Facts.SetInit(facts.Init{
		PID1:        deref(pid1),
		PID1Exe:     deref(pid1Exe),
		InitSystem:  system,
		IsContainer: container,
		Signals:     append([]string(nil), signals...),
	})

	res := engine.OK(out)
	if ctx.Offline {
		res = engine.Partial(engine.CodeOffline, "offline mode: /proc unavailable, detection from filesystem artifacts only", out)
	}
	return res
}

// detectInitSystem prefers PID 1 (the truth) and falls back to artifacts (what
// an offline image can offer).
func detectInitSystem(ctx *engine.Context, pid1 *string, signals *[]string) string {
	comm := ""
	if pid1 != nil {
		comm = *pid1
	}
	add := func(format string) { *signals = append(*signals, format) }

	switch comm {
	case "systemd":
		add("pid1=systemd")
		return systemd
	case "openrc-init":
		add("pid1=openrc-init")
		return openrc
	case "init":
		// Busybox's init and sysvinit are both called "init"; the filesystem
		// decides.
		if ctx.Root.Exists("/etc/runlevels") {
			add("pid1=init;/etc/runlevels")
			return openrc
		}
		if ctx.Root.Exists("/bin/busybox") || ctx.Root.Exists("/usr/bin/busybox") {
			add("pid1=init;busybox")
			return busybox
		}
		add("pid1=init")
		return sysvinit
	}

	// Artifact fallback: live systems where /proc is hidden, and images.
	if ctx.Root.Exists("/run/systemd/system") {
		add("/run/systemd/system")
		return systemd
	}
	if ctx.Root.Exists("/etc/runlevels") {
		add("/etc/runlevels")
		return openrc
	}
	if ctx.Root.Exists("/etc/inittab") {
		add("/etc/inittab")
		return sysvinit
	}
	if ctx.Root.Exists("/bin/busybox") || ctx.Root.Exists("/usr/bin/busybox") {
		add("busybox binary")
		return busybox
	}
	add("no init artifact")
	return unknown
}

// detectContainer collects container signals. Strong evidence (a marker file or
// a cgroup path) wins; overlay mounts and a PID mismatch are recorded as
// signals without flipping the verdict on their own.
func detectContainer(ctx *engine.Context) (bool, []string) {
	var signals []string
	container := false

	markers := map[string]string{
		"/.dockerenv":            "docker:/.dockerenv",
		"/run/.containerenv":     "podman:/run/.containerenv",
		"/run/systemd/container": "container:/run/systemd/container",
	}
	for path, signal := range markers {
		if ctx.Root.Exists(path) {
			signals = append(signals, signal)
			container = true
		}
	}

	if cgroup, _, err := ctx.Root.ReadFileLimited("/proc/1/cgroup", 64<<10); err == nil {
		text := string(cgroup)
		for _, needle := range []string{"docker", "kubepods", "containerd", "libpod", "lxc", "garden"} {
			if strings.Contains(text, needle) {
				signals = append(signals, "cgroup:"+needle)
				container = true
			}
		}
	}

	// /proc/1/sched prints the PID in the initial namespace, so a value other
	// than 1 means PID 1 here is not PID 1 there. It is the one heuristic that
	// survives cgroup v2, where /proc/1/cgroup is just "0::/".
	if sched, _, err := ctx.Root.ReadFileLimited("/proc/1/sched", 4096); err == nil {
		if pid, ok := schedPID(string(sched)); ok && pid != 1 {
			signals = append(signals, "sched:pid="+strconv.Itoa(pid))
			container = true
		}
	}

	if mounts, _, err := ctx.Root.ReadFileLimited("/proc/self/mountinfo", 512<<10); err == nil {
		if strings.Contains(string(mounts), " - overlay overlay ") {
			signals = append(signals, "mount:overlay")
			// Weak on its own: an operator may boot an overlay rootfs. Recorded,
			// not decisive.
		}
	}

	sort.Strings(signals)
	return container, signals
}

// schedPID extracts N from "comm (N, #threads: M)".
func schedPID(s string) (int, bool) {
	open := strings.LastIndexByte(s, '(')
	if open < 0 {
		return 0, false
	}
	rest := s[open+1:]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(rest[:comma]))
	if err != nil {
		return 0, false
	}
	return pid, true
}

func readTrimmed(ctx *engine.Context, path string, max int64) *string {
	b, truncated, err := ctx.Root.ReadFileLimited(path, max)
	if err != nil || truncated {
		return nil
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
