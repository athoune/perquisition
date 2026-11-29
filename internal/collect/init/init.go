// Package init detects PID 1, the init system and containerisation.
//
// It runs first and publishes its result as a shared fact (SPECS.md §5), because
// half the other collectors need to know whether they even apply. Its verdicts
// are conservative: "unknown" is a valid answer and is preferred over a guess
// that would silently change another collector's behaviour.
//
// The init-system ladder itself lives in internal/svc (SPECS.md §12): a
// container's interior asks the same question of its own root (§6.18), and one
// implementation of "which init is this" cannot drift from the other. This
// collector keeps PID 1 and containerisation, which are the host's own facts.
package init

import (
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/facts"
	"github.com/athoune/perquisition/internal/svc"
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

// The two init-system names this package spells out on its own (a skip message
// and the tests above). The ladder and the full vocabulary live in
// internal/svc (SPECS.md §5 read by §6.18 against a container's root).
const (
	openrc  = svc.OpenRC
	unknown = svc.Unknown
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

	system := svc.InitSystem(ctx, pid1, &signals)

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
