package containers

import (
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/svc"
)

// The cgroup tier is what a host answers with when the runtime has no protocol
// this version speaks: containerd, cri-o and anything CRI-shaped publish their
// containers as kernel facts — a scope name, a pid, a cgroup path — and nothing
// else. That is enough to publish the container's existence, its runtime and
// the edge §3.1 needs (`containers[].cgroup`), and not enough to name it: the
// `name` and `image` stay null, with a note saying why, because a name guessed
// from a cgroup path is the wrong positive of AGENTS rule 7.
//
// It runs last on purpose: an id an API already published is not published
// twice, and the tier never overrides a daemon's answer with the kernel's.
type cgroupRow struct {
	runtime string
	pid     int
	cgroup  string
}

// cgroupMarkers maps the spelling a scope names a runtime with (SPECS.md
// §6.18's runtime table) onto the published id. The order matters only for
// readability: each pattern is a prefix, so at most one matches.
var cgroupMarkers = []struct {
	prefix  string
	runtime string
}{
	{"docker-", RuntimeDocker},
	{"cri-containerd-", RuntimeContainerd},
	{"crio-", RuntimeCrio},
	{"libpod-", RuntimePodman},
	{"cri-o-", RuntimeCrio},
}

// scanCgroups walks /proc once, bounded, and publishes the containers no API
// named. It also records presence evidence for a runtime that has containers
// but no socket this version can ask.
func (s *scan) scanCgroups() {
	if _, err := s.ctx.Root.ReadDir("/proc"); err != nil {
		s.addSource("cgroup", "proc", svc.OutcomeOf(err), nil)
		return
	}

	pids, truncated := listProcPIDs(s.ctx, s.cfg.Budget.MaxProcScan)
	if truncated {
		s.note("our /proc scan budget (%d pids) cut the cgroup tier: containers whose init was not scanned may be missing",
			s.cfg.Budget.MaxProcScan)
	}
	s.addSource("cgroup", "proc", svc.OutcomeRead, nil)

	rows := map[string]cgroupRow{}
	for _, pid := range pids {
		if s.ctx.Err() != nil {
			s.note("container cgroup scan stopped: collector deadline reached")
			break
		}
		raw, _, err := s.ctx.Root.ReadFileLimited("/proc/"+strconv.Itoa(pid)+"/cgroup", 8<<10)
		if err != nil {
			// A process that exited between the listing and the read is a busy
			// host, not a gap: nothing to report.
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			path := cgroupPath(line)
			if path == "" {
				continue
			}
			if id, runtimeID, ok := parseContainerScope(path); ok {
				row := rows[id]
				// The lowest pid is the container's init: the shim's children
				// share the scope, and the smallest number is the one §3.1 joins.
				if row.pid == 0 || pid < row.pid {
					row = cgroupRow{runtime: runtimeID, pid: pid, cgroup: path}
				}
				rows[id] = row
				s.detected[runtimeID] = true
				continue
			}
			if runtimeID, ok := runtimeFromPath(path); ok {
				s.detected[runtimeID] = true
			}
		}
	}

	ids := make([]string, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	anonymous := map[string]int{}
	for _, id := range ids {
		if s.ids[id] || coveredByPrefix(s.ids, id) {
			continue
		}
		row := rows[id]
		anonymous[row.runtime]++
		s.containers = append(s.containers, anonymousContainer(id, row))
	}

	for _, runtimeID := range sortedRuntimeIDs(anonymous) {
		s.prob(engine.CodeIncomplete,
			"runtime %s: %d container(s) named only by their cgroup; this version has no client for it, so their name, image and interior are unknown (SPECS.md §12)",
			runtimeID, anonymous[runtimeID])
	}
}

// anonymousContainer publishes a container the kernel named and nobody else
// described. Everything that needs the daemon — name, image, creation, exit
// code, restart policy, ports, posture — is null, not zero: a cgroup does not
// carry them, and an empty list would read as "this container has no ports".
func anonymousContainer(id string, row cgroupRow) container {
	pid := row.pid
	cgroup := row.cgroup
	return container{
		ID:      id,
		Runtime: row.runtime,
		Source:  SourceCgroup,
		State:   StateUnknown,
		Health:  HealthUnknown,
		PID:     &pid,
		Cgroup:  &cgroup,
		Interior: interior{
			Source:  interiorNone,
			Outcome: svc.OutcomeNotAttempted,
		},
		// No API to ask: a cgroup carries no write layer. `absent` says the
		// source has no such fact, which is not the same as an empty layer.
		Writable: writable{Paths: []change{}, Outcome: svc.OutcomeAbsent},
	}
}

// listProcPIDs lists the numeric entries of /proc, sorted numerically so the
// cap keeps the same subset on every run (§1.6). A string sort would put 10
// before 9 and make the truncation arbitrary.
func listProcPIDs(ctx *engine.Context, max int) (pids []int, truncated bool) {
	entries, err := ctx.Root.ReadDir("/proc")
	if err != nil {
		return nil, false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	if max > 0 && len(pids) > max {
		return pids[:max], true
	}
	return pids, false
}

// cgroupPath extracts the path from one /proc/<pid>/cgroup line: v2 writes
// "0::/path", v1 writes "id:controllers:/path".
func cgroupPath(line string) string {
	parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
	if len(parts) != 3 {
		return ""
	}
	return parts[2]
}

// parseContainerScope recognises a scope whose name carries a container id:
// docker-<id>.scope, cri-containerd-<id>.scope, crio-<id>.scope,
// libpod-<id>.scope, and the old v1 cgroupfs spelling /docker/<id>.
func parseContainerScope(path string) (id, runtimeID string, ok bool) {
	base := path
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".scope")
	for _, m := range cgroupMarkers {
		if strings.HasPrefix(base, m.prefix) {
			candidate := strings.TrimPrefix(base, m.prefix)
			if validID(candidate) {
				return candidate, m.runtime, true
			}
		}
	}
	// v1 cgroupfs: /docker/<64 hex>.
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 2 && parts[len(parts)-2] == "docker" && validID(parts[len(parts)-1]) {
		return parts[len(parts)-1], RuntimeDocker, true
	}
	return "", "", false
}

// validID accepts a container id as the runtimes spell it: 64 lowercase hex
// characters. Anything shorter or mixed-case is a service name, not an id, and
// publishing it would invent a container.
func validID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// runtimeFromPath recognises a runtime's own cgroup subtree even when the
// process in it is not a container's init: the kubelet's scope, a shim's
// machine slice. It is presence evidence, never an inventory row.
func runtimeFromPath(path string) (string, bool) {
	switch {
	case strings.Contains(path, "kubepods"), strings.Contains(path, "containerd.service"):
		return RuntimeContainerd, true
	case strings.Contains(path, "crio"):
		return RuntimeCrio, true
	case strings.Contains(path, "libpod"):
		return RuntimePodman, true
	case strings.Contains(path, "docker"):
		return RuntimeDocker, true
	}
	return "", false
}

// coveredByPrefix reports whether a 64-hex id is already published — a daemon
// may report a short id in the list response and the kernel always writes the
// full one, and two rows for one container would be the two-truths bug.
func coveredByPrefix(known map[string]bool, id string) bool {
	for k := range known {
		if strings.HasPrefix(id, k) || strings.HasPrefix(k, id) {
			return true
		}
	}
	return false
}

func sortedRuntimeIDs(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
