package network

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
)

// owner is the process a socket inode belongs to.
type owner struct {
	pid    int
	comm   *string
	exe    *string
	cgroup *string
}

// scanStats records how far the fd scan got. The counters are the evidence
// behind the degraded status (SPECS.md §1.3): an unexplained partial is a
// silent gap.
type scanStats struct {
	// denied counts processes whose /proc/<pid>/fd was refused — without root,
	// that is every process owned by another user.
	denied int
	// missing counts sockets that ended the scan without an owner.
	missing int
	// timedOut reports that the budget (network.proc_scan_timeout) expired.
	timedOut bool
}

// scanOwners maps socket inodes to the processes holding them.
//
// The scan is time-boxed by keywords.yaml network.proc_scan_timeout (5 s by
// default, SPECS.md §6.9): a legacy host with hundreds of processes must not
// turn a 15 s collector budget into an unbounded walk. Pids are visited in
// ascending order, so the lowest pid wins a shared socket and two runs on the
// same input agree (§1.6). The scan stops as soon as every wanted inode has
// an owner: at that point the refused processes cannot add anything.
func scanOwners(ctx *engine.Context, sockets []socket) (map[string]owner, scanStats, error) {
	var stats scanStats

	wanted := make(map[string]bool, len(sockets))
	for _, s := range sockets {
		if s.inode != "" {
			wanted[s.inode] = true
		}
	}
	stats.missing = len(wanted)
	if len(wanted) == 0 {
		return nil, stats, nil
	}

	timeout := ctx.Config.Network.ProcScanTimeout.Or(5 * time.Second)
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	entries, err := ctx.Root.ReadDir("/proc")
	if err != nil {
		return nil, stats, fmt.Errorf("read /proc: %w", err)
	}

	owners := make(map[string]owner, len(wanted))
	for _, pid := range processIDs(entries) {
		if scanCtx.Err() != nil {
			stats.timedOut = true
			break
		}
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := ctx.Root.ReadDir(fdDir)
		if err != nil {
			// ENOENT is a process exiting under us — not our gap, not the
			// host's fault. Only a refusal counts against the coverage.
			if errors.Is(err, fs.ErrPermission) {
				stats.denied++
			}
			continue
		}
		for _, fd := range fds {
			target, err := ctx.Root.Readlink(fdDir + "/" + fd.Name())
			if err != nil {
				continue // raced with exit; the inode stays unmapped
			}
			inode, ok := socketInode(target)
			if !ok || !wanted[inode] {
				continue
			}
			if _, done := owners[inode]; done {
				continue // pids ascend, so the lowest pid already won
			}
			owners[inode] = lookupOwner(ctx, pid)
			stats.missing--
		}
		if stats.missing == 0 {
			break
		}
	}
	return owners, stats, nil
}

// processIDs keeps the numeric directories of /proc — the pids — in ascending
// order. "self" and "net" are not pids; a pid of 0 is the kernel.
func processIDs(entries []fs.DirEntry) []int {
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue // "self" and "thread-self" are symlinks anyway
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids
}

// socketInode extracts "1234" from `socket:[1234]`, the fd symlink target.
func socketInode(target string) (string, bool) {
	rest, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return "", false
	}
	inode, ok := strings.CutSuffix(rest, "]")
	if !ok || inode == "" {
		return "", false
	}
	return inode, true
}

// lookupOwner reads the identity of one process. comm, exe and cgroup may be
// null — a kernel thread has no exe, and a read racing with exit answers
// nothing — while the pid stays: it is what Phase 2 needs to ask follow-up
// questions.
func lookupOwner(ctx *engine.Context, pid int) owner {
	o := owner{pid: pid}
	base := fmt.Sprintf("/proc/%d", pid)
	o.comm = readTrimmed(ctx, base+"/comm", 256)
	if exe, err := ctx.Root.Readlink(base + "/exe"); err == nil {
		o.exe = &exe
	}
	// The cgroup is what turns "a socket with a pid" into "a socket served by
	// this unit or this container" (SPECS.md §6.9). It is read here, in the
	// scan that already opened /proc/<pid>, and not left to a join: a consumer
	// holding `--only network` has no process table to join against.
	if raw, truncated, err := ctx.Root.ReadFileLimited(base+"/cgroup", 4096); err == nil && !truncated {
		o.cgroup = ownerCgroup(raw)
	}
	return o
}

// ownerCgroup resolves /proc/<pid>/cgroup to one path, in the host's spelling.
//
// A unified host prints exactly `0::/system.slice/docker-<id>.scope`; a v1 host
// prints one line per controller and the `name=systemd` line is the one that
// names a unit. Publishing only the unified form would publish null for every
// socket on the 2016-vintage server this tool is for, and an attribution that
// is silently absent reads exactly like a socket nobody owns (§1.3).
func ownerCgroup(raw []byte) *string {
	var unified, systemd *string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := parts[2]
		switch {
		case parts[0] == "0" && parts[1] == "":
			unified = &path
		case parts[1] == "name=systemd":
			systemd = &path
		}
	}
	if unified != nil {
		return unified
	}
	return systemd
}

// attachOwners fills pid/comm/exe/cgroup on every socket that has an owner.
func attachOwners(owners map[string]owner, sockets []socket) {
	for i := range sockets {
		o, ok := owners[sockets[i].inode]
		if !ok {
			continue
		}
		pid := o.pid
		sockets[i].PID = &pid
		sockets[i].Comm = o.comm
		sockets[i].Exe = o.exe
		sockets[i].Cgroup = o.cgroup
	}
}

// readTrimmed reads a small text file and trims the kernel's trailing
// newline. Truncated means "not what this field claims to be", so null.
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
