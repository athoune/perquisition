// Package processes publishes the process table and the one field that turns it
// into a graph: the cgroup each process lives in (SPECS.md §6.17).
//
// Every other collector publishes a declaration. `systemd` says a unit is
// enabled, `containers` says a container exists, `supervisors` says a program is
// declared — and none of them says which process belongs to what. The cgroup is
// that edge, it is world-readable, and it needs no privilege and no exec. That
// is the whole reason this collector exists; the rest of the table is the
// identity a service inventory needs anyway.
package processes

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// The bounds of this collector. Every one of them is named in the note that
// reports it: a cap the probe imposed is never a property of the host
// (AGENTS.md rule 8).
const (
	// maxProcesses bounds the table. A host above this is a host we must not
	// turn into a forty-megabyte envelope, and the subset is sorted by pid so
	// two runs truncate identically (SPECS.md §1.6).
	maxProcesses = 8192
	// cmdlineBytes is the window read from /proc/<pid>/cmdline. argv0 fits; the
	// rest is where the passwords are (SPECS.md §6.17, and the reason
	// --collect-argv exists at all).
	cmdlineBytes = 512
	// statBytes and statusBytes bound two files whose size is not advertised
	// by stat(2) on procfs: it reports 0 for both.
	statBytes   = 8 << 10
	statusBytes = 64 << 10
	// userHZ is USER_HZ. It is 100 on every Linux the probe supports, and it is
	// published in the data so that no consumer has to assume it.
	userHZ = 100
	// pfKthread is PF_KTHREAD, from the flags field of /proc/<pid>/stat. It is
	// the only honest way to tell a kernel thread from a process whose cmdline
	// we could not read: a zombie has no exe either, and counting it as a
	// thread would under-report what a consumer must subtract.
	pfKthread = 0x00200000
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "processes",
		Summary:     "Process table with cgroups, namespaces and start time",
		RuntimeOnly: true,
		// The graph is buildable without root: stat, status, cgroup, comm and
		// cmdline are world-readable. Only `exe` needs CAP_SYS_PTRACE for
		// another user's process, and that degrades to `partial` with the count
		// (SPECS.md §6.17, §7).
		Privileged: false,
		Priority:   20,
	}
}

// data is the collector's payload. Field names are the contract (SPECS.md
// §6.17); the JSON tags are what Phase 2 queries.
type data struct {
	CgroupVersion int       `json:"cgroup_version"`
	ClockTicks    int       `json:"clock_ticks"`
	BootTimeUnix  *int64    `json:"boot_time_unix"`
	KernelThreads int       `json:"kernel_threads"`
	Truncated     bool      `json:"truncated"`
	Processes     []process `json:"processes"`
}

// process is one row. Pointers mean "we asked and the answer is not a value":
// a null `exe` on a kernel thread and a null `exe` we were refused look
// different in the notes, and neither is an empty string.
type process struct {
	PID        int      `json:"pid"`
	PPID       int      `json:"ppid"`
	PGID       int      `json:"pgid"`
	SID        int      `json:"sid"`
	Comm       string   `json:"comm"`
	Exe        *string  `json:"exe"`
	State      string   `json:"state"`
	UID        int      `json:"uid"`
	EUID       int      `json:"euid"`
	Cgroup     *string  `json:"cgroup"`
	CgroupV1   *string  `json:"cgroup_v1"`
	NSPids     []int    `json:"ns_pids"`
	StartTicks uint64   `json:"start_ticks"`
	Cmdline    []string `json:"cmdline"`
}

// reading is what one process contributed, evidence included. The counts are
// aggregated into one verdict at the end, because a collector has one status.
type reading struct {
	row         process
	kthread     bool
	exeDenied   bool
	argvCut     bool
	sawCgroupV2 bool
	sawCgroupV1 bool
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	// The engine already skips RuntimeOnly collectors in --root mode; this
	// guard keeps a direct call (a test, a future caller) honest too.
	if ctx.Offline {
		return engine.Skipped(engine.CodeOffline, "offline mode: runtime data unavailable")
	}

	pids, err := listPIDs(ctx)
	if err != nil {
		return listingFailure(err)
	}
	total := len(pids)
	kept, truncated := budgetPIDs(pids, maxProcesses)

	bootTime, bootErr := readBootTime(ctx)

	var (
		rows       = make([]process, 0, len(kept))
		kthreads   int
		exeDenied  int
		argvCut    int
		unreadable int
		sawV1      bool
		sawV2      bool
	)
	for _, pid := range kept {
		got, err := readProcess(ctx, pid)
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist):
			// The process exited between the listing and the read. That is a
			// fact about a busy host, not a gap in the probe (SPECS.md §6.9
			// draws the same line for sockets).
			continue
		default:
			unreadable++
			continue
		}
		rows = append(rows, got.row)
		if got.kthread {
			kthreads++
		}
		if got.exeDenied {
			exeDenied++
		}
		if got.argvCut {
			argvCut++
		}
		sawV1 = sawV1 || got.sawCgroupV1
		sawV2 = sawV2 || got.sawCgroupV2
	}

	out := data{
		CgroupVersion: cgroupVersion(ctx, sawV1, sawV2),
		ClockTicks:    userHZ,
		BootTimeUnix:  bootTime,
		KernelThreads: kthreads,
		Truncated:     truncated,
		Processes:     rows,
	}
	if out.Processes == nil {
		// Probed and empty is a different answer from never probed (§6.10).
		out.Processes = []process{}
	}

	res := verdict(out, counts{
		total:      total,
		kept:       len(kept),
		truncated:  truncated,
		exeDenied:  exeDenied,
		argvCut:    argvCut,
		unreadable: unreadable,
	})
	if bootErr != nil {
		res = res.WithNote(bootErr.Error())
	}
	return res
}

// counts is the evidence the verdict needs, grouped so the decision reads as
// one paragraph instead of five scattered flags.
type counts struct {
	total      int
	kept       int
	truncated  bool
	exeDenied  int
	argvCut    int
	unreadable int
}

// verdict picks the status. Budget first, because "we stopped looking" is a
// larger caveat than "we could not read one field"; then the joins, which are
// the point of the collector; then parse gaps.
func verdict(out data, c counts) *engine.Result {
	switch {
	case c.truncated:
		return engine.Partial(engine.CodeBudget, fmt.Sprintf(
			"%d processes exist, the table stops at our cap of %d: %d rows are not published",
			c.total, maxProcesses, c.total-c.kept), out)
	case c.argvCut > 0:
		return engine.Partial(engine.CodeBudget, fmt.Sprintf(
			"%d command line(s) exceeded our %d-byte window; their argv0 may be cut",
			c.argvCut, cmdlineBytes), out)
	case c.exeDenied > 0:
		return engine.Partial(engine.CodeIncomplete, fmt.Sprintf(
			"%d of %d exe link(s) refused the read (CAP_SYS_PTRACE for another user's process); "+
				"the cgroup join is intact, only the executable name is missing",
			c.exeDenied, c.kept), out)
	case c.unreadable > 0:
		return engine.Partial(engine.CodeIncomplete, fmt.Sprintf(
			"%d of %d process(es) could not be read at all", c.unreadable, c.kept), out)
	}
	return engine.OK(out)
}

// listingFailure separates the three ways there is no table to publish. A
// missing /proc is not an error in this collector: it is a host with nothing to
// say to it, which is `skipped` and not `failed` (SPECS.md §6.15 draws the same
// line between "nothing found" and "nothing looked at").
func listingFailure(err error) *engine.Result {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return engine.Skipped(engine.CodePermission,
			"/proc cannot be listed (hidepid or a hardened mount): there is no process table to read")
	case errors.Is(err, fs.ErrNotExist):
		return engine.Skipped(engine.CodeNotFound,
			"/proc is absent: this host has no process table")
	default:
		return engine.Failedf(engine.CodeIncomplete, err, "cannot list /proc")
	}
}

// budgetPIDs sorts numerically (a string sort would put 10 before 9 and make the
// truncation arbitrary) and applies the cap. It is a function so the truncation
// is testable without materialising eight thousand fixture directories.
func budgetPIDs(pids []int, max int) (kept []int, truncated bool) {
	sort.Ints(pids)
	if len(pids) > max {
		return pids[:max], true
	}
	return pids, false
}

// listPIDs returns the numeric entries of /proc. `self`, `thread-self`, `net`,
// `sys` and the like are not processes; the name filter is the kernel's own
// convention and the IsDir check keeps a stray file from being parsed as one.
func listPIDs(ctx *engine.Context) ([]int, error) {
	entries, err := ctx.Root.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	pids := make([]int, 0, len(entries))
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
	return pids, nil
}

// readProcess reads one process. A vanished process is ErrNotExist and is
// filtered by the caller; everything else is counted.
func readProcess(ctx *engine.Context, pid int) (reading, error) {
	base := "/proc/" + strconv.Itoa(pid)

	rawStat, _, err := ctx.Root.ReadFileLimited(base+"/stat", statBytes)
	if err != nil {
		return reading{}, err
	}
	st, err := parseStat(rawStat)
	if err != nil {
		return reading{}, fmt.Errorf("%s/stat: %w", base, err)
	}

	row := process{
		PID:        pid,
		PPID:       st.ppid,
		PGID:       st.pgid,
		SID:        st.sid,
		Comm:       st.comm,
		State:      st.state,
		StartTicks: st.startTicks,
		NSPids:     []int{pid},
	}

	got := reading{row: row, kthread: st.flags&pfKthread != 0}

	// status: Uid and NSpid. A process that exits here loses only these fields,
	// so the row stays with what stat gave.
	if raw, _, err := ctx.Root.ReadFileLimited(base+"/status", statusBytes); err == nil {
		uid, euid, nsPids, ok := parseStatus(raw)
		if ok {
			got.row.UID = uid
			got.row.EUID = euid
			if len(nsPids) > 0 {
				got.row.NSPids = nsPids
			}
		}
	}

	// cgroup: the join key (§3.1). Never optional — a null here means the file
	// refused, and the notes say which.
	if raw, _, err := ctx.Root.ReadFileLimited(base+"/cgroup", statBytes); err == nil {
		v2, v1 := parseCgroup(raw)
		got.row.Cgroup = v2
		got.row.CgroupV1 = v1
		got.sawCgroupV2 = v2 != nil
		got.sawCgroupV1 = v1 != nil
	}

	// exe: a symlink, so readlink. ENOENT is the normal answer for a kernel
	// thread and for a process that just exited; a refusal is a different fact.
	if target, err := ctx.Root.Readlink(base + "/exe"); err == nil {
		got.row.Exe = &target
	} else if errors.Is(err, fs.ErrPermission) {
		got.exeDenied = true
	}

	// cmdline: argv0 only. The NUL is the separator the kernel guarantees; a
	// window that ends before it means we cut argv0, which is our budget and
	// not the host's (AGENTS.md rule 8).
	if raw, truncated, err := ctx.Root.ReadFileLimited(base+"/cmdline", cmdlineBytes); err == nil {
		got.row.Cmdline = splitNul(raw)
		if got.row.Cmdline == nil {
			got.row.Cmdline = []string{}
		}
		// A window that ends before the first NUL cut argv0 itself: our
		// budget, not a property of the host (AGENTS.md rule 8).
		got.argvCut = truncated && !strings.Contains(string(raw), "\x00")
	}

	return got, nil
}

// splitNul splits a cmdline on NUL and keeps argv0 only: the rest is where
// `-p hunter2` lives, and the audit is archived (SPECS.md §6.17). The full
// vector arrives with --collect-argv, an engine flag that lands on its own
// branch, not inside a collector.
func splitNul(raw []byte) []string {
	s := strings.TrimRight(string(raw), "\x00")
	if s == "" {
		return nil
	}
	argv0, _, _ := strings.Cut(s, "\x00")
	return []string{argv0}
}

// statInfo is the subset of /proc/<pid>/stat this collector needs, with the
// field numbers of proc(5) in the comments: reading them by number is the whole
// trick, because the file has no names.
type statInfo struct {
	comm       string
	state      string
	ppid       int
	pgid       int
	sid        int
	flags      uint64
	startTicks uint64
}

// parseStat parses /proc/<pid>/stat without assuming anything about comm.
//
// comm is the one field that can contain spaces and parentheses ("(sd-pam)",
// "(kworker/0:1H-kblockd)"), so the file cannot be split on whitespace: the
// name is between the *first* '(' and the *last* ')', and every field after it
// is whitespace-separated. Slicing at the first ')' instead treats the tail of
// a parenthesised name as fields, and every number after it shifts — the kind
// of bug that reads as a plausible ppid.
func parseStat(raw []byte) (statInfo, error) {
	var st statInfo
	s := string(raw)
	open := strings.IndexByte(s, '(')
	closing := strings.LastIndexByte(s, ')')
	if open < 0 || closing < open {
		return st, errors.New("no comm field")
	}
	st.comm = s[open+1 : closing]

	// fields[0] is stat field 3 (state); starttime is field 22, so fields[19].
	fields := strings.Fields(s[closing+1:])
	if len(fields) < 20 {
		return st, fmt.Errorf("%d fields after comm, want at least 20", len(fields))
	}
	st.state = fields[0]

	var err error
	for _, spec := range []struct {
		dst  *int
		idx  int
		what string
	}{
		{&st.ppid, 1, "ppid"},
		{&st.pgid, 2, "pgid"},
		{&st.sid, 3, "sid"},
	} {
		if *spec.dst, err = strconv.Atoi(fields[spec.idx]); err != nil {
			return st, fmt.Errorf("%s: %w", spec.what, err)
		}
	}
	if st.flags, err = strconv.ParseUint(fields[6], 10, 64); err != nil {
		return st, fmt.Errorf("flags: %w", err)
	}
	if st.startTicks, err = strconv.ParseUint(fields[19], 10, 64); err != nil {
		return st, fmt.Errorf("starttime: %w", err)
	}
	return st, nil
}

// parseStatus returns Uid (real and effective) and NSpid. The boolean is false
// when the file carried no Uid line: then the caller keeps what stat gave
// instead of publishing zeroes that read like root.
func parseStatus(raw []byte) (uid, euid int, nsPids []int, ok bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "Uid:"):
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) < 2 {
				continue
			}
			real, err1 := strconv.Atoi(fields[0])
			eff, err2 := strconv.Atoi(fields[1])
			if err1 != nil || err2 != nil {
				continue
			}
			uid, euid, ok = real, eff, true
		case strings.HasPrefix(line, "NSpid:"):
			for _, f := range strings.Fields(strings.TrimPrefix(line, "NSpid:")) {
				if n, err := strconv.Atoi(f); err == nil {
					nsPids = append(nsPids, n)
				}
			}
		}
	}
	return uid, euid, nsPids, ok
}

// parseCgroup returns the unified path (v2) and the name=systemd path (v1).
//
// A v1 host prints one line per controller, `N:controller:path`; a unified host
// prints exactly `0::path`. Publishing only the v2 form would publish null for
// every process on the 2016-vintage server this tool is for, and a flat
// inventory reads exactly like a correct one (§3.1).
func parseCgroup(raw []byte) (v2, v1 *string) {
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
			v2 = &path
		case parts[1] == "name=systemd":
			v1 = &path
		}
	}
	return v2, v1
}

// cgroupVersion answers once, for the whole audit, which cgroup interface the
// host speaks. /proc/self/cgroup is the cheapest witness; when it is absent (a
// fixture, an unusual root) the answer comes from what the rows saw, and 0 says
// "this host has no cgroup filesystem" — an answer, not a gap.
func cgroupVersion(ctx *engine.Context, sawV1, sawV2 bool) int {
	if raw, _, err := ctx.Root.ReadFileLimited("/proc/self/cgroup", statBytes); err == nil {
		v2, v1 := parseCgroup(raw)
		switch {
		case v2 != nil:
			return 2
		case v1 != nil:
			return 1
		}
	}
	switch {
	case sawV2:
		return 2
	case sawV1:
		return 1
	}
	return 0
}

// readBootTime is what makes start_ticks mean anything. /proc/stat carries
// "btime <unix seconds>" since forever; without it a consumer can compare two
// processes but cannot date either. A missing btime is reported as a note, and
// the field stays null rather than being filled with our own clock — the probe
// has no reason to guess the host's boot time.
func readBootTime(ctx *engine.Context) (*int64, error) {
	raw, _, err := ctx.Root.ReadFileLimited("/proc/stat", statusBytes)
	if err != nil {
		return nil, fmt.Errorf("boot time unavailable (%v): process ages cannot be computed from start_ticks", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "btime ") {
			continue
		}
		seconds, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("/proc/stat btime is unparsable (%v): process ages cannot be computed", err)
		}
		return &seconds, nil
	}
	return nil, errors.New("/proc/stat carries no btime line: process ages cannot be computed")
}
