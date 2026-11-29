package processes

import (
	"fmt"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// statLine builds a /proc/<pid>/stat with the twenty fields this collector
// reads, in the kernel's order (proc(5)). Everything after starttime is filler:
// the collector must not depend on it, and a test that fills it in would hide
// an off-by-one in the field numbering.
func statLine(pid int, comm, state string, ppid, pgid, sid int, flags, startTicks uint64) string {
	return fmt.Sprintf(
		"%d (%s) %s %d %d %d 0 -1 %d 0 0 0 0 0 0 0 0 20 0 1 0 %d 4096 100 18446744073709551615",
		pid, comm, state, ppid, pgid, sid, flags, startTicks)
}

// statusFile is the subset of /proc/<pid>/status the collector reads.
func statusFile(uid, euid int, nsPids ...int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Name:\tstub\n")
	fmt.Fprintf(&b, "Uid:\t%d\t%d\t%d\t%d\n", uid, euid, euid, euid)
	fmt.Fprintf(&b, "Gid:\t0\t0\t0\t0\n")
	if len(nsPids) > 0 {
		parts := make([]string, len(nsPids))
		for i, n := range nsPids {
			parts[i] = fmt.Sprint(n)
		}
		fmt.Fprintf(&b, "NSpid:\t%s\n", strings.Join(parts, "\t"))
	}
	return b.String()
}

// unifiedHost is a systemd host with a unit, a container, a kernel thread and a
// zombie: the four shapes one table has to carry without confusing them.
func unifiedHost() map[string]string {
	return map[string]string{
		"/proc/stat":         "cpu  1 2 3 4 5 6 7 8 9 10\nbtime 1762000000\n",
		"/proc/1/stat":       statLine(1, "systemd", "S", 0, 1, 1, 0x400040, 1),
		"/proc/1/status":     statusFile(0, 0, 1),
		"/proc/1/cgroup":     "0::/init.scope\n",
		"/proc/1/cmdline":    "/sbin/init\x00",
		"/proc/2/stat":       statLine(2, "kthreadd", "S", 0, 0, 0, pfKthread, 0),
		"/proc/2/status":     statusFile(0, 0),
		"/proc/2/cgroup":     "0::/\n",
		"/proc/2/cmdline":    "",
		"/proc/77/stat":      statLine(77, "logrotate", "Z", 1, 1, 1, 0, 900),
		"/proc/77/status":    statusFile(0, 0),
		"/proc/77/cgroup":    "0::/system.slice/logrotate.service\n",
		"/proc/77/cmdline":   "",
		"/proc/300/stat":     statLine(300, "dockerd", "S", 1, 300, 300, 0, 5000),
		"/proc/300/status":   statusFile(0, 0),
		"/proc/300/cgroup":   "0::/system.slice/docker.service\n",
		"/proc/300/cmdline":  "/usr/bin/dockerd\x00-H\x00unix:///run/docker.sock\x00",
		"/proc/4812/stat":    statLine(4812, "openrc-init", "S", 300, 4812, 4812, 0, 70000),
		"/proc/4812/status":  statusFile(0, 0, 4812, 1),
		"/proc/4812/cgroup":  "0::/system.slice/docker-abc123.scope\n",
		"/proc/4812/cmdline": "/sbin/openrc-init\x00",
	}
}

func TestUnifiedHostTable(t *testing.T) {
	dir := enginetest.Tree(t, unifiedHost())
	enginetest.Symlink(t, dir, "/usr/lib/systemd/systemd", "/proc/1/exe")
	enginetest.Symlink(t, dir, "/usr/bin/dockerd", "/proc/300/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "processes"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(res.Notes) != 0 {
		t.Errorf("a complete host must produce no notes, got %v", res.Notes)
	}

	out := res.Data.(data)
	if out.CgroupVersion != 2 {
		t.Errorf("cgroup_version = %d, want 2", out.CgroupVersion)
	}
	if out.ClockTicks != 100 {
		t.Errorf("clock_ticks = %d, want 100", out.ClockTicks)
	}
	if out.BootTimeUnix == nil || *out.BootTimeUnix != 1762000000 {
		t.Errorf("boot_time_unix = %v, want the btime line", out.BootTimeUnix)
	}
	if out.KernelThreads != 1 {
		t.Errorf("kernel_threads = %d, want 1", out.KernelThreads)
	}
	if out.Truncated {
		t.Error("truncated on a five-process host")
	}

	// Sorted by pid, numerically: a string sort would place 4812 before 77.
	want := []int{1, 2, 77, 300, 4812}
	if len(out.Processes) != len(want) {
		t.Fatalf("%d processes, want %d: %v", len(out.Processes), len(want), out.Processes)
	}
	for i, pid := range want {
		if out.Processes[i].PID != pid {
			t.Fatalf("row %d is pid %d, want %d (order is numeric)", i, out.Processes[i].PID, pid)
		}
	}

	one := out.Processes[0]
	assertString(t, one.Comm, "systemd", "comm")
	assertString(t, one.State, "S", "state")
	assertInt(t, one.PPID, 0, "ppid")
	assertInt(t, one.PGID, 1, "pgid")
	assertInt(t, one.SID, 1, "sid")
	assertUint(t, one.StartTicks, 1, "start_ticks")
	assertStringPtr(t, one.Exe, "/usr/lib/systemd/systemd", "exe")
	assertStringPtr(t, one.Cgroup, "/init.scope", "cgroup")
	if one.CgroupV1 != nil {
		t.Errorf("cgroup_v1 = %q on a unified host, want null", *one.CgroupV1)
	}
	if got := strings.Join(one.Cmdline, "\x00"); got != "/sbin/init" {
		t.Errorf("cmdline = %q, want argv0 only", got)
	}
	if len(one.NSPids) != 1 || one.NSPids[0] != 1 {
		t.Errorf("ns_pids = %v, want [1]", one.NSPids)
	}

	// The container's init: NSpid says so without entering the namespace, and
	// the cgroup is the edge to its scope (§3.1).
	init := out.Processes[4]
	if len(init.NSPids) != 2 || init.NSPids[0] != 4812 || init.NSPids[1] != 1 {
		t.Errorf("ns_pids = %v, want the host pid then the inner pid 1", init.NSPids)
	}
	assertStringPtr(t, init.Cgroup, "/system.slice/docker-abc123.scope", "cgroup")

	// argv0 only: the rest of the command line is where the password is.
	dockerd := out.Processes[3]
	if len(dockerd.Cmdline) != 1 || dockerd.Cmdline[0] != "/usr/bin/dockerd" {
		t.Errorf("cmdline = %q, want argv0 only (§6.17)", dockerd.Cmdline)
	}

	// A zombie keeps its row and its state letter; only the kernel thread
	// counts as one.
	zombie := out.Processes[2]
	assertString(t, zombie.State, "Z", "state of a zombie")
	if zombie.Exe != nil {
		t.Errorf("a zombie has no exe link, got %q", *zombie.Exe)
	}
	if len(zombie.Cmdline) != 0 {
		t.Errorf("a zombie has no cmdline, got %q", zombie.Cmdline)
	}
}

func TestCgroupV1HostPublishesBothSpellings(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/stat":      "btime 1600000000\n",
		"/proc/9/stat":    statLine(9, "sshd", "S", 1, 9, 9, 0, 42),
		"/proc/9/status":  statusFile(0, 0),
		"/proc/9/cmdline": "/usr/sbin/sshd\x00",
		// A v1 host: one line per controller, and the name=systemd line is the
		// one that says which unit the process belongs to.
		"/proc/9/cgroup": "12:cpuset:/\n" +
			"11:devices:/system.slice/sshd.service\n" +
			"1:name=systemd:/system.slice/sshd.service\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "processes"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.CgroupVersion != 1 {
		t.Errorf("cgroup_version = %d, want 1", out.CgroupVersion)
	}
	row := out.Processes[0]
	if row.Cgroup != nil {
		t.Errorf("cgroup = %q on a v1 host, want null (§3.1)", *row.Cgroup)
	}
	assertStringPtr(t, row.CgroupV1, "/system.slice/sshd.service", "cgroup_v1")
}

func TestAbsentProcIsSkippedNotFailed(t *testing.T) {
	// An empty root: no process table to read, which is an answer about this
	// host and not a failure of the probe (§6.17, §6.15).
	res := enginetest.Run(t, enginetest.Lookup(t, "processes"), "", enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("error = %v, want not_found", res.Error)
	}
	if res.Data != nil {
		t.Errorf("data = %v on a skipped collector, want null", res.Data)
	}
}

func TestOfflineModeIsSkipped(t *testing.T) {
	dir := enginetest.Tree(t, unifiedHost())
	res := enginetest.Run(t, enginetest.Lookup(t, "processes"), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeOffline {
		t.Fatalf("error = %v, want offline_mode", res.Error)
	}
}

func TestVanishedProcessIsNotGap(t *testing.T) {
	// A directory with no files inside it is a process that exited between the
	// listing and the read, and §6.9 draws the same line for sockets: the host
	// is busy, the probe is not blind.
	dir := enginetest.Tree(t, map[string]string{
		"/proc/stat":    "btime 1762000000\n",
		"/proc/5/.keep": "",
	})
	res := enginetest.Run(t, enginetest.Lookup(t, "processes"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a vanished process degrades nothing", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Processes) != 0 {
		t.Errorf("processes = %v, want none", out.Processes)
	}
	if out.Processes == nil {
		t.Error("an empty table must be [], never null (§6.10)")
	}
}

func TestBudgetTruncatesDeterministically(t *testing.T) {
	kept, truncated := budgetPIDs([]int{10, 9, 2, 1000, 1}, 3)
	if !truncated {
		t.Fatal("truncated = false, want true")
	}
	want := []int{1, 2, 9}
	if fmt.Sprint(kept) != fmt.Sprint(want) {
		t.Errorf("kept = %v, want %v (numeric order, so two runs agree)", kept, want)
	}

	if _, truncated := budgetPIDs([]int{7, 3}, 2); truncated {
		t.Error("a list exactly at the cap is not truncated")
	}
}

func TestVerdictNamesOurLimits(t *testing.T) {
	out := data{Processes: []process{}}
	cases := []struct {
		name   string
		counts counts
		status engine.Status
		code   engine.Code
		want   string
	}{
		{
			name:   "cap",
			counts: counts{total: 9000, kept: 8192, truncated: true},
			status: engine.StatusPartial,
			code:   engine.CodeBudget,
			want:   "cap of 8192",
		},
		{
			name:   "argv window",
			counts: counts{total: 3, kept: 3, argvCut: 1},
			status: engine.StatusPartial,
			code:   engine.CodeBudget,
			want:   "512-byte window",
		},
		{
			name:   "exe refused",
			counts: counts{total: 3, kept: 3, exeDenied: 2},
			status: engine.StatusPartial,
			code:   engine.CodeIncomplete,
			want:   "the cgroup join is intact",
		},
		{
			name:   "rows unreadable",
			counts: counts{total: 3, kept: 3, unreadable: 1},
			status: engine.StatusPartial,
			code:   engine.CodeIncomplete,
			want:   "1 of 3",
		},
		{
			name:   "complete",
			counts: counts{total: 3, kept: 3},
			status: engine.StatusOK,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := verdict(out, tc.counts)
			if res.Status != tc.status {
				t.Fatalf("status = %s, want %s", res.Status, tc.status)
			}
			if tc.code != "" && (res.Error == nil || res.Error.Code != tc.code) {
				t.Fatalf("error = %v, want code %s", res.Error, tc.code)
			}
			if tc.want != "" && (res.Error == nil || !strings.Contains(res.Error.Message, tc.want)) {
				t.Fatalf("message = %q, want it to contain %q: a limit of ours must name itself (AGENTS rule 8)",
					messageOf(res), tc.want)
			}
		})
	}
}

func TestParseStatSurvivesParentheses(t *testing.T) {
	// comm is the only field that can contain spaces and parentheses, so the
	// name is between the first '(' and the last ')'. Slicing at the first ')'
	// shifts every number after it, which reads as a plausible ppid.
	line := statLine(4242, "weird) name (x", "R", 7, 4242, 4242, 0, 999)
	st, err := parseStat([]byte(line))
	if err != nil {
		t.Fatalf("parseStat: %v", err)
	}
	assertString(t, st.comm, "weird) name (x", "comm")
	assertString(t, st.state, "R", "state")
	assertInt(t, st.ppid, 7, "ppid")
	assertInt(t, st.pgid, 4242, "pgid")
	assertInt(t, st.sid, 4242, "sid")
	assertUint(t, st.startTicks, 999, "start_ticks")

	if _, err := parseStat([]byte("12 (half")); err == nil {
		t.Fatal("a truncated stat must be an error, not a zero-valued process")
	}
	if _, err := parseStat([]byte("12 (ok) S 1 2")); err == nil {
		t.Fatal("a stat with too few fields must be an error")
	}
}

func TestKernelThreadFlag(t *testing.T) {
	// PF_KTHREAD is the only honest test: a zombie has no exe either, and
	// counting it as a thread would under-report what a consumer must subtract.
	fixture := enginetest.Tree(t, map[string]string{
		"/proc/stat":      "btime 1\n",
		"/proc/2/stat":    statLine(2, "kthreadd", "S", 0, 0, 0, pfKthread, 0),
		"/proc/2/status":  statusFile(0, 0),
		"/proc/2/cgroup":  "0::/\n",
		"/proc/2/cmdline": "",
		"/proc/8/stat":    statLine(8, "zombie", "Z", 1, 8, 8, 0, 5),
		"/proc/8/status":  statusFile(0, 0),
		"/proc/8/cgroup":  "0::/\n",
		"/proc/8/cmdline": "",
	})
	res := enginetest.Run(t, enginetest.Lookup(t, "processes"), fixture, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if got := res.Data.(data).KernelThreads; got != 1 {
		t.Errorf("kernel_threads = %d, want 1 (the zombie is not a thread)", got)
	}
}

func TestDeterministic(t *testing.T) {
	dir := enginetest.Tree(t, unifiedHost())
	enginetest.Symlink(t, dir, "/usr/lib/systemd/systemd", "/proc/1/exe")

	first := enginetest.Run(t, enginetest.Lookup(t, "processes"), dir, enginetest.Options{})
	second := enginetest.Run(t, enginetest.Lookup(t, "processes"), dir, enginetest.Options{})
	if a, b := enginetest.JSON(t, first.Data), enginetest.JSON(t, second.Data); a != b {
		t.Fatalf("two runs on the same root disagree:\n%s\n%s", a, b)
	}
}

func messageOf(res *engine.Result) string {
	if res.Error == nil {
		return ""
	}
	return res.Error.Message
}

func assertString(t *testing.T, got, want, what string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func assertInt(t *testing.T, got, want int, what string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %d, want %d", what, got, want)
	}
}

func assertUint(t *testing.T, got, want uint64, what string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %d, want %d", what, got, want)
	}
}

func assertStringPtr(t *testing.T, got *string, want, what string) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = null, want %q", what, want)
		return
	}
	if *got != want {
		t.Errorf("%s = %q, want %q", what, *got, want)
	}
}
