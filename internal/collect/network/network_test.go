package network

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/execx"
)

// A real /proc/net/tcp dump: a listener on 0.0.0.0:8080 (inode 101), one on
// 127.0.0.1:22 (inode 100), an established connection (inode 102, must be
// dropped) and a listener on 0.0.0.0:44510 (inode 103, unknown service). The
// 8080 row comes first on purpose: sorting has to earn its place.
const tcpTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0016 0100007F:C3B0 01 00000000:00000000 00:00000000 00000000     0        0 102 1 0000000000000000 100 0 0 10 0
   3: 00000000:ADDE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 103 1 0000000000000000 100 0 0 10 0
`

// One bound UDP socket: 0.0.0.0:53 in state 07 (CLOSE = unconnected).
const udpTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 200 2 0000000000000000 100 0 0 10 0
`

// A listener on [::1]:80 — the v6 spelling of "01000000" in the last group.
const tcp6Table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 300 1 0000000000000000 100 0 0 10 0
`

// A listener (inode 999) whose owner lives in a directory the probe may not
// read: the "other user" of a non-root run.
const foreignTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1 0000000000000000 100 0 0 10 0
`

const servicesFile = `# services(5), trimmed
ssh             22/tcp
domain          53/udp
`

func TestProcNetEndToEnd(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/net/tcp":     tcpTable,
		"/proc/net/udp":     udpTable,
		"/proc/1234/comm":   "nginx\n",
		"/proc/1234/cgroup": "0::/system.slice/nginx.service\n",
		// A second owner on a cgroup v1 host: one line per controller, and the
		// name=systemd line is the one that names a unit.
		"/proc/5678/comm": "oldd\n",
		"/proc/5678/cgroup": "12:cpuset:/\n" +
			"1:name=systemd:/system.slice/legacy.service\n",
		"/etc/services": servicesFile,
	})
	enginetest.Symlink(t, dir, "socket:[100]", "/proc/1234/fd/3")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/1234/exe")
	enginetest.Symlink(t, dir, "socket:[103]", "/proc/5678/fd/4")

	c := enginetest.Lookup(t, "network")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes: %v", res.Status, res.Error, res.Notes)
	}

	out := res.Data.(data)
	if len(out.Sockets) != 4 {
		t.Fatalf("got %d sockets, want 4 (the established row must be dropped)", len(out.Sockets))
	}

	// Sorted by (proto, port, address): 22 before 8080 although the table
	// lists them the other way round.
	ssh := out.Sockets[0]
	if ssh.Proto != "tcp" || ssh.LocalAddr != "127.0.0.1" || ssh.LocalPort != 22 || ssh.State != "LISTEN" {
		t.Errorf("sockets[0] = %+v", ssh)
	}
	if ssh.Source != sourceProc {
		t.Errorf("source = %q, want proc", ssh.Source)
	}
	if ssh.Service == nil || *ssh.Service != "ssh" {
		t.Errorf("service = %v, want /etc/services' ssh", ssh.Service)
	}
	if ssh.PID == nil || *ssh.PID != 1234 {
		t.Errorf("pid = %v, want 1234 (owner of inode 100)", ssh.PID)
	}
	if ssh.Comm == nil || *ssh.Comm != "nginx" {
		t.Errorf("comm = %v, want nginx", ssh.Comm)
	}
	if ssh.Exe == nil || *ssh.Exe != "/usr/sbin/nginx" {
		t.Errorf("exe = %v, want /usr/sbin/nginx", ssh.Exe)
	}
	// The edge: one path in the host's spelling, which is what a unit's
	// control_group or a container's cgroup is spelled like on this host.
	if ssh.Cgroup == nil || *ssh.Cgroup != "/system.slice/nginx.service" {
		t.Errorf("cgroup = %v, want the unified path", ssh.Cgroup)
	}

	alt := out.Sockets[1]
	if alt.LocalPort != 8080 {
		t.Errorf("sockets[1].LocalPort = %d, want 8080", alt.LocalPort)
	}
	if alt.Service == nil || *alt.Service != "http-alt" {
		t.Errorf("service = %v, want keywords.yaml's http-alt", alt.Service)
	}
	if alt.PID != nil {
		t.Errorf("inode 101 has no process in this fixture, pid = %v", *alt.PID)
	}

	unknown := out.Sockets[2]
	if unknown.LocalPort != 44510 {
		t.Errorf("sockets[2].LocalPort = %d, want 44510", unknown.LocalPort)
	}
	if unknown.Service != nil {
		t.Errorf("service = %q; a port nobody knows must be null, not invented", *unknown.Service)
	}
	// The v1 spelling: no `0::` line, so the name=systemd one is the answer.
	if unknown.Cgroup == nil || *unknown.Cgroup != "/system.slice/legacy.service" {
		t.Errorf("cgroup = %v, want the name=systemd path on a v1 host", unknown.Cgroup)
	}

	dns := out.Sockets[3]
	if dns.Proto != "udp" || dns.LocalAddr != "0.0.0.0" || dns.LocalPort != 53 || dns.State != "UNCONN" {
		t.Errorf("sockets[3] = %+v", dns)
	}
	if dns.Service == nil || *dns.Service != "domain" {
		t.Errorf("service = %v, want the /udp entry domain", dns.Service)
	}
}

func TestIPv6AddressesAreDecoded(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/net/tcp6": tcp6Table,
		"/etc/services":  servicesFile,
	})

	c := enginetest.Lookup(t, "network")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Sockets) != 1 {
		t.Fatalf("got %d sockets, want 1", len(out.Sockets))
	}
	s := out.Sockets[0]
	if s.Proto != "tcp6" || s.LocalAddr != "::1" || s.LocalPort != 80 || s.State != "LISTEN" {
		t.Errorf("socket = %+v, want tcp6 [::1]:80 LISTEN", s)
	}
	if s.Service == nil || *s.Service != "http" {
		t.Errorf("service = %v, want keywords.yaml's http", s.Service)
	}
}

// §7: non-root keeps the ports and loses the foreign pid mapping — as
// `partial` with a machine-readable reason, never as an answer that looks
// complete.
func TestForeignProcessRefusalIsPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open any /proc/<pid>/fd; the refusal cannot be simulated")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/proc/net/tcp": foreignTCP,
		"/etc/services": servicesFile,
	})
	fdDir := filepath.Join(dir, "proc", "2222", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", fdDir, err)
	}
	if err := os.Chmod(fdDir, 0o000); err != nil {
		t.Fatalf("chmod %s: %v", fdDir, err)
	}
	// t.TempDir cannot delete an unreadable directory: hand it back before
	// its own cleanup runs (LIFO — this one runs first).
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })

	c := enginetest.Lookup(t, "network")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s, err = %v; want partial/permission_denied", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Sockets) != 1 || out.Sockets[0].LocalPort != 9999 {
		t.Fatalf("the ports must survive without root, got %+v", out.Sockets)
	}
	if out.Sockets[0].PID != nil {
		t.Error("another user's socket owner must be null, not guessed")
	}
	if !hasNoteOrError(res, "root") {
		t.Errorf("the reason must name root: %v / %v", res.Error, res.Notes)
	}
}

// Without /proc/net the collector must fall back to `ss`. What the fallback
// then answers depends on the host running the test — no iproute2, a failing
// ss, or real sockets from this machine — so this pins the shape, not the
// contents: whatever comes back is explicit about where it came from.
func TestProcNetMissingFallsBackToSS(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/etc/services": servicesFile})

	c := enginetest.Lookup(t, "network")
	res := enginetest.Run(t, c, dir, enginetest.Options{})

	switch res.Status {
	case engine.StatusOK, engine.StatusPartial:
		if res.Status == engine.StatusPartial && res.Error == nil {
			t.Fatal("a partial without a reason is a silent gap")
		}
		for _, s := range res.Data.(data).Sockets {
			if s.Source != sourceSS {
				t.Errorf("sockets[%s:%d].Source = %q, want ss", s.Proto, s.LocalPort, s.Source)
			}
		}
	case engine.StatusError:
		if res.Error == nil {
			t.Fatal("an error result must carry the reason")
		}
	default:
		t.Fatalf("unexpected status %s (%v)", res.Status, res.Error)
	}
}

// The fallback failure has four distinct causes and Phase 2 branches on the
// code (§3), so each one must map to its own value.
func TestFallbackFailureNamesTheRightCode(t *testing.T) {
	missingProc := &fs.PathError{Op: "open", Path: "/proc/net/tcp", Err: fs.ErrNotExist}
	refusedProc := &fs.PathError{Op: "open", Path: "/proc/net/tcp", Err: fs.ErrPermission}
	noSS := &execx.NotFoundError{Name: "ss"}

	cases := []struct {
		name    string
		procErr error
		ssErr   error
		code    engine.Code
	}{
		{"iproute2 absent", missingProc, noSS, engine.CodeNotFound},
		{"refused /proc and no iproute2", refusedProc, noSS, engine.CodePermission},
		{"ss too slow", missingProc, context.DeadlineExceeded, engine.CodeTimeout},
		{"ss ran and failed", missingProc, errors.New("ss exploded"), engine.CodeExecFailed},
	}
	for _, tc := range cases {
		res := fallbackFailure(tc.procErr, tc.ssErr)
		if res.Status != engine.StatusError {
			t.Errorf("%s: status = %s, want error", tc.name, res.Status)
			continue
		}
		if res.Error == nil || res.Error.Code != tc.code {
			t.Errorf("%s: code = %v, want %s", tc.name, res.Error, tc.code)
		}
	}
}

// Both iproute2 layouts, both address families, and the process column that
// `ss -p` prints in two shapes (attached to the peer, or its own column).
func TestParseSSHandlesBothColumnLayouts(t *testing.T) {
	noGuess := func(int, string) *string { return nil }

	modern := `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22        0.0.0.0:*        users:(("sshd",pid=123,fd=3))
udp   UNCONN 0      0      [::]:53           0.0.0.0:*
tcp   LISTEN 0      128    [::]:8080         [::]:*           users:(("nginx",pid=9,fd=6),("nginx",pid=10,fd=6))
`
	sockets, inferred := parseSS(modern, noGuess)
	if inferred {
		t.Error("the modern layout carries the protocol column; nothing was inferred")
	}
	if len(sockets) != 3 {
		t.Fatalf("got %d sockets, want 3", len(sockets))
	}
	first := sockets[0]
	if first.Proto != "tcp" || first.LocalAddr != "0.0.0.0" || first.LocalPort != 22 || first.State != "LISTEN" {
		t.Errorf("sockets[0] = %+v", first)
	}
	if first.PID == nil || *first.PID != 123 || first.Comm == nil || *first.Comm != "sshd" {
		t.Errorf("owner = pid %s comm %s, want 123/sshd", num(first.PID), str(first.Comm))
	}
	if first.Source != sourceSS {
		t.Errorf("source = %q, want ss", first.Source)
	}
	// ss prints "udp" for both families; the IPv6 literal is what makes it udp6.
	if second := sockets[1]; second.Proto != "udp6" || second.LocalPort != 53 || second.PID != nil {
		t.Errorf("sockets[1] = %+v, want udp6 [::]:53 without owner", second)
	}
	// Two processes share the socket: the first is reported, §6.9 asks for a
	// pid, not a list.
	if third := sockets[2]; third.Proto != "tcp6" || third.PID == nil || *third.PID != 9 || third.Comm == nil || *third.Comm != "nginx" {
		t.Errorf("sockets[2] = %+v, want tcp6:8080 owned by pid 9 nginx", third)
	}

	legacy := `State  Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0      128    0.0.0.0:8080       0.0.0.0:*users:(("nginx",pid=9,fd=6))
UNCONN 0      0      0.0.0.0:68         0.0.0.0:*
`
	sockets, inferred = parseSS(legacy, noGuess)
	if !inferred {
		t.Error("a state-first layout means the protocol column is missing: the caller must be told")
	}
	if len(sockets) != 2 {
		t.Fatalf("got %d sockets, want 2", len(sockets))
	}
	if s := sockets[0]; s.Proto != "tcp" || s.LocalPort != 8080 || s.PID == nil || *s.PID != 9 {
		t.Errorf("sockets[0] = %+v, want tcp:8080 from pid 9", s)
	}
	if s := sockets[1]; s.Proto != "udp" || s.LocalPort != 68 || s.State != "UNCONN" {
		t.Errorf("sockets[1] = %+v, want udp:68 UNCONN", s)
	}
}

func TestDecodeHexAddr(t *testing.T) {
	cases := []struct {
		in   string
		v6   bool
		addr string
		port int
		ok   bool
	}{
		{"0100007F:0016", false, "127.0.0.1", 22, true},
		{"00000000:1F90", false, "0.0.0.0", 8080, true},
		{"00000000000000000000000001000000:0050", true, "::1", 80, true},
		{"00000000000000000000000000000000:0000", true, "::", 0, true},
		// net.IP normalises a v4-mapped address to dotted notation; proto
		// "tcp6" beside it still says which table it came from.
		{"0000000000000000FFFF00000100007F:01BB", true, "127.0.0.1", 443, true},
		{"0100007F:0016", true, "", 0, false},    // wrong family for the length
		{"0100007F:0016zz", false, "", 0, false}, // port is not hex
		{"no-colon", false, "", 0, false},
	}
	for _, tc := range cases {
		addr, port, ok := decodeHexAddr(tc.in, tc.v6)
		if ok != tc.ok || addr != tc.addr || port != tc.port {
			t.Errorf("decodeHexAddr(%q, v6=%v) = (%q, %d, %v), want (%q, %d, %v)",
				tc.in, tc.v6, addr, port, ok, tc.addr, tc.port, tc.ok)
		}
	}
}

// The Meta fields are the contract the engine and --list-collectors read.
func TestMetaDeclaresTheContract(t *testing.T) {
	c := enginetest.Lookup(t, "network")
	meta := c.Meta()
	if meta.Stub {
		t.Error("the collector is implemented: Stub must be gone")
	}
	if !meta.RuntimeOnly {
		t.Error("/proc and live sockets are runtime data: RuntimeOnly must be true")
	}
	// The ports answer unprivileged, but the full answer — a foreign pid
	// mapping — needs root (SPECS.md §6.9, §7; AGENTS.md, Meta table).
	if !meta.Privileged {
		t.Error("mapping another user's socket needs root: Privileged must be true")
	}
	if meta.Summary == "" {
		t.Error("Meta.Summary is required for --list-collectors")
	}
}

func TestOfflineIsSkipped(t *testing.T) {
	c := enginetest.Lookup(t, "network")
	res := enginetest.Run(t, c, t.TempDir(), enginetest.Options{Offline: true})
	if res.Status != engine.StatusSkipped || res.Error == nil || res.Error.Code != engine.CodeOffline {
		t.Fatalf("status = %s, err = %v; want skipped/offline_mode", res.Status, res.Error)
	}
}

func hasNoteOrError(res *engine.Result, substr string) bool {
	if res.Error != nil && strings.Contains(res.Error.Message, substr) {
		return true
	}
	for _, note := range res.Notes {
		if strings.Contains(note.Message, substr) {
			return true
		}
	}
	return false
}

// str and num print a nullable value without its address.
func str(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func num(p *int) string {
	if p == nil {
		return "<nil>"
	}
	return strconv.Itoa(*p)
}

func TestOwnerCgroupPicksTheHostSpelling(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want *string
	}{
		{
			name: "unified",
			raw:  "0::/system.slice/docker-abc.scope\n",
			want: ptr("/system.slice/docker-abc.scope"),
		},
		{
			name: "v1",
			raw:  "12:cpuset:/\n1:name=systemd:/system.slice/sshd.service\n",
			want: ptr("/system.slice/sshd.service"),
		},
		{
			// A hybrid (a container with cgroupfs v1 mounted by the runtime):
			// the unified path is the one the join targets use.
			name: "both",
			raw:  "1:name=systemd:/system.slice/legacy.service\n0::/system.slice/modern.service\n",
			want: ptr("/system.slice/modern.service"),
		},
		{name: "no cgroup filesystem", raw: "", want: nil},
		{name: "no name=systemd line", raw: "12:cpuset:/\n", want: nil},
		{name: "garbage", raw: "not a cgroup line\n", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ownerCgroup([]byte(tc.raw))
			if (got == nil) != (tc.want == nil) {
				t.Fatalf("cgroup = %v, want %v", deref(got), deref(tc.want))
			}
			if got != nil && *got != *tc.want {
				t.Errorf("cgroup = %q, want %q", *got, *tc.want)
			}
		})
	}
}

// A socket whose owner has no cgroup file still answers: the attribution is
// missing, the socket is not.
func TestOwnerWithoutCgroupIsNull(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/net/tcp":   tcpTable,
		"/proc/1234/comm": "nginx\n",
		"/etc/services":   servicesFile,
	})
	enginetest.Symlink(t, dir, "socket:[100]", "/proc/1234/fd/3")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/1234/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "network"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	ssh := res.Data.(data).Sockets[0]
	if ssh.PID == nil || *ssh.PID != 1234 {
		t.Fatalf("pid = %v, want 1234", ssh.PID)
	}
	if ssh.Cgroup != nil {
		t.Errorf("cgroup = %q on a process with no cgroup file, want null", *ssh.Cgroup)
	}
}

func ptr(s string) *string { return &s }

func deref(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}
