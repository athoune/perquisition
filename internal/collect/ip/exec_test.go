package ip

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// installHelpers mirrors fake helper binaries inside the fixture root, at the
// first directory of the configured exec path — the exact place helper() looks
// (§6.16 resolves helpers *inside the audited root*) — and pins the runner's
// PATH to that directory, so nothing outside the fixture can run.
func installHelpers(t *testing.T, root string, ctx *engine.Context, helpers map[string]string) {
	t.Helper()
	if ctx.Config == nil || len(ctx.Config.Exec.Path) == 0 {
		t.Fatal("keywords.yaml carries no exec path")
	}
	dir := filepath.Join(root, filepath.FromSlash(ctx.Config.Exec.Path[0]))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir helper dir: %v", err)
	}
	for name, script := range helpers {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatalf("write fake %s: %v", name, err)
		}
	}
	ctx.Exec.Path = []string{dir}
}

// collectBridged runs the §11 bridged fixture with fake helpers installed.
func collectBridged(t *testing.T, helpers map[string]string) *engine.Result {
	t.Helper()
	dir := bridgedTree(t)
	return collect(t, dir, enginetest.Options{}, func(ctx *engine.Context) {
		installHelpers(t, dir, ctx, helpers)
	})
}

// fakeIPJSONAddr answers `ip -j addr` with the fixture host: a secondary IPv4
// (the address an ifconfig run can never show), a dynamic tun address, an IPv6
// with noprefixroute, and every index the file tiers lack.
const fakeIPJSONAddr = `#!/bin/sh
case "$1 $2" in
"-j addr")
printf '%s' '[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","RUNNING"],"mtu":65536,
  "operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",
  "addr_info":[
    {"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo"},
    {"family":"inet","local":"127.0.0.2","prefixlen":8,"scope":"host","label":"lo","secondary":true},
    {"family":"inet6","local":"::1","prefixlen":128,"scope":"host"}]},
 {"ifindex":2,"ifname":"eth0","flags":["BROADCAST","UP","RUNNING","MULTICAST"],"mtu":1500,
  "operstate":"UP","link_type":"ether","address":"52:54:00:12:34:56",
  "addr_info":[
    {"family":"inet","local":"192.168.1.10","prefixlen":24,"broadcast":"192.168.1.255","scope":"global","label":"eth0"},
    {"family":"inet","local":"192.168.1.11","prefixlen":24,"scope":"global","label":"eth0","secondary":true},
    {"family":"inet6","local":"2001:db8::10","prefixlen":64,"scope":"global"},
    {"family":"inet6","local":"fe80::5054:ff:fe12:3456","prefixlen":64,"scope":"link","noprefixroute":true}]},
 {"ifindex":3,"ifname":"tun0","flags":["POINTOPOINT","NOARP","UP","RUNNING"],"mtu":1420,
  "operstate":"DOWN","link_type":"none",
  "addr_info":[
    {"family":"inet","local":"10.8.0.2","prefixlen":32,"scope":"global","dynamic":true}]}
]'
;;
*) echo "fake ip: unsupported: $*" >&2; exit 1 ;;
esac
`

// TestJSONAddrLadderAnswersTheWholeHost is the §11 "bridged host" case with a
// tier the file tiers lack: AF_NETLINK is not attempted in a fixture, so the
// attribution, the indexes and the secondary addresses all come from the
// helper — and the result is ok, not partial, because no source left a hole.
func TestJSONAddrLadderAnswersTheWholeHost(t *testing.T) {
	res := collectBridged(t, map[string]string{"ip": fakeIPJSONAddr})
	d := dataOf(t, res)

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s/%v, want ok", res.Status, res.Error)
	}

	// Interfaces sorted by index — now known, from the helper's link objects.
	if len(d.Interfaces) != 3 {
		t.Fatalf("interfaces = %d, want 3", len(d.Interfaces))
	}
	for i, want := range []struct {
		name string
		idx  int
	}{{"lo", 1}, {"eth0", 2}, {"tun0", 3}} {
		got := d.Interfaces[i]
		if got.Name != want.name || got.Index == nil || *got.Index != want.idx {
			t.Errorf("interfaces[%d] = %s/%v, want %s/%d (sorted by index)",
				i, got.Name, got.Index, want.name, want.idx)
		}
	}

	eth0, _ := ifaceNamed(d, "eth0")
	// /sys owns the link attributes: the helper's flag set (which includes
	// RUNNING) never overwrites the file's.
	if got, _ := jsonOut(eth0.Flags); got != `["up","broadcast","multicast"]` {
		t.Errorf("eth0 flags = %s, want the sysfs value (exec fills nulls only)", got)
	}
	if eth0.PeerIndex != nil {
		t.Errorf("eth0 peer_index = %d: iflink equals the index, so there is no peer", *eth0.PeerIndex)
	}
	if eth0.Physical == nil || !*eth0.Physical {
		t.Errorf("eth0 physical = %v, want true", eth0.Physical)
	}

	// IPv4 with attribution, including the secondary address and the
	// fib_trie-only ones that must not appear (the trie was not consulted).
	v4count := 0
	for _, a := range d.Addresses {
		if a.Family == familyInet {
			v4count++
			if a.Dev == nil {
				t.Errorf("%s has no interface: the ladder answered, so no hole may remain", a.Address)
			}
			if a.Source != srcExec {
				t.Errorf("%s source = %q, want exec", a.Address, a.Source)
			}
		}
	}
	if v4count != 5 {
		t.Errorf("IPv4 addresses = %d, want 5 (127.0.0.1/.2, .10/.11, 10.8.0.2)", v4count)
	}
	if _, ok := addrOf(d, familyInet, "172.18.0.3"); ok {
		t.Error("fib_trie was attributed by the helper, so its unattributed twin must not be published")
	}
	if n := countAddrs(d, familyInet, "127.0.0.1"); n != 1 {
		t.Errorf("127.0.0.1 appears %d times: one source per fact (§6.16, never averaged)", n)
	}
	sec, ok := addrOf(d, familyInet, "192.168.1.11")
	if !ok || sec.Dev == nil || *sec.Dev != "eth0" {
		t.Fatalf("secondary address = %+v, want it on eth0", sec)
	}
	if got, _ := jsonOut(sec.Flags); got != `["secondary"]` {
		t.Errorf("secondary flags = %s", got)
	}
	dyn, _ := addrOf(d, familyInet, "10.8.0.2")
	if got, _ := jsonOut(dyn.Flags); got != `["dynamic"]` {
		t.Errorf("tun address flags = %s, want [dynamic]", got)
	}

	// IPv6 stays with /proc (tier 1), and the helper's indexes are what
	// finally give its addresses an interface.
	for _, a := range d.Addresses {
		if a.Family != familyInet6 {
			continue
		}
		if a.Source != srcProc {
			t.Errorf("%s source = %q, want proc (tier 1 owns IPv6)", a.Address, a.Source)
		}
		if a.Dev == nil {
			t.Errorf("%s has no interface: the helper's index map must resolve it", a.Address)
		}
	}
	fe80, _ := addrOf(d, familyInet6, "fe80::5054:ff:fe12:3456")
	if fe80.Dev == nil || *fe80.Dev != "eth0" {
		t.Errorf("link-local dev = %v, want eth0 (ifindex 2 from if_inet6)", fe80.Dev)
	}

	// The ladder's published fate: what ran, what was skipped and why.
	assertExecChain(t, d, map[string][2]string{
		cmdIPAddrJSON:  {outcomeRead, ""},
		cmdIPAddrOne:   {outcomeNotAttempted, "answered by ip -j addr"},
		cmdIPAddrPlain: {outcomeNotAttempted, "answered by ip -j addr"},
		cmdIfconfig:    {outcomeNotAttempted, "answered by ip -j addr"},
		cmdIPLinkJSON:  {outcomeNotAttempted, "the interface set already has an answer"},
		cmdIPLinkOne:   {outcomeNotAttempted, "the interface set already has an answer"},
		cmdIPLinkPlain: {outcomeNotAttempted, "the interface set already has an answer"},
		cmdIPRouteJSON: {outcomeNotAttempted, "the /proc routing tables answered both families"},
		cmdIPRouteText: {outcomeNotAttempted, "the /proc routing tables answered both families"},
		cmdRouteN:      {outcomeNotAttempted, "the /proc routing tables answered both families"},
	})

	trie, ok := sourceOf(d, srcProc, "net/fib_trie")
	if !ok {
		t.Fatal("fib_trie must publish its condition even when it was not consulted (§6.13)")
	}
	if trie.Outcome != outcomeNotAttempted || !strings.Contains(deref(trie.Detail), "exec tier") {
		t.Errorf("fib_trie = %+v, want not_attempted naming the tier that answered", trie)
	}
	if len(d.TablesVisible) != 1 || d.TablesVisible[0] != "main" {
		t.Errorf("tables_visible = %v, want [main]", d.TablesVisible)
	}
}

// TestBusyboxIPShapeFallsThrough is the ladder §6.16 spells out: the JSON rung
// fails (a busybox applet rejects -j), the one-line shape answers, and the
// plain shape is never started.
func TestBusyboxIPShapeFallsThrough(t *testing.T) {
	const fake = `#!/bin/sh
case "$1" in
-j) echo "ip: unrecognized option '-j'" >&2; exit 1 ;;
esac
case "$*" in
"-o addr")
printf '%s' '2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.11/24 brd 192.168.1.255 scope global eth0\       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::5054:ff:fe12:3456/64 scope link \       valid_lft forever preferred_lft forever
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever'
;;
*) echo "fake busybox ip: unsupported: $*" >&2; exit 1 ;;
esac
`
	res := collectBridged(t, map[string]string{"ip": fake})
	d := dataOf(t, res)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s/%v, want ok", res.Status, res.Error)
	}

	assertExecChain(t, d, map[string][2]string{
		cmdIPAddrJSON:  {outcomeFailed, "unrecognized option"},
		cmdIPAddrOne:   {outcomeRead, ""},
		cmdIPAddrPlain: {outcomeNotAttempted, "answered by ip -o addr"},
		cmdIfconfig:    {outcomeNotAttempted, "answered by ip -o addr"},
	})

	sec, ok := addrOf(d, familyInet, "192.168.1.11")
	if !ok || sec.Dev == nil || *sec.Dev != "eth0" {
		t.Fatalf("secondary from the one-line shape = %+v", sec)
	}
	if sec.Prefixlen == nil || *sec.Prefixlen != 24 || sec.Scope == nil || *sec.Scope != "global" {
		t.Errorf("secondary prefix/scope = %v/%v", sec.Prefixlen, sec.Scope)
	}
	// The IPv6 line came from the helper too, but /proc owns IPv6: no twin.
	if n := countAddrs(d, familyInet6, "fe80::5054:ff:fe12:3456"); n != 1 {
		t.Errorf("fe80 address appears %d times: the helper's copy must be dropped", n)
	}
	fe80, _ := addrOf(d, familyInet6, "fe80::5054:ff:fe12:3456")
	if fe80.Source != srcProc || fe80.Dev == nil || *fe80.Dev != "eth0" {
		t.Errorf("fe80 = %+v, want proc/eth0", fe80)
	}
	// The placeholder link the `-o` line named is what resolved the index.
	lo, _ := ifaceNamed(d, "lo")
	if lo.Index == nil || *lo.Index != 1 {
		t.Errorf("lo index = %v, want 1 (from the one-line prefix)", lo.Index)
	}
}

// TestPlainIPAddrShape is the third rung: an iproute2 whose -j *and* -o both
// fail, leaving the plain multi-line text.
func TestPlainIPAddrShape(t *testing.T) {
	const fake = `#!/bin/sh
case "$1" in
-j|-o) echo "fake ip: no such option: $1" >&2; exit 1 ;;
esac
case "$*" in
"addr")
printf '%s' '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000
    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\       valid_lft forever preferred_lft forever
    inet6 fe80::5054:ff:fe12:3456/64 scope link \       valid_lft forever preferred_lft forever
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host \       valid_lft forever preferred_lft forever'
;;
*) echo "fake ip: unsupported: $*" >&2; exit 1 ;;
esac
`
	res := collectBridged(t, map[string]string{"ip": fake})
	d := dataOf(t, res)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s/%v, want ok", res.Status, res.Error)
	}
	assertExecChain(t, d, map[string][2]string{
		cmdIPAddrJSON:  {outcomeFailed, ""},
		cmdIPAddrOne:   {outcomeFailed, ""},
		cmdIPAddrPlain: {outcomeRead, ""},
	})
	v4, ok := addrOf(d, familyInet, "192.168.1.10")
	if !ok || v4.Dev == nil || *v4.Dev != "eth0" || v4.Prefixlen == nil || *v4.Prefixlen != 24 {
		t.Fatalf("plain-shape address = %+v", v4)
	}
	// The plain text names lo and eth0 by their block headers; tun0 is still
	// sysfs' (the ladder only fills what the set is missing).
	for _, want := range []struct {
		name string
		idx  int
	}{{"lo", 1}, {"eth0", 2}} {
		got, ok := ifaceNamed(d, want.name)
		if !ok || got.Index == nil || *got.Index != want.idx {
			t.Errorf("%s index = %v (present %v), want %d from the block header",
				want.name, got.Index, ok, want.idx)
		}
	}
}

// TestIfconfigOnlyHostIsLossy is §6.16's last resort: no `ip` on the host at
// all, ifconfig answers — and the verdict says what that costs.
func TestIfconfigOnlyHostIsLossy(t *testing.T) {
	const fakeIfconfig = `#!/bin/sh
printf '%s' 'eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.1.10  netmask 255.255.255.0  broadcast 192.168.1.255
        inet6 fe80::5054:ff:fe12:3456/64  scope link
        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loopback  txqueuelen 1000  (Local Loopback)'
`
	res := collectBridged(t, map[string]string{"ifconfig": fakeIfconfig})
	d := dataOf(t, res)

	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("ifconfig tier: %s/%s, want partial/incomplete_data (%s)",
			res.Status, res.Error.Code, res.Error.Message)
	}
	// This host has *two* holes, and both must be disclosed: ifconfig cannot
	// show secondary addresses, and it prints no ifindex either — so the
	// /proc/net/if_inet6 addresses keep their interface number with nothing
	// to resolve it against. One becomes the Error, the other a note; the
	// test insists on seeing both rather than on which one won the verdict.
	all := res.Error.Message + "\n" + noteText(res)
	if !strings.Contains(all, "secondary addresses are invisible") {
		t.Errorf("the lossy tier must say what it cost:\n%s", all)
	}
	if !strings.Contains(all, "interface index") {
		t.Errorf("the unattributed IPv6 must be disclosed too:\n%s", all)
	}
	v4, ok := addrOf(d, familyInet, "192.168.1.10")
	if !ok || v4.Dev == nil || *v4.Dev != "eth0" || v4.Prefixlen == nil || *v4.Prefixlen != 24 {
		t.Fatalf("ifconfig address = %+v", v4)
	}
	if v4.Scope != nil {
		t.Errorf("ifconfig has no IPv4 scope column: scope = %q must be null", *v4.Scope)
	}
	if v4.Flags == nil || len(v4.Flags) != 0 {
		t.Errorf("ifconfig printed no address flag here: flags = %v, want looked-none", v4.Flags)
	}
	// The ladder reached ifconfig because every `ip` rung was absent.
	assertExecChain(t, d, map[string][2]string{
		cmdIPAddrJSON:  {outcomeAbsent, "not present in the audited root"},
		cmdIPAddrOne:   {outcomeAbsent, "not present in the audited root"},
		cmdIPAddrPlain: {outcomeAbsent, "not present in the audited root"},
		cmdIfconfig:    {outcomeRead, ""},
	})
	// fib_trie was not consulted: ifconfig attributed, even though lossy.
	if s, ok := sourceOf(d, srcProc, "net/fib_trie"); ok && s.Outcome != outcomeNotAttempted {
		t.Errorf("fib_trie = %+v, want not_attempted (the tier ladder answered)", s)
	}
}

// TestRouteLadderRecoversWhenProcIsMasked covers the third ladder: /proc left
// the IPv4 routes unanswered, so `ip -j route show table all` runs — and its
// table-all answer is what makes tables_visible ["all"].
func TestRouteLadderRecoversWhenProcIsMasked(t *testing.T) {
	files := fixtureMap()
	delete(files, "/proc/net/route")

	const fake = `#!/bin/sh
case "$*" in
"-j addr")
printf '%s' '[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,
  "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
 {"ifindex":2,"ifname":"eth0","flags":["BROADCAST","UP"],"mtu":1500,
  "addr_info":[{"family":"inet","local":"192.168.1.10","prefixlen":24,"scope":"global"}]}]'
;;
"-j route show table all")
printf '%s' '[{"dst":"default","gateway":"192.168.1.1","dev":"eth0","metric":100},
 {"dst":"192.168.1.0/24","dev":"eth0"},
 {"dst":"127.0.0.1","dev":"lo","table":"local","type":"local"}]'
;;
*) echo "fake ip: unsupported: $*" >&2; exit 1 ;;
esac
`
	dir := enginetest.Tree(t, files)
	res := collect(t, dir, enginetest.Options{}, func(ctx *engine.Context) {
		installHelpers(t, dir, ctx, map[string]string{"ip": fake})
	})
	d := dataOf(t, res)

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s/%v notes=%v, want ok (every fact recovered)", res.Status, res.Error, res.Notes)
	}
	if notes := noteText(res); strings.Contains(notes, "IPv4 routes could not be read") {
		t.Errorf("the recovered fact must not be reported as missing:\n%s", notes)
	}
	if len(d.TablesVisible) != 1 || d.TablesVisible[0] != "all" {
		t.Errorf("tables_visible = %v, want [all]: the exec tier asked for `table all`", d.TablesVisible)
	}
	// One owner per family, exactly as the ladder decided it: the IPv4 rows
	// came back from the helper, the IPv6 rows never left /proc — no route is
	// published twice (§6.16, sources are complementary, never averaged).
	var local int
	for _, rt := range d.Routes {
		want := srcProc
		if rt.Family == familyInet {
			want = srcExec
		}
		if rt.Source != want {
			t.Errorf("%s route %s/%d source = %q, want %s",
				rt.Family, rt.Destination, rt.Prefixlen, rt.Source, want)
		}
		if rt.Family == familyInet && rt.Table == "local" {
			local++
		}
	}
	if local == 0 {
		t.Error("the helper's local-table entry must be kept: `table all` was asked for")
	}
	assertExecChain(t, d, map[string][2]string{
		cmdIPAddrJSON:  {outcomeRead, ""},
		cmdIPRouteJSON: {outcomeRead, ""},
		cmdIPRouteText: {outcomeNotAttempted, "answered by ip -j route show table all"},
		cmdRouteN:      {outcomeNotAttempted, "answered by ip -j route show table all"},
	})
}

// TestEveryHelperHasExactlyOneEntry pins §6.16's sources[] invariant on both
// sides of the ladder: consulted or skipped, each command appears once.
func TestEveryHelperHasExactlyOneEntry(t *testing.T) {
	commands := []string{
		cmdIPAddrJSON, cmdIPAddrOne, cmdIPAddrPlain,
		cmdIPLinkJSON, cmdIPLinkOne, cmdIPLinkPlain,
		cmdIfconfig, cmdIPRouteJSON, cmdIPRouteText, cmdRouteN,
	}
	for _, tc := range []struct {
		name    string
		helpers map[string]string
	}{
		{"no helper at all", nil},
		{"ip answers", map[string]string{"ip": fakeIPJSONAddr}},
	} {
		d := dataOf(t, collectBridged(t, tc.helpers))
		counts := map[string]int{}
		for _, s := range d.Sources {
			if s.Source == srcExec {
				counts[deref(s.Value)]++
			}
		}
		for _, cmd := range commands {
			switch counts[cmd] {
			case 1:
			case 0:
				t.Errorf("%s/%s: no sources[] entry at all: every considered artifact is published (§6.16)",
					tc.name, cmd)
			default:
				t.Errorf("%s/%s: %d entries, want exactly one", tc.name, cmd, counts[cmd])
			}
		}
	}
}

// TestHelperIsResolvedInsideTheRoot is the gate that keeps a fixture run from
// executing the developer machine's `ip`: the binary exists on the *auditor's*
// PATH but not inside the audited root, and the ladder must say absent.
func TestHelperIsResolvedInsideTheRoot(t *testing.T) {
	dir := bridgedTree(t)
	res := collect(t, dir, enginetest.Options{}, func(ctx *engine.Context) {
		// A PATH pointing at a real system directory: /sbin/ifconfig exists on
		// plenty of developer machines, and none of it may run.
		ctx.Exec.Path = []string{"/sbin", "/usr/sbin", "/bin"}
	})
	d := dataOf(t, res)
	for _, s := range d.Sources {
		if s.Source != srcExec {
			continue
		}
		if s.Outcome == outcomeRead {
			t.Fatalf("a helper outside the audited root ran: %+v", s)
		}
		if s.Outcome == outcomeAbsent && deref(s.Detail) != "not present in the audited root" {
			t.Errorf("absent helper detail = %q, want the gate's reason", deref(s.Detail))
		}
	}
}

// assertExecChain checks the published outcome and, when given, the expected
// detail fragment for each command.
func assertExecChain(t *testing.T, d data, want map[string][2]string) {
	t.Helper()
	seen := map[string]bool{}
	for _, s := range d.Sources {
		if s.Source != srcExec {
			continue
		}
		cmd := deref(s.Value)
		exp, ok := want[cmd]
		if !ok {
			continue
		}
		seen[cmd] = true
		if s.Outcome != exp[0] {
			t.Errorf("%s outcome = %q, want %q (detail %q)", cmd, s.Outcome, exp[0], deref(s.Detail))
		}
		if exp[1] != "" && !strings.Contains(deref(s.Detail), exp[1]) {
			t.Errorf("%s detail = %q, want it to contain %q", cmd, deref(s.Detail), exp[1])
		}
		if s.Path != nil {
			t.Errorf("%s carries a path (%q): §6.16 says null for exec", cmd, deref(s.Path))
		}
	}
	for cmd := range want {
		if !seen[cmd] {
			t.Errorf("%s has no sources[] entry", cmd)
		}
	}
}

func countAddrs(d data, family, addr string) int {
	n := 0
	for _, a := range d.Addresses {
		if a.Family == family && a.Address == addr {
			n++
		}
	}
	return n
}

// TestRouteGapsFollowTheAddressesThatExpectThem is the rule behind the two
// route gaps: a family's table is expected exactly when the host holds
// addresses of that family. Both /proc tables gone while ifconfig still
// named addresses must report *both* families missing, not just the one an
// absent /proc/net/if_inet6 would have excused.
func TestRouteGapsFollowTheAddressesThatExpectThem(t *testing.T) {
	files := fixtureMap()
	delete(files, "/proc/net/route")
	delete(files, "/proc/net/ipv6_route")
	delete(files, "/proc/net/if_inet6") // the file's absence says nothing about routes

	const fakeIfconfig = `#!/bin/sh
printf '%s' 'eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.1.10  netmask 255.255.255.0  broadcast 192.168.1.255
        inet6 fe80::1/64  scope link
        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)
'
`
	dir := enginetest.Tree(t, files)
	res := collect(t, dir, enginetest.Options{}, func(ctx *engine.Context) {
		installHelpers(t, dir, ctx, map[string]string{"ifconfig": fakeIfconfig})
	})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s/%v, want partial", res.Status, res.Error)
	}
	all := res.Error.Message + "\n" + noteText(res)
	for _, want := range []string{"IPv4 routes could not be read", "IPv6 routes could not be read"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing gap %q:\n%s", want, all)
		}
	}
}
