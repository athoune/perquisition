package ip

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// TestOutcomeOf pins the mapping of a read error onto sources[].outcome. The
// table is the shared contract of internal/outcomes: a local change that
// reintroduces a divergent copy fails here first.
func TestOutcomeOf(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"read", nil, outcomeRead},
		{"absent", fs.ErrNotExist, outcomeAbsent},
		{"not a directory is absent, not a host failure", syscall.ENOTDIR, outcomeAbsent},
		{"denied", fs.ErrPermission, outcomeDenied},
		{"failed", errors.New("input/output error"), outcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := outcomeOf(tc.err); got != tc.want {
				t.Fatalf("outcomeOf(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// collect runs the collector with the same contract checks as
// enginetest.Run, plus two powers a collector test needs: the exec PATH is
// pinned to an empty directory, and the context can be mutated before the run.
//
// Pinning the PATH is not cosmetic: execx resolves against the *auditor's*
// filesystem, so on a host that ships iproute2 a default PATH would run the
// developer machine's `ip` against a fixture root and publish its addresses as
// the fixture's (the leak §6.16 closes for netlink with ctx.Root.Live()).
func collect(t *testing.T, dir string, opts enginetest.Options, mutate func(*engine.Context)) *engine.Result {
	t.Helper()
	c := enginetest.Lookup(t, "ip")
	ctx := enginetest.Context(t, dir, opts)
	ctx.Exec.Path = []string{t.TempDir()}
	if mutate != nil {
		mutate(ctx)
	}
	res := c.Collect(ctx)
	if res == nil {
		t.Fatal("Collect returned nil")
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("invalid result: %v", err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatalf("result is not JSON-marshalable: %v", err)
	}
	return res
}

// dataOf unpacks the payload with a failure instead of a panic.
func dataOf(t *testing.T, res *engine.Result) data {
	t.Helper()
	d, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T, want ip.data", res.Data)
	}
	return d
}

func ifaceNamed(d data, name string) (iface, bool) {
	for _, i := range d.Interfaces {
		if i.Name == name {
			return i, true
		}
	}
	return iface{}, false
}

func addrOf(d data, family, addr string) (address, bool) {
	for _, a := range d.Addresses {
		if a.Family == family && a.Address == addr {
			return a, true
		}
	}
	return address{}, false
}

func routeOf(d data, dest string) (route, bool) {
	for _, rt := range d.Routes {
		if rt.Destination == dest {
			return rt, true
		}
	}
	return route{}, false
}

func sourceOf(d data, sourceName, path string) (source, bool) {
	for _, s := range d.Sources {
		if s.Source == sourceName && deref(s.Path) == path {
			return s, true
		}
	}
	return source{}, false
}

func noteText(res *engine.Result) string {
	var b strings.Builder
	for _, n := range res.Notes {
		b.WriteString(n.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

// fixtureMap is the §11 fixture tree as a file map: a bridged host with
// loopback, a NIC whose IPv4 addresses and index need tiers the files cannot
// provide, and a tun device with ARPHRD_NONE and no measurable carrier.
func fixtureMap() map[string]string {
	return map[string]string{
		// lo: UP|LOOPBACK|RUNNING (0x49), ARPHRD_LOOPBACK, no parent device.
		"/sys/class/net/lo/address":   "00:00:00:00:00:00\n",
		"/sys/class/net/lo/addr_len":  "6\n",
		"/sys/class/net/lo/mtu":       "65536\n",
		"/sys/class/net/lo/type":      "772\n",
		"/sys/class/net/lo/operstate": "unknown\n",
		"/sys/class/net/lo/carrier":   "1\n",
		"/sys/class/net/lo/flags":     "0x49\n",
		"/sys/class/net/lo/iflink":    "1\n",

		// eth0: the shape of §6.16's example, flags 0x1003 included.
		"/sys/class/net/eth0/address":   "52:54:00:12:34:56\n",
		"/sys/class/net/eth0/addr_len":  "6\n",
		"/sys/class/net/eth0/mtu":       "1500\n",
		"/sys/class/net/eth0/type":      "1\n",
		"/sys/class/net/eth0/operstate": "up\n",
		"/sys/class/net/eth0/carrier":   "1\n",
		"/sys/class/net/eth0/flags":     "0x1003\n",
		"/sys/class/net/eth0/iflink":    "2\n",

		// tun0: ARPHRD_NONE, no MAC of its own, and the carrier attribute the
		// kernel refuses on virtual devices (EINVAL) is modelled by its
		// absence — the EINVAL/EOPNOTSUPP classification itself is
		// unit-tested against a synthetic error.
		"/sys/class/net/tun0/address":   "",
		"/sys/class/net/tun0/addr_len":  "0\n",
		"/sys/class/net/tun0/mtu":       "1420\n",
		"/sys/class/net/tun0/type":      "65534\n",
		"/sys/class/net/tun0/operstate": "down\n",
		"/sys/class/net/tun0/flags":     "0x51\n",
		"/sys/class/net/tun0/iflink":    "3\n",

		// IPv6, main-table routes, and the unattributed IPv4 trie.
		"/proc/net/if_inet6":   ifInet6Fixture,
		"/proc/net/route":      procRouteFixture,
		"/proc/net/ipv6_route": ipv6RouteFixture,
		"/proc/net/fib_trie":   fibTrieFixture,
	}
}

func bridgedTree(t *testing.T) string {
	t.Helper()
	dir := enginetest.Tree(t, fixtureMap())
	// eth0 sits behind a PCI device; lo and tun0 have no parent device, which
	// is what their absent symlink says.
	enginetest.Symlink(t, dir, "../../../pci0000:00/0000:00:03.0", "sys/class/net/eth0/device")
	return dir
}

const ifInet6Fixture = `00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000505400fffe123456 02 40 20 80     eth0
20010db8000000000000000000000010 02 40 00 80     eth0
`

// procRouteFixture is /proc/net/route as the main table really looks: the
// default route and the connected prefix, and nothing from the local table
// (127.0.0.0/8 lives there, which is why lo does not appear).
const procRouteFixture = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`

const ipv6RouteFixture = `00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0
fe80000000000000505400fffe123456 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 eth0
`

// fibTrieFixture is a real dump: the Main and Local tables repeat the same
// leaves, and the shapes that are not addresses (networks, broadcasts, the
// /8 loopback entry) are all present.
const fibTrieFixture = `Main:
  +-- 0.0.0.0/0 3 0 5
 |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
|-- 127.0.0.0
              /8 host LOCAL
|-- 127.0.0.1
              /32 host LOCAL
|-- 127.255.255.255
           /32 link BROADCAST
     +-- 172.18.0.0/16 2 0 2
        +-- 172.18.0.0/30 2 0 2
|-- 172.18.0.0
              /16 link UNICAST
|-- 172.18.0.3
              /32 host LOCAL
|-- 172.18.255.255
           /32 link BROADCAST
Local:
  +-- 0.0.0.0/0 3 0 5
 |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
|-- 127.0.0.1
              /32 host LOCAL
     +-- 172.18.0.0/16 2 0 2
|-- 172.18.0.3
              /32 host LOCAL
`

func TestMetaIsNoLongerAStub(t *testing.T) {
	meta := enginetest.Lookup(t, "ip").Meta()
	if meta.Stub {
		t.Fatal("Meta.Stub must be false once Collect is implemented")
	}
	if meta.Summary == "" {
		t.Fatal("Meta.Summary is required for --list-collectors")
	}
	if !meta.RuntimeOnly {
		t.Fatal("§6.16: every source is the running kernel, so the collector is RuntimeOnly")
	}
	if meta.Privileged || meta.Prerequisite || meta.Exclusive {
		t.Fatalf("unexpected Meta flags: %+v", meta)
	}
	if meta.Priority != 10 {
		t.Fatalf("Priority = %d, want 10 (cheap identity)", meta.Priority)
	}
}

func TestEmptyRootIsNotFound(t *testing.T) {
	res := collect(t, "", enginetest.Options{}, nil)
	if res.Status != engine.StatusError || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("empty root: %s/%s, want error/not_found", res.Status, res.Error.Code)
	}
	if res.Data != nil {
		t.Fatalf("empty root: data = %#v, want null (§1.5)", res.Data)
	}
}

func TestOfflineModeIsSkipped(t *testing.T) {
	res := collect(t, bridgedTree(t), enginetest.Options{Offline: true}, nil)
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeOffline {
		t.Fatalf("offline: %s/%s, want skipped/offline_mode", res.Status, res.Error.Code)
	}
	if res.Data != nil {
		t.Fatalf("offline: data = %#v, want null", res.Data)
	}
}

// TestBridgedHostFromFiles exercises the file tiers end to end: the interface
// set and the link attributes from sysfs, IPv6 from /proc/net/if_inet6, routes
// from both /proc tables, and IPv4 from fib_trie — which is where the
// attribution hole appears, because nothing in a fixture root can name an
// interface for an IPv4 address.
func TestBridgedHostFromFiles(t *testing.T) {
	res := collect(t, bridgedTree(t), enginetest.Options{}, nil)
	d := dataOf(t, res)

	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial (the IPv4 attribution hole): %v", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("code = %s, want incomplete_data: %s", res.Error.Code, res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "no file maps an IPv4 address") {
		t.Errorf("the hole must be named as ours, got %q", res.Error.Message)
	}

	// Interfaces, sorted by index — none is known from the file tiers, so the
	// order falls back to names: eth0, lo, tun0.
	if len(d.Interfaces) != 3 {
		t.Fatalf("interfaces = %d, want 3", len(d.Interfaces))
	}
	for i, want := range []string{"eth0", "lo", "tun0"} {
		if d.Interfaces[i].Name != want {
			t.Errorf("interfaces[%d] = %s, want %s (null indexes sort, then name)", i, d.Interfaces[i].Name, want)
		}
	}

	eth0, ok := ifaceNamed(d, "eth0")
	if !ok {
		t.Fatal("eth0 not published")
	}
	if eth0.Index != nil || eth0.PeerIndex != nil {
		t.Errorf("eth0 index=%v peer=%v: sysfs carries no index, so both must be null", eth0.Index, eth0.PeerIndex)
	}
	if eth0.Type == nil || *eth0.Type != 1 || deref(eth0.Kind) != "ether" {
		t.Errorf("eth0 type/kind = %v/%q, want 1/ether", eth0.Type, deref(eth0.Kind))
	}
	if deref(eth0.MAC) != "52:54:00:12:34:56" {
		t.Errorf("eth0 mac = %q", deref(eth0.MAC))
	}
	if eth0.MTU == nil || *eth0.MTU != 1500 {
		t.Errorf("eth0 mtu = %v, want 1500", eth0.MTU)
	}
	if deref(eth0.Operstate) != "up" {
		t.Errorf("eth0 operstate = %q, want up", deref(eth0.Operstate))
	}
	if eth0.Carrier == nil || !*eth0.Carrier {
		t.Errorf("eth0 carrier = %v, want true", eth0.Carrier)
	}
	// §6.16's example: the flag names in bit order, the raw word untouched.
	if got, _ := json.Marshal(eth0.Flags); string(got) != `["up","broadcast","multicast"]` {
		t.Errorf("eth0 flags = %s, want [\"up\",\"broadcast\",\"multicast\"] (bit order)", got)
	}
	if deref(eth0.FlagsRaw) != "0x1003" {
		t.Errorf("eth0 flags_raw = %q, want 0x1003", deref(eth0.FlagsRaw))
	}
	if eth0.Physical == nil || !*eth0.Physical {
		t.Errorf("eth0 physical = %v, want true (the device symlink is there)", eth0.Physical)
	}
	if eth0.Master != nil {
		t.Errorf("eth0 master = %q, want null (nothing enslaves it)", deref(eth0.Master))
	}

	lo, _ := ifaceNamed(d, "lo")
	if deref(lo.Kind) != "loopback" || lo.Type == nil || *lo.Type != 772 {
		t.Errorf("lo = kind %q type %v, want loopback/772", deref(lo.Kind), lo.Type)
	}
	if lo.Physical == nil || *lo.Physical {
		t.Errorf("lo physical = %v, want false (no parent device)", lo.Physical)
	}

	tun0, _ := ifaceNamed(d, "tun0")
	if deref(tun0.Kind) != "none" || tun0.Type == nil || *tun0.Type != 65534 {
		t.Errorf("tun0 = kind %q type %v, want none/65534 (ARPHRD_NONE)", deref(tun0.Kind), tun0.Type)
	}
	if tun0.MAC != nil {
		t.Errorf("tun0 mac = %q, want null (the attribute was empty)", deref(tun0.MAC))
	}
	if tun0.Carrier != nil {
		t.Error("tun0 carrier must be null (the kernel refuses the attribute)")
	}
	if notes := noteText(res); !strings.Contains(notes, "carrier is null on tun0") {
		t.Errorf("the carrier note is missing:\n%s", notes)
	}

	// IPv6 from if_inet6, with the scope and flags that source can express.
	v6, ok := addrOf(d, familyInet6, "fe80::5054:ff:fe12:3456")
	if !ok {
		t.Fatal("link-local IPv6 not published")
	}
	if deref(v6.Scope) != "link" || v6.Prefixlen == nil || *v6.Prefixlen != 64 || v6.Class != classLinkLocal {
		t.Errorf("link-local = scope %q prefix %v class %q",
			deref(v6.Scope), v6.Prefixlen, v6.Class)
	}
	if got, _ := json.Marshal(v6.Flags); string(got) != `["permanent"]` {
		t.Errorf("link-local flags = %s, want [\"permanent\"]", got)
	}
	if deref(v6.FlagsRaw) != "0x80" {
		t.Errorf("link-local flags_raw = %q, want 0x80", deref(v6.FlagsRaw))
	}
	if v6.Dev != nil {
		t.Errorf("link-local dev = %q: no file-tier source maps ifindex 2 to a name", deref(v6.Dev))
	}
	loop, _ := addrOf(d, familyInet6, "::1")
	if deref(loop.Scope) != "host" || loop.Class != classLoopback {
		t.Errorf("::1 = scope %q class %q, want host/loopback", deref(loop.Scope), loop.Class)
	}
	glob, _ := addrOf(d, familyInet6, "2001:db8::10")
	if deref(glob.Scope) != "global" || glob.Class != classGlobal {
		t.Errorf("2001:db8::10 = scope %q class %q, want global/global", deref(glob.Scope), glob.Class)
	}

	// Routes: the §6.16 example decoded from the little-endian columns.
	def, ok := routeOf(d, "0.0.0.0")
	if !ok {
		t.Fatal("default route not published")
	}
	if def.Prefixlen != 0 || def.Family != familyInet || def.Table != "main" || def.Source != srcProc {
		t.Errorf("default route = %s/%d table %s source %s family %s",
			def.Destination, def.Prefixlen, def.Table, def.Source, def.Family)
	}
	if def.Gateway == nil || *def.Gateway != "192.168.1.1" {
		t.Errorf("default gateway = %v, want 192.168.1.1 (column 0101A8C0)", def.Gateway)
	}
	if def.Metric == nil || *def.Metric != 100 {
		t.Errorf("default metric = %v, want 100", def.Metric)
	}
	if got, _ := json.Marshal(def.Flags); string(got) != `["up","gateway"]` {
		t.Errorf("default flags = %s, want [\"up\",\"gateway\"]", got)
	}
	if deref(def.FlagsRaw) != "0x0003" {
		t.Errorf("default flags_raw = %q, want 0x0003", deref(def.FlagsRaw))
	}
	if def.Type != nil {
		t.Errorf("default type = %q, want null (/proc has no route-type column)", deref(def.Type))
	}

	connected, _ := routeOf(d, "192.168.1.0")
	if connected.Prefixlen != 24 || connected.Gateway != nil {
		t.Errorf("connected route = /%d via %v, want /24 with no gateway",
			connected.Prefixlen, connected.Gateway)
	}
	v6def, ok := routeOf(d, "::")
	if !ok {
		t.Fatal("IPv6 default route not published")
	}
	if v6def.Gateway == nil || *v6def.Gateway != "fe80::1" ||
		v6def.Metric == nil || *v6def.Metric != 1024 {
		t.Errorf("IPv6 default = via %v metric %v, want fe80::1/1024", v6def.Gateway, v6def.Metric)
	}

	// The unattributed trie: the two addresses, no networks, no broadcasts.
	if _, ok := addrOf(d, familyInet, "172.18.0.3"); !ok {
		t.Error("172.18.0.3 missing: fib_trie's /32 host LOCAL leaves are the IPv4 addresses")
	}
	if _, ok := addrOf(d, familyInet, "127.0.0.1"); !ok {
		t.Error("127.0.0.1 missing from the trie's local leaves")
	}
	for _, wrong := range []string{"127.0.0.0", "172.18.0.0", "172.18.255.255", "127.255.255.255", "0.0.0.0"} {
		if _, ok := addrOf(d, familyInet, wrong); ok {
			t.Errorf("%s published as an address: only /32 host LOCAL leaves count", wrong)
		}
	}
	v4, _ := addrOf(d, familyInet, "172.18.0.3")
	if v4.Dev != nil {
		t.Errorf("fib_trie dev = %q, want null (no file maps IPv4 to an interface)", deref(v4.Dev))
	}
	if v4.Prefixlen != nil {
		t.Errorf("fib_trie prefixlen = %d, want null (the trie's /32 is a local route, not the interface prefix)", *v4.Prefixlen)
	}
	if v4.Scope != nil || v4.Flags != nil {
		t.Errorf("fib_trie scope/flags = %v/%v, want null/null (no column)", v4.Scope, v4.Flags)
	}
	if v4.Source != srcProc || v4.Class != classPrivate {
		t.Errorf("fib_trie address = source %q class %q, want proc/private (172.16/12)", v4.Source, v4.Class)
	}

	trie, ok := sourceOf(d, srcProc, "net/fib_trie")
	if !ok || trie.Outcome != outcomeRead {
		t.Errorf("fib_trie source = %+v, want read", trie)
	}
	if len(d.TablesVisible) != 1 || d.TablesVisible[0] != "main" {
		t.Errorf("tables_visible = %v, want [main]", d.TablesVisible)
	}
}

// TestAddressBudgetIsOurs caps the list instead of a multi-thousand-address
// fixture: over the cap the list stops growing and the verdict names *our*
// limit as a lower bound (AGENTS.md rule 8), ahead of the attribution hole it
// would otherwise report.
func TestAddressBudgetIsOurs(t *testing.T) {
	old := maxAddresses
	maxAddresses = 2
	t.Cleanup(func() { maxAddresses = old })

	res := collect(t, bridgedTree(t), enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("over budget: %s/%s, want partial/budget_exceeded (%s)",
			res.Status, res.Error.Code, res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "address budget") ||
		!strings.Contains(res.Error.Message, "lower bound") {
		t.Errorf("the budget must name our cap and its consequence, got %q", res.Error.Message)
	}
	if d := dataOf(t, res); len(d.Addresses) != maxAddresses {
		t.Errorf("addresses = %d, want %d (the cap)", len(d.Addresses), maxAddresses)
	}
}

// TestSysfsMasterSymlink covers the third sysfs fact §6.16 publishes: the
// bridge or bond that enslaves an interface, read as the symlink's basename.
func TestSysfsMasterSymlink(t *testing.T) {
	files := map[string]string{}
	for k, v := range fixtureMap() {
		files[k] = v
	}
	files["/sys/class/net/br0/address"] = "52:54:00:aa:bb:cc\n"
	files["/sys/class/net/br0/mtu"] = "1500\n"
	files["/sys/class/net/br0/type"] = "1\n"
	files["/sys/class/net/br0/flags"] = "0x1043\n"
	dir := enginetest.Tree(t, files)
	enginetest.Symlink(t, dir, "../br0", "sys/class/net/eth0/master")

	d := dataOf(t, collect(t, dir, enginetest.Options{}, nil))
	eth0, ok := ifaceNamed(d, "eth0")
	if !ok || eth0.Master == nil || *eth0.Master != "br0" {
		t.Fatalf("eth0 master = %v, want br0 (the symlink's basename)", eth0.Master)
	}
	s, ok := sourceOf(d, srcSysfs, "class/net/eth0/master")
	if !ok || s.Outcome != outcomeRead || deref(s.Value) != "../br0" {
		t.Errorf("master source = %+v, want read with the raw target", s)
	}
	lo, _ := ifaceNamed(d, "lo")
	if lo.Master != nil {
		t.Errorf("lo master = %q, want null", *lo.Master)
	}
	if s, ok := sourceOf(d, srcSysfs, "class/net/lo/master"); !ok || s.Outcome != outcomeAbsent {
		t.Errorf("lo master source = %+v, want absent", s)
	}
}

// TestSysfsControlFileIsNotAnInterface is the container case: /sys/class/net
// also holds driver control files, and bonding_masters is a regular file that
// appears as soon as the bonding module is loaded (every container host and
// many servers). Treating it as an interface publishes a phantom entry and
// turns ten ENOTDIR reads into a failure, so a complete audit becomes partial
// for an artifact that was never an interface (§1.3).
func TestSysfsControlFileIsNotAnInterface(t *testing.T) {
	files := fixtureMap()
	files["/sys/class/net/bonding_masters"] = "bond0\n"
	dir := enginetest.Tree(t, files)
	enginetest.Symlink(t, dir, "../../../pci0000:00/0000:00:03.0", "sys/class/net/eth0/device")

	res := collect(t, dir, enginetest.Options{}, nil)
	d := dataOf(t, res)

	if _, ok := ifaceNamed(d, "bonding_masters"); ok {
		t.Fatal("bonding_masters is a control file, not an interface")
	}
	if len(d.Interfaces) != 3 {
		t.Fatalf("interfaces = %d, want 3: the control file must not join the set", len(d.Interfaces))
	}
	s, ok := sourceOf(d, srcSysfs, "class/net/bonding_masters")
	if !ok {
		t.Fatal("the control file must publish an outcome, not vanish silently")
	}
	if s.Outcome != outcomeNotAttempted {
		t.Fatalf("bonding_masters outcome = %s, want not_attempted", s.Outcome)
	}
	verdict := noteText(res)
	if res.Error != nil {
		verdict += res.Error.Message
	}
	if strings.Contains(verdict, "bonding_masters") {
		t.Errorf("bonding_masters must not drive the verdict: %q", verdict)
	}
}

// TestNetlinkIsNeverAttemptedInAFixture is the §11 determinism guard: netlink
// describes the running kernel, so a fixture root must never consult it — on
// any host, including the developer's Mac. Both queries are still published
// with their condition, because a source that was skipped by a condition is
// exactly what not_attempted is for (§6.13).
func TestNetlinkIsNeverAttemptedInAFixture(t *testing.T) {
	d := dataOf(t, collect(t, bridgedTree(t), enginetest.Options{}, nil))
	var seen []string
	for _, s := range d.Sources {
		if s.Source != srcNetlink {
			continue
		}
		if s.Outcome == outcomeRead {
			t.Fatalf("netlink was read from a non-live root: %+v", s)
		}
		if s.Path != nil {
			t.Errorf("netlink source carries a path (%q): §6.16 says null for netlink", deref(s.Path))
		}
		seen = append(seen, deref(s.Value))
		switch deref(s.Value) {
		case nlLinkQuery, nlAddrQuery:
		default:
			t.Errorf("netlink source value = %q, want one of the two queries", deref(s.Value))
		}
		if deref(s.Detail) == "" {
			t.Errorf("netlink source %q has no detail: a skipped tier must say why", deref(s.Value))
		}
	}
	if len(seen) != 2 {
		t.Fatalf("netlink sources = %v, want both queries published", seen)
	}
}

// TestRefusedRouteIsPermissionDenied is the §11 fixture: a /proc/net/route
// the audit could not read is partial with permission_denied, never a silent
// empty table — and the refusal is ours to report, not the host's fault to
// guess at.
func TestRefusedRouteIsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every mode")
	}
	dir := bridgedTree(t)
	routePath := filepath.Join(dir, "proc", "net", "route")
	if err := os.Chmod(routePath, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(routePath, 0o644) })

	res := collect(t, dir, enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("refused route: %s/%s, want partial/permission_denied (%s)",
			res.Status, res.Error.Code, res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "net/route") {
		t.Errorf("the refusal must name the path, got %q", res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "denied") {
		t.Errorf("the refusal must name the outcome, got %q", res.Error.Message)
	}
	// The rest of the data still ships: a partial is usable data.
	if d := dataOf(t, res); len(d.Interfaces) != 3 {
		t.Errorf("interfaces = %d, want 3 (the refusal costs the routes, not the interfaces)", len(d.Interfaces))
	}
}

// TestTruncatedFibTrieIsOurBudget covers the §11 fixture with the cap lowered
// instead of a multi-megabyte file: a fragment of the trie is not parsed, and
// the verdict names *our* budget as the reason (AGENTS.md rule 8).
func TestTruncatedFibTrieIsOurBudget(t *testing.T) {
	old := maxFibTrieBytes
	maxFibTrieBytes = 64
	t.Cleanup(func() { maxFibTrieBytes = old })

	res := collect(t, bridgedTree(t), enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("truncated trie: %s/%s, want partial/budget_exceeded (%s)",
			res.Status, res.Error.Code, res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "fib_trie") || !strings.Contains(res.Error.Message, "budget") {
		t.Errorf("the budget must name the file and itself, got %q", res.Error.Message)
	}
	// Refusing to parse a fragment must not publish a plausible partial list.
	d := dataOf(t, res)
	if _, ok := addrOf(d, familyInet, "172.18.0.3"); ok {
		t.Error("a truncated fib_trie must not yield addresses at all")
	}
}

// TestAttributionHoleIsPartial is §11's "attribution hole" fixture: IPv4 that
// only fib_trie could see, and no source able to name an interface.
func TestAttributionHoleIsPartial(t *testing.T) {
	res := collect(t, bridgedTree(t), enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("attribution hole: %s/%s, want partial/incomplete_data",
			res.Status, res.Error.Code)
	}
	if !strings.Contains(res.Error.Message, "no file maps an IPv4 address to an interface") {
		t.Errorf("the structural reason must be in the message, got %q", res.Error.Message)
	}
	// The rule §6.16 states verbatim: never permission_denied, because no
	// privilege makes fib_trie name an interface.
	if res.Error.Code == engine.CodePermission {
		t.Error("the attribution hole must never be reported as permission_denied")
	}
}

// TestKernelWithoutIPv6 covers the §11 fixture: no /proc/net/if_inet6 is
// `outcome: absent`, which is an answer, not a gap.
func TestKernelWithoutIPv6(t *testing.T) {
	files := fixtureMap()
	delete(files, "/proc/net/if_inet6")
	res := collect(t, enginetest.Tree(t, files), enginetest.Options{}, nil)
	d := dataOf(t, res)

	s, ok := sourceOf(d, srcProc, "net/if_inet6")
	if !ok {
		t.Fatal("if_inet6 must be recorded even when it is not there (§6.13)")
	}
	if s.Outcome != outcomeAbsent {
		t.Errorf("if_inet6 outcome = %q, want absent", s.Outcome)
	}
	for _, a := range d.Addresses {
		if a.Family == familyInet6 {
			t.Errorf("IPv6 address published from a kernel without if_inet6: %+v", a)
		}
	}
	if notes := noteText(res); strings.Contains(notes, "IPv6 addresses could not be read") {
		t.Errorf("an absent if_inet6 must not be reported as a gap:\n%s", notes)
	}
}

// TestTwoRunsProduceIdenticalBytes is §1.6: no lifetime, no counter, no
// timestamp anywhere in the payload — two runs on one host must agree.
func TestTwoRunsProduceIdenticalBytes(t *testing.T) {
	dir := bridgedTree(t)
	first, err := json.Marshal(dataOf(t, collect(t, dir, enginetest.Options{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(dataOf(t, collect(t, dir, enginetest.Options{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Errorf("two runs disagree:\n%s\n---\n%s", first, second)
	}
}

// TestAddressesAreSortedWithNullDevFirst pins §6.16's ordering:
// (dev, family, address, prefixlen) with a null dev first.
func TestAddressesAreSortedWithNullDevFirst(t *testing.T) {
	d := dataOf(t, collect(t, bridgedTree(t), enginetest.Options{}, nil))
	if len(d.Addresses) == 0 {
		t.Fatal("no addresses to sort")
	}
	// Once a dev appears, no null may follow it.
	seenNonNull := false
	for i, a := range d.Addresses {
		if a.Dev == nil {
			if seenNonNull {
				t.Fatalf("address %d (%s) has a null dev after a non-null one", i, a.Address)
			}
			continue
		}
		seenNonNull = true
	}
	for i := 1; i < len(d.Addresses); i++ {
		prev, cur := d.Addresses[i-1], d.Addresses[i]
		if deref(prev.Dev) != deref(cur.Dev) {
			continue // the dev key already decided the order
		}
		if prev.Family != cur.Family {
			if prev.Family > cur.Family {
				t.Errorf("addresses not sorted by family: %s before %s", prev.Family, cur.Family)
			}
			continue
		}
		if prev.Address > cur.Address {
			t.Errorf("addresses not sorted: %s/%s before %s/%s",
				prev.Family, prev.Address, cur.Family, cur.Address)
		}
	}
}

// A fallback tunnel reports iflink 0 — the kernel's "this device has no peer"
// — and every host with the ipip/gre/sit modules loaded carries them: tunl0,
// gre0, gretap0, erspan0, ip_vti0, sit0, ip6tnl0, ip6gre0. Reading 0 as an
// unparsable *index* is what made `ip` report `partial` on ordinary servers
// (§7 promises "complete" without root): the kernel's answer is evidence, a
// null peer is the answer, and neither is a gap.
func TestIflinkZeroIsANoPeerNotAGap(t *testing.T) {
	files := fixtureMap()
	files["/sys/class/net/gre0/address"] = ""
	files["/sys/class/net/gre0/addr_len"] = "6"
	files["/sys/class/net/gre0/mtu"] = "1476"
	files["/sys/class/net/gre0/type"] = "778" // ARPHRD_IPGRE
	files["/sys/class/net/gre0/operstate"] = "down"
	files["/sys/class/net/gre0/flags"] = "0x80"
	files["/sys/class/net/gre0/iflink"] = "0\n"
	dir := enginetest.Tree(t, files)
	enginetest.Symlink(t, dir, "../../../pci0000:00/0000:00:03.0", "sys/class/net/eth0/device")

	res := collect(t, dir, enginetest.Options{}, nil)
	d := dataOf(t, res)

	gre, ok := ifaceNamed(d, "gre0")
	if !ok {
		t.Fatal("gre0 not published")
	}
	if gre.PeerIndex != nil {
		t.Errorf("peer_index = %d: 0 is not an interface index, so there is no peer to publish",
			*gre.PeerIndex)
	}

	// The kernel answered, and sources[] is where that answer stays: a null
	// peer with the read behind it is not a silent gap (§1.3).
	var row *source
	for i := range d.Sources {
		if p := d.Sources[i].Path; p != nil && *p == "class/net/gre0/iflink" {
			row = &d.Sources[i]
		}
	}
	if row == nil {
		t.Fatalf("sources = %+v, want the gre0 iflink row", d.Sources)
	}
	if row.Outcome != outcomeRead {
		t.Errorf("outcome = %s, want %s", row.Outcome, outcomeRead)
	}
	if row.Value == nil || *row.Value != "0" {
		t.Errorf("value = %v, want \"0\" — the value the kernel printed", row.Value)
	}

	// And nothing in the result blames the file: this gap was the whole bug.
	all := ""
	if res.Error != nil {
		all = res.Error.Message
	}
	for _, n := range res.Notes {
		all += "\n" + n.Message
	}
	if strings.Contains(all, "iflink") {
		t.Errorf("iflink is still reported as a gap: %s", all)
	}
}
