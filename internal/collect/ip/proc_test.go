package ip

import (
	"encoding/json"
	"io/fs"
	"reflect"
	"syscall"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
)

// TestLittleEndianRouteColumns is the §6.16 byte-order trap: destination,
// gateway and mask are 32-bit hex in *host* byte order. The two masks below
// are the disambiguating pair — 0000FFFF is 255.255.0.0, and the byte-reversed
// reading would print both of them the same way as 0.0.255.255.
func TestLittleEndianRouteColumns(t *testing.T) {
	cases := []struct {
		hex  string
		want string
	}{
		{"00000000", "0.0.0.0"},
		{"0101A8C0", "192.168.1.1"},   // gateway of §6.16's example
		{"0001A8C0", "192.168.1.0"},   // a connected network
		{"00FFFFFF", "255.255.255.0"}, // mask of a /24
		{"0000FFFF", "255.255.0.0"},   // the trap: never 0.0.255.255
		{"FFFF0000", "0.0.255.255"},   // and its byte-swapped twin
		{"0100007F", "127.0.0.1"},     // loopback, written host-order
	}
	for _, tc := range cases {
		ip, ok := leIPv4(tc.hex)
		if !ok {
			t.Errorf("leIPv4(%q) did not parse", tc.hex)
			continue
		}
		if ip.String() != tc.want {
			t.Errorf("leIPv4(%q) = %s, want %s", tc.hex, ip, tc.want)
		}
	}
	for _, bad := range []string{"", "FFF", "0000000G", "0000000000"} {
		if ip, ok := leIPv4(bad); ok {
			t.Errorf("leIPv4(%q) = %s, want a refusal", bad, ip)
		}
	}
}

func TestParseProcRoutes(t *testing.T) {
	res := parseProcRoutes(procRouteFixture)
	if res.parsed != 2 || res.malformed != 0 {
		t.Fatalf("parsed=%d malformed=%d, want 2/0", res.parsed, res.malformed)
	}
	if !res.headerSeen {
		t.Error("the Iface header line was not recognised")
	}

	def := res.routes[0]
	if def.Destination != "0.0.0.0" || def.Prefixlen != 0 || def.Table != "main" ||
		def.Family != familyInet || def.Source != srcProc || def.Type != nil {
		t.Errorf("default route = %+v", def)
	}
	if def.Gateway == nil || *def.Gateway != "192.168.1.1" {
		t.Errorf("gateway = %v, want 192.168.1.1", def.Gateway)
	}
	if def.Dev == nil || *def.Dev != "eth0" {
		t.Errorf("dev = %v, want eth0", def.Dev)
	}
	if def.Metric == nil || *def.Metric != 100 {
		t.Errorf("metric = %v, want 100", def.Metric)
	}
	if want := `["up","gateway"]`; jsonStr(def.Flags) != want {
		t.Errorf("flags = %s, want %s", jsonStr(def.Flags), want)
	}
	if def.FlagsRaw == nil || *def.FlagsRaw != "0x0003" {
		t.Errorf("flags_raw = %v, want 0x0003", def.FlagsRaw)
	}

	connected := res.routes[1]
	if connected.Destination != "192.168.1.0" || connected.Prefixlen != 24 {
		t.Errorf("connected route = %s/%d, want 192.168.1.0/24", connected.Destination, connected.Prefixlen)
	}
	if connected.Gateway != nil {
		t.Errorf("connected gateway = %v, want null", *connected.Gateway)
	}

	// Malformed rows are counted, never published as a guess.
	bad := parseProcRoutes(procRouteFixture + "eth0\tZZZZZZZZ\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n")
	if bad.malformed != 1 || bad.parsed != 2 {
		t.Errorf("malformed=%d parsed=%d, want 1/2", bad.malformed, bad.parsed)
	}
}

func TestParseIPv6Routes(t *testing.T) {
	res := parseIPv6Routes(ipv6RouteFixture)
	if res.parsed != 2 || res.malformed != 0 {
		t.Fatalf("parsed=%d malformed=%d, want 2/0", res.parsed, res.malformed)
	}

	def := res.routes[0]
	if def.Destination != "::" || def.Prefixlen != 0 || def.Family != familyInet6 {
		t.Errorf("IPv6 default = %s/%d (%s)", def.Destination, def.Prefixlen, def.Family)
	}
	if def.Gateway == nil || *def.Gateway != "fe80::1" {
		t.Errorf("gateway = %v, want fe80::1", def.Gateway)
	}
	if def.Metric == nil || *def.Metric != 1024 {
		t.Errorf("metric = %v, want 1024 (column 00000400 is hexadecimal)", def.Metric)
	}
	if def.Dev == nil || *def.Dev != "eth0" {
		t.Errorf("dev = %v, want eth0 (the column is space-padded)", def.Dev)
	}
	if def.Table != "main" || def.Type != nil {
		t.Errorf("table=%q type=%v, want main/null", def.Table, def.Type)
	}

	connected := res.routes[1]
	if connected.Destination != "fe80::5054:ff:fe12:3456" || connected.Prefixlen != 64 {
		t.Errorf("connected = %s/%d", connected.Destination, connected.Prefixlen)
	}
	if connected.Gateway != nil {
		t.Errorf("on-link route gateway = %v, want null (the column is all zeroes)", *connected.Gateway)
	}
	if connected.Metric == nil || *connected.Metric != 256 {
		t.Errorf("metric = %v, want 256", connected.Metric)
	}
}

func TestParseIfInet6(t *testing.T) {
	res := parseIfInet6(ifInet6Fixture)
	if res.parsed != 3 || res.malformed != 0 {
		t.Fatalf("parsed=%d malformed=%d, want 3/0", res.parsed, res.malformed)
	}
	if len(res.unknownScopes) != 0 {
		t.Errorf("unknown scopes on a normal fixture: %v", res.unknownScopes)
	}

	byAddr := map[string]address{}
	for _, a := range res.addrs {
		byAddr[a.Address] = a
	}
	loop := byAddr["::1"]
	if deref(loop.Scope) != "host" || loop.Prefixlen == nil || *loop.Prefixlen != 128 {
		t.Errorf("::1 = scope %q prefix %v, want host/128", deref(loop.Scope), loop.Prefixlen)
	}
	if loop.ifIndex == nil || *loop.ifIndex != 1 {
		t.Errorf("::1 ifindex = %v, want 1", loop.ifIndex)
	}
	if loop.Dev != nil {
		t.Errorf("::1 dev = %v, want null until another tier names index 1", loop.Dev)
	}
	if got := jsonStr(loop.Flags); got != `["permanent"]` {
		t.Errorf("::1 flags = %s, want [\"permanent\"]", got)
	}

	link := byAddr["fe80::5054:ff:fe12:3456"]
	if deref(link.Scope) != "link" || link.Class != classLinkLocal {
		t.Errorf("link-local = scope %q class %q", deref(link.Scope), link.Class)
	}
	glob := byAddr["2001:db8::10"]
	if deref(glob.Scope) != "global" || glob.Class != classGlobal {
		t.Errorf("global = scope %q class %q", deref(glob.Scope), glob.Class)
	}

	// Every published field the source can express is set; the ones it cannot
	// (dev) stay null rather than guessed.
	for _, a := range res.addrs {
		if a.Flags == nil || a.FlagsRaw == nil || a.Class == "" || a.Source != srcProc {
			t.Errorf("address %s is missing a field the source can express: %+v", a.Address, a)
		}
	}

	// Malformed lines are counted, and a file with none of the right shape
	// publishes nothing.
	bad := parseIfInet6("this is not if_inet6\n")
	if bad.parsed != 0 || bad.malformed != 1 {
		t.Errorf("bad parse: parsed=%d malformed=%d, want 0/1", bad.parsed, bad.malformed)
	}

	// An unmapped scope byte: null scope plus a note naming the raw value.
	odd := parseIfInet6("fe800000000000000000000000000001 02 40 7f 80     eth0\n")
	if odd.parsed != 1 || len(odd.unknownScopes) != 1 {
		t.Fatalf("odd scope: parsed=%d unknown=%v, want 1 and a note", odd.parsed, odd.unknownScopes)
	}
	if odd.addrs[0].Scope != nil {
		t.Errorf("unknown scope published as %q: it must stay null with a note", *odd.addrs[0].Scope)
	}
}

// TestParseFibTrieKeepsOnlyHostAddresses pins the rule that makes fib_trie
// safe to publish at all: /32 + host + LOCAL, deduplicated across the Main and
// Local tables that both list the same leaves.
func TestParseFibTrieKeepsOnlyHostAddresses(t *testing.T) {
	res := parseFibTrie(fibTrieFixture)
	want := []string{"127.0.0.1", "172.18.0.3"}
	if !reflect.DeepEqual(res.locals, want) {
		t.Errorf("locals = %v, want %v (deduplicated, in first-seen order)", res.locals, want)
	}
	if res.aliases == 0 {
		t.Fatal("no aliases seen: the dump shape was not recognised at all")
	}
	// Garbage must be distinguishable from a host that has no local address.
	empty := parseFibTrie("not a trie\n")
	if empty.aliases != 0 || len(empty.locals) != 0 {
		t.Errorf("garbage parse = %+v, want nothing", empty)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		addr   string
		family string
		want   string
	}{
		{"127.0.0.1", familyInet, classLoopback},
		{"10.1.2.3", familyInet, classPrivate},
		{"172.16.0.1", familyInet, classPrivate},
		{"172.32.0.1", familyInet, classGlobal}, // 172.16/12 stops at 172.31
		{"192.168.1.10", familyInet, classPrivate},
		{"169.254.1.1", familyInet, classLinkLocal},
		{"224.0.0.5", familyInet, classMulticast},
		{"203.0.113.7", familyInet, classGlobal},
		{"::1", familyInet6, classLoopback},
		{"fe80::1", familyInet6, classLinkLocal},
		// ff02::1 is link-local *multicast*. §6.16 lists the classes as
		// "loopback, link-local, private, unique-local, global, multicast",
		// and a link-local multicast never leaves the link either — the
		// precedence is the spec's list order; the wider scopes keep the
		// multicast class.
		{"ff02::1", familyInet6, classLinkLocal},
		{"ff05::1", familyInet6, classMulticast},
		{"ff0e::1", familyInet6, classMulticast},
		{"fd00::1", familyInet6, classUniqueLocal},
		{"fc00::1", familyInet6, classUniqueLocal},
		{"2001:db8::1", familyInet6, classGlobal},
	}
	for _, tc := range cases {
		if got := classify(tc.addr, tc.family); got != tc.want {
			t.Errorf("classify(%s, %s) = %q, want %q", tc.addr, tc.family, got, tc.want)
		}
	}
}

// TestFlagDecoding pins the vocabulary and the bit order §6.16 publishes:
// ["up","broadcast","multicast"] for 0x1003 and ["up","gateway"] for 0x0003,
// exactly as the spec's examples read them.
func TestFlagDecoding(t *testing.T) {
	iffCases := []struct {
		hex  string
		want []string
	}{
		{"0x1003", []string{"up", "broadcast", "multicast"}},
		{"0x1043", []string{"up", "broadcast", "running", "multicast"}},
		{"0x49", []string{"up", "loopback", "running"}},
		{"0x51", []string{"up", "pointopoint", "running"}},
		{"0x00020000", []string{"dormant"}}, // IFF_DORMANT, known here
		{"0x80000000", []string{}},          // unknown bit: names are empty, raw keeps it
	}
	for _, tc := range iffCases {
		bits, err := parseHexUint(tc.hex)
		if err != nil {
			t.Fatalf("parseHexUint(%q): %v", tc.hex, err)
		}
		if got := decodeIFF(bits); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("decodeIFF(%s) = %v, want %v", tc.hex, got, tc.want)
		}
	}

	rtfCases := []struct {
		bits uint64
		want []string
	}{
		{0x0003, []string{"up", "gateway"}},
		{0x0001, []string{"up"}},
		{0x00010002, []string{"gateway", "default"}}, // bit order, not word order
		{0x0, []string{}},
	}
	for _, tc := range rtfCases {
		if got := decodeRTF(tc.bits); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("decodeRTF(%#x) = %v, want %v", tc.bits, got, tc.want)
		}
	}

	if got := decodeIFA(0x80, familyInet6); !reflect.DeepEqual(got, []string{"permanent"}) {
		t.Errorf("decodeIFA(0x80) = %v, want [permanent]", got)
	}
	if got := decodeIFA(0x03, familyInet6); !reflect.DeepEqual(got, []string{"temporary", "nodad"}) {
		t.Errorf("decodeIFA(0x03, inet6) = %v, want [temporary nodad]", got)
	}
	// The one bit with two names: IFA_F_TEMPORARY == IFA_F_SECONDARY.
	if got := decodeIFA(0x01, familyInet); !reflect.DeepEqual(got, []string{"secondary"}) {
		t.Errorf("decodeIFA(0x01, inet) = %v, want [secondary] (the source's own word)", got)
	}
	if got := decodeIFA(0, familyInet6); got == nil || len(got) != 0 {
		t.Errorf("decodeIFA(0) = %v, want a non-nil empty list (looked, none)", got)
	}
}

func TestScopeName(t *testing.T) {
	cases := map[uint]string{
		0x00: "global",
		0x10: "host",
		0x20: "link",
		0x40: "site",
		0x80: "global", // IPV6_ADDR_COMPATv4: a type bit, kernel scope global
	}
	for b, want := range cases {
		got, ok := scopeName(b)
		if !ok || got != want {
			t.Errorf("scopeName(%#x) = %q/%v, want %q", b, got, ok, want)
		}
	}
	if _, ok := scopeName(0x7f); ok {
		t.Error("scopeName(0x7f) must be refused, not mapped to a name")
	}
}

// TestCarrierRefusalIsNotADown covers §6.16's carrier rule: the kernel's
// EINVAL/EOPNOTSUPP on a virtual device becomes a null and a counted note,
// never a claim that the device is down — while a genuine refusal of the file
// is still a gap.
func TestCarrierRefusalIsNotADown(t *testing.T) {
	pathErr := func(err error) error {
		return &fs.PathError{Op: "read", Path: "/sys/class/net/tun0/carrier", Err: err}
	}

	// EINVAL: null + note, no gap.
	r := &run{sources: []source{}}
	r.attrFailure(attrRead{
		attr: "carrier", path: "class/net/tun0/carrier",
		outcome: outcomeFailed, err: pathErr(syscall.EINVAL),
		detail: strptr("invalid argument"),
	})
	if len(r.gaps) != 0 {
		t.Errorf("EINVAL on carrier produced a gap: %v", r.gaps)
	}
	if len(r.carrierUnknown) != 1 || r.carrierUnknown[0] != "tun0" {
		t.Errorf("carrierUnknown = %v, want [tun0]", r.carrierUnknown)
	}

	// Absent: same treatment (the attribute is not there to measure).
	r = &run{}
	r.attrFailure(attrRead{
		attr: "carrier", path: "class/net/tun0/carrier",
		outcome: outcomeAbsent, err: pathErr(fs.ErrNotExist),
	})
	if len(r.gaps) != 0 || len(r.carrierUnknown) != 1 {
		t.Errorf("absent carrier: gaps=%v unknown=%v", r.gaps, r.carrierUnknown)
	}

	// A real refusal of the file is a gap with permission_denied.
	r = &run{}
	r.attrFailure(attrRead{
		attr: "carrier", path: "class/net/eth0/carrier",
		outcome: outcomeDenied, err: pathErr(fs.ErrPermission),
	})
	if len(r.gaps) != 1 || r.gaps[0].code != engine.CodePermission {
		t.Errorf("denied carrier: gaps = %+v, want one permission_denied", r.gaps)
	}
	if len(r.carrierUnknown) != 0 {
		t.Errorf("a denied file must not be folded into the carrier note: %v", r.carrierUnknown)
	}
}

func jsonStr(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "<unmarshalable>"
	}
	return string(b)
}
