package ip

import (
	"encoding/json"
	"testing"
)

func TestParseIPJSON(t *testing.T) {
	out := `[
 {"ifindex":2,"ifname":"eth0","flags":["BROADCAST","UP","RUNNING","MULTICAST"],"mtu":1500,
  "operstate":"UP","link_type":"ether","address":"52:54:00:12:34:56","master":"br0",
  "addr_info":[
    {"family":"inet","local":"192.168.1.10","prefixlen":24,"scope":"global","label":"eth0"},
    {"family":"inet","local":"192.168.1.11","prefixlen":24,"scope":"global","secondary":true},
    {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link","noprefixroute":true},
    {"family":"inet","local":"10.9.0.1","address":"10.9.0.2","prefixlen":32,"scope":"global"}]}
 ]`
	res, err := parseIPJSON(out)
	if err != nil {
		t.Fatalf("parseIPJSON: %v", err)
	}
	if len(res.links) != 1 || len(res.addrs) != 4 {
		t.Fatalf("links=%d addrs=%d, want 1/4", len(res.links), len(res.addrs))
	}
	l := res.links[0]
	if l.Index == nil || *l.Index != 2 || l.Name != "eth0" {
		t.Errorf("link = %+v, want eth0/2", l)
	}
	if got, _ := jsonOut(l.Flags); got != `["up","broadcast","running","multicast"]` {
		t.Errorf("flags = %s, want the canonical IFF order", got)
	}
	if l.Operstate == nil || *l.Operstate != "up" {
		t.Errorf("operstate = %v, want lowercased up", l.Operstate)
	}
	if l.MAC == nil || *l.MAC != "52:54:00:12:34:56" || l.Master == nil || *l.Master != "br0" {
		t.Errorf("mac/master = %v/%v", l.MAC, l.Master)
	}
	if l.Kind == nil || *l.Kind != "ether" {
		t.Errorf("kind = %v, want ether", l.Kind)
	}

	// The record's family word is authoritative: the peer address of a
	// pointopoint route is never published in its place (§6.16 has no field).
	peer := res.addrs[3]
	if peer.Address != "10.9.0.1" || peer.Family != familyInet || peer.Prefixlen == nil || *peer.Prefixlen != 32 {
		t.Errorf("pointopoint address = %+v, want the local 10.9.0.1/32", peer)
	}
	if peer.Dev == nil || *peer.Dev != "eth0" || peer.Source != srcExec {
		t.Errorf("address dev/source = %v/%q", peer.Dev, peer.Source)
	}
	// One bit, one name per family: IFA_F_SECONDARY is "secondary" on inet.
	if got, _ := jsonOut(res.addrs[1].Flags); got != `["secondary"]` {
		t.Errorf("secondary flags = %s", got)
	}
	if got, _ := jsonOut(res.addrs[2].Flags); got != `["noprefixroute"]` {
		t.Errorf("inet6 flags = %s", got)
	}
	if res.addrs[2].Source != srcExec || *res.addrs[2].Dev != "eth0" {
		t.Errorf("inet6 address = %+v", res.addrs[2])
	}

	// Outputs that are not JSON at all, and JSON that says nothing.
	for _, bad := range []string{"ip: unrecognized option: -j", "", "[]", "{not json}"} {
		if _, err := parseIPJSON(bad); err == nil {
			t.Errorf("parseIPJSON(%q) accepted an answer it cannot read", bad)
		}
	}
}

func TestParseIPTextOneLineShape(t *testing.T) {
	// The `-o` shape: a whole record on one physical line, with iproute2's
	// line-continuation backslash in front of valid_lft.
	out := "2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global secondary eth0\\       valid_lft forever preferred_lft forever\n" +
		"2: eth0    inet6 fe80::5054:ff:fe12:3456/64 scope link \\       valid_lft forever preferred_lft forever\n" +
		"1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
	res, err := parseIPText(out)
	if err != nil {
		t.Fatalf("parseIPText: %v", err)
	}
	// Two interfaces (eth0 twice, lo once): `-o addr` names them per line,
	// and the placeholder is created once per name.
	if len(res.addrs) != 3 || len(res.links) != 2 {
		t.Fatalf("addrs=%d links=%d, want 3/2", len(res.addrs), len(res.links))
	}
	a := res.addrs[0]
	if a.Address != "192.168.1.10" || a.Prefixlen == nil || *a.Prefixlen != 24 ||
		a.Dev == nil || *a.Dev != "eth0" || a.Scope == nil || *a.Scope != "global" {
		t.Errorf("one-line address = %+v", a)
	}
	if got, _ := jsonOut(a.Flags); got != `["secondary"]` {
		t.Errorf("one-line flags = %s, want [secondary]", got)
	}
	if a.FlagsRaw != nil {
		t.Errorf("no flag word printed hex here, flags_raw = %v", *a.FlagsRaw)
	}
	if res.addrs[1].Family != familyInet6 || *res.addrs[1].Dev != "eth0" {
		t.Errorf("inet6 = %+v", res.addrs[1])
	}
	// The placeholder links carry the names and numbers `-o addr` prints.
	if res.links[0].Index == nil || *res.links[0].Index != 2 {
		t.Errorf("placeholder index = %v, want 2", res.links[0].Index)
	}
	if got, _ := jsonOut(res.malformed); got != "0" {
		t.Errorf("malformed = %s, want 0", got)
	}
}

func TestParseIPTextPlainBlock(t *testing.T) {
	out := `2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000
    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\       valid_lft forever preferred_lft forever
3: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master eth0 state UP
    link/ether 52:54:00:aa:bb:cc brd ff:ff:ff:ff:ff:ff
`
	res, err := parseIPText(out)
	if err != nil {
		t.Fatalf("parseIPText: %v", err)
	}
	if len(res.links) != 2 || len(res.addrs) != 1 {
		t.Fatalf("links=%d addrs=%d, want 2/1", len(res.links), len(res.addrs))
	}
	br0 := res.links[1]
	if br0.Master == nil || *br0.Master != "eth0" {
		t.Errorf("master = %v, want eth0", br0.Master)
	}
	if br0.Operstate == nil || *br0.Operstate != "up" {
		t.Errorf("state keyword = %v, want lowercased up", br0.Operstate)
	}
	if br0.MTU == nil || *br0.MTU != 1500 || br0.Kind == nil || *br0.Kind != "ether" {
		t.Errorf("br0 mtu/kind = %v/%v", br0.MTU, br0.Kind)
	}
	if got, _ := jsonOut(br0.Flags); got != `["up","broadcast","multicast","lower_up"]` {
		t.Errorf("flags = %s (bit order, LOWER_UP included)", got)
	}
	if res.links[0].MAC == nil || *res.links[0].MAC != "52:54:00:12:34:56" {
		t.Errorf("link/ether mac = %v", res.links[0].MAC)
	}
	// A stream with no record at all is not an answer.
	if _, err := parseIPText("complete garbage\n"); err == nil {
		t.Error("garbage must not be an answer")
	}
}

func TestParseIfconfigDialects(t *testing.T) {
	netTools := `eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.1.10  netmask 255.255.255.0  broadcast 192.168.1.255
        inet6 fe80::5054:ff:fe12:3456/64  scope link  flags 0x02
        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)
        RX packets 1494  RX bytes 123456 (123.4 KiB)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loopback  txqueuelen 1000  (Local Loopback)
`
	busybox := `eth0      Link encap:Ethernet  HWaddr 00:0C:29:AB:CD:EF
          inet addr:192.168.1.10  Bcast:192.168.1.255  Mask:255.255.255.0
          inet6 addr: fe80::1/64 Scope:Link
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
          RX packets:0 errors:0 dropped:0 overruns:0 frame:0
tun0      Link encap:Point-to-Point Tunnel
          inet addr:10.8.0.2  P-t-P:10.8.0.1  Mask:255.255.255.255
          POINTOPOINT NOARP UP RUNNING  MTU:1420  Metric:1
`

	t.Run("net-tools", func(t *testing.T) {
		res, err := parseIfconfig(netTools)
		if err != nil {
			t.Fatalf("parseIfconfig: %v", err)
		}
		if len(res.links) != 2 || len(res.addrs) != 4 {
			t.Fatalf("links=%d addrs=%d, want 2/4", len(res.links), len(res.addrs))
		}
		eth0 := res.links[0]
		if eth0.MTU == nil || *eth0.MTU != 1500 || eth0.Kind == nil || *eth0.Kind != "ether" {
			t.Errorf("eth0 = %+v, want mtu 1500 kind ether", eth0)
		}
		if eth0.MAC == nil || *eth0.MAC != "52:54:00:12:34:56" {
			t.Errorf("hardware-line mac = %v", eth0.MAC)
		}
		v4 := res.addrs[0]
		if v4.Address != "192.168.1.10" || v4.Prefixlen == nil || *v4.Prefixlen != 24 ||
			v4.Scope != nil {
			t.Errorf("net-tools inet = %+v (prefix from netmask, no scope column)", v4)
		}
		ll6 := res.addrs[1]
		if ll6.FlagsRaw == nil || *ll6.FlagsRaw != "0x02" {
			t.Errorf("flags hex leftover = %v (the inet6 record's)", ll6.FlagsRaw)
		}
		if ll6.Scope == nil || *ll6.Scope != "link" {
			t.Errorf("scope keyword = %v, want link", ll6.Scope)
		}
		// scopeid 0x10 is the same RT_SCOPE byte if_inet6 prints.
		loop6 := res.addrs[3]
		if loop6.Address != "::1" || loop6.Prefixlen == nil || *loop6.Prefixlen != 128 ||
			loop6.Scope == nil || *loop6.Scope != "host" {
			t.Errorf("net-tools inet6 loopback = %+v", loop6)
		}
		if res.links[1].Kind == nil || *res.links[1].Kind != "loopback" {
			t.Errorf("loopback kind = %v", res.links[1].Kind)
		}
	})

	t.Run("busybox", func(t *testing.T) {
		res, err := parseIfconfig(busybox)
		if err != nil {
			t.Fatalf("parseIfconfig: %v", err)
		}
		if len(res.links) != 2 || len(res.addrs) != 3 {
			t.Fatalf("links=%d addrs=%d, want 2/3", len(res.links), len(res.addrs))
		}
		eth0 := res.links[0]
		if eth0.MAC == nil || *eth0.MAC != "00:0c:29:ab:cd:ef" {
			t.Errorf("HWaddr = %v, want lowercased", eth0.MAC)
		}
		if eth0.Kind == nil || *eth0.Kind != "ether" {
			t.Errorf("encap kind = %v", eth0.Kind)
		}
		if got, _ := jsonOut(eth0.Flags); got != `["up","broadcast","running","multicast"]` {
			t.Errorf("flag line = %s", got)
		}
		if eth0.MTU == nil || *eth0.MTU != 1500 {
			t.Errorf("MTU: token = %v", eth0.MTU)
		}
		v4 := res.addrs[0]
		if v4.Address != "192.168.1.10" || v4.Prefixlen == nil || *v4.Prefixlen != 24 ||
			v4.Dev == nil || *v4.Dev != "eth0" {
			t.Errorf("busybox inet = %+v (addr:/Mask: spellings)", v4)
		}
		v6 := res.addrs[1]
		if v6.Address != "fe80::1" || *v6.Prefixlen != 64 ||
			v6.Scope == nil || *v6.Scope != "link" {
			t.Errorf("busybox inet6 = %+v (Scope:Link)", v6)
		}
		tun := res.links[1]
		// A Point-to-Point encap covers tun, ppp and tunnels alike: "unknown"
		// is the honest kind (§6.16), never one of them picked at random.
		if tun.Kind == nil || *tun.Kind != "unknown" {
			t.Errorf("P-t-P encap kind = %v, want unknown", tun.Kind)
		}
		if got, _ := jsonOut(tun.Flags); got != `["up","pointopoint","running","noarp"]` {
			t.Errorf("busybox flag line = %s", got)
		}
		if tun.MTU == nil || *tun.MTU != 1420 {
			t.Errorf("tun MTU = %v", tun.MTU)
		}
	})

	if _, err := parseIfconfig("nothing here\n"); err == nil {
		t.Error("garbage must not be an answer")
	}
}

func TestParseIPRouteText(t *testing.T) {
	cases := []struct {
		line   string
		family string
		dest   string
		prefix int
		typ    string
		table  string
		gw     string
	}{
		{"default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100",
			familyInet, "0.0.0.0", 0, "unicast", "main", "192.168.1.1"},
		{"default via fe80::1 dev eth0 proto ra metric 1024 pref medium",
			familyInet6, "::", 0, "unicast", "main", "fe80::1"},
		// A bare default has no family in the text; the gateway's colon says.
		{"unreachable default metric 427600672 pref medium",
			familyInet6, "::", 0, "unreachable", "main", ""},
		{"default dev ppp0 proto ppp",
			familyInet, "0.0.0.0", 0, "unicast", "main", ""},
		{"blackhole 192.0.2.0/24",
			familyInet, "192.0.2.0", 24, "blackhole", "main", ""},
		{"local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1",
			familyInet, "127.0.0.1", 32, "local", "local", ""},
		{"192.168.1.0/24 dev eth0 proto kernel scope link",
			familyInet, "192.168.1.0", 24, "unicast", "main", ""},
		{"10.1.2.3 dev ppp0",
			familyInet, "10.1.2.3", 32, "unicast", "main", ""},
		{"2001:db8::/64 dev eth0 proto ra metric 256 pref medium",
			familyInet6, "2001:db8::", 64, "unicast", "main", ""},
		{"fe80::1 dev eth0",
			familyInet6, "fe80::1", 128, "unicast", "main", ""},
	}
	for _, tc := range cases {
		routes, malformed, err := parseIPRouteText(tc.line)
		if err != nil || malformed != 0 || len(routes) != 1 {
			t.Errorf("%q: routes=%d malformed=%d err=%v", tc.line, len(routes), malformed, err)
			continue
		}
		r := routes[0]
		if r.Family != tc.family || r.Destination != tc.dest || r.Prefixlen != tc.prefix {
			t.Errorf("%q: %s %s/%d, want %s %s/%d",
				tc.line, r.Family, r.Destination, r.Prefixlen, tc.family, tc.dest, tc.prefix)
		}
		if deref(r.Type) != tc.typ || r.Table != tc.table {
			t.Errorf("%q: type=%q table=%q, want %q/%q", tc.line, deref(r.Type), r.Table, tc.typ, tc.table)
		}
		if tc.gw == "" {
			if r.Gateway != nil {
				t.Errorf("%q: gateway = %v, want null", tc.line, *r.Gateway)
			}
		} else if r.Gateway == nil || *r.Gateway != tc.gw {
			t.Errorf("%q: gateway = %v, want %s", tc.line, r.Gateway, tc.gw)
		}
		if r.Source != srcExec {
			t.Errorf("%q: source = %q, want exec", tc.line, r.Source)
		}
	}
	// iproute2 prints `metric` only when it is set: a missing one is null,
	// never a zero we would have to defend.
	routes, _, _ := parseIPRouteText("10.0.0.0/8 dev eth0 proto kernel scope link")
	if routes[0].Metric != nil {
		t.Errorf("missing metric = %d, want null", *routes[0].Metric)
	}
	if _, _, err := parseIPRouteText("complete garbage\n"); err == nil {
		t.Error("garbage must not be an answer")
	}
}

func TestParseIPRouteJSON(t *testing.T) {
	out := `[
 {"dst":"default","gateway":"fe80::1","dev":"eth0","pref":"medium","metric":1024},
 {"dst":"10.0.0.0/8","dev":"eth0"},
 {"dst":"192.0.2.0/24","type":"blackhole"},
 {"dst":"::1/128","dev":"lo","table":"local","type":"local","metric":256},
 {"dst":"default","via":"192.168.1.1","dev":"eth0"}
 ]`
	routes, malformed, err := parseIPRouteJSON(out)
	if err != nil || malformed != 0 || len(routes) != 5 {
		t.Fatalf("routes=%d malformed=%d err=%v", len(routes), malformed, err)
	}
	if routes[0].Family != familyInet6 || routes[0].Destination != "::" {
		t.Errorf("v6 default = %s %s, want inet6 :: (pref evidence)", routes[0].Family, routes[0].Destination)
	}
	if routes[1].Type == nil || *routes[1].Type != "unicast" {
		t.Errorf("absent type = %v, want unicast: iproute2 prints the key only for other types", routes[1].Type)
	}
	if routes[1].Table != "main" {
		t.Errorf("absent table = %q, want main", routes[1].Table)
	}
	if routes[1].Metric != nil {
		t.Errorf("absent metric = %d, want null", *routes[1].Metric)
	}
	if routes[2].Type == nil || *routes[2].Type != "blackhole" {
		t.Errorf("blackhole type = %v", routes[2].Type)
	}
	if routes[3].Table != "local" || routes[3].Family != familyInet6 || routes[3].Prefixlen != 128 {
		t.Errorf("local route = %+v", routes[3])
	}
	if routes[4].Gateway == nil || *routes[4].Gateway != "192.168.1.1" {
		t.Errorf("`via` key = %v, want 192.168.1.1 (older iproute2 spelling)", routes[4].Gateway)
	}
	if routes[4].Family != familyInet {
		t.Errorf("v4 default = %s, want inet", routes[4].Family)
	}
	for _, bad := range []string{"[]", "ip: unrecognized option: -j", "{nope}"} {
		if _, _, err := parseIPRouteJSON(bad); err == nil {
			t.Errorf("parseIPRouteJSON(%q) accepted an answer it cannot read", bad)
		}
	}
}

func TestParseRouteN(t *testing.T) {
	out := `Kernel IP routing table
Destination     Gateway         Genmask         Flags Metric Ref    Use Iface
0.0.0.0         192.168.1.1     0.0.0.0         UG    0      0        0 eth0
192.168.1.0     0.0.0.0         255.255.255.0   U     0      0        0 eth0
127.0.0.1       0.0.0.0         255.255.255.255 UH    0      0        0 lo
nonsense
`
	routes, malformed, err := parseRouteN(out)
	if err != nil {
		t.Fatalf("parseRouteN: %v", err)
	}
	if len(routes) != 3 || malformed != 1 {
		t.Fatalf("routes=%d malformed=%d, want 3/1", len(routes), malformed)
	}
	def := routes[0]
	if def.Destination != "0.0.0.0" || def.Prefixlen != 0 ||
		def.Gateway == nil || *def.Gateway != "192.168.1.1" {
		t.Errorf("default = %+v", def)
	}
	if got, _ := jsonOut(def.Flags); got != `["up","gateway"]` || deref(def.FlagsRaw) != "UG" {
		t.Errorf("flags = %s raw %q, want [up gateway]/UG (the letters this source prints)", got, deref(def.FlagsRaw))
	}
	if def.Type != nil {
		t.Errorf("route -n has no type column: type = %q must be null", deref(def.Type))
	}
	if routes[1].Prefixlen != 24 || routes[1].Gateway != nil {
		t.Errorf("connected = /%d via %v, want /24 and no gateway", routes[1].Prefixlen, routes[1].Gateway)
	}
	host := routes[2]
	if host.Prefixlen != 32 {
		t.Errorf("UH route = /%d, want /32", host.Prefixlen)
	}
	if got, _ := jsonOut(host.Flags); got != `["up","host"]` {
		t.Errorf("UH flags = %s", got)
	}
	if _, _, err := parseRouteN("no table here\n"); err == nil {
		t.Error("a dump with no header and no rows must not be an answer")
	}
}

// jsonOut marshals for assertions without repeating the boilerplate.
func jsonOut(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// TestIfconfigBSDSpellings covers the two things a BSD/macOS ifconfig prints
// that §6.16's two Linux dialects do not: a zoned IPv6 literal (`fe80::1%lo0`)
// and a hex netmask (`netmask 0xff000000`). Neither is part of the spec's
// dialects, but the probe runs on the developer's machine (§9, that is what
// engine/kernel_darwin.go exists for), and dropping the records would leave a
// hole the sources[] detail could only count, not explain.
func TestIfconfigBSDSpellings(t *testing.T) {
	out := `lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	options=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>
	inet 127.0.0.1 netmask 0xff000000
	inet6 ::1 prefixlen 128
	inet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
	nd6 options=201<PERFORMNUD,DAD>
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 3c:22:fb:aa:bb:cc
	inet 192.168.1.13 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 fe80::52:4e9a:4d9a:666e%en0 prefixlen 64 secured scopeid 0xe
`
	res, err := parseIfconfig(out)
	if err != nil {
		t.Fatalf("parseIfconfig: %v", err)
	}
	if res.malformed != 0 {
		t.Errorf("malformed = %d, want 0: a zoned literal must parse, not be dropped", res.malformed)
	}
	if len(res.links) != 2 || len(res.addrs) != 5 {
		t.Fatalf("links=%d addrs=%d, want 2/5", len(res.links), len(res.addrs))
	}

	byAddr := map[string]address{}
	for _, a := range res.addrs {
		byAddr[a.Address] = a
	}
	loop, ok := byAddr["127.0.0.1"]
	if !ok || loop.Prefixlen == nil || *loop.Prefixlen != 8 {
		t.Errorf("hex netmask 0xff000000 = %+v, want a /8", loop)
	}
	lan, ok := byAddr["192.168.1.13"]
	if !ok || lan.Prefixlen == nil || *lan.Prefixlen != 24 || lan.Dev == nil || *lan.Dev != "en0" {
		t.Errorf("hex netmask 0xffffff00 = %+v, want a /24 on en0", lan)
	}
	zone, ok := byAddr["fe80::1"]
	if !ok {
		t.Fatalf("zoned literal dropped: %v", keysOf(byAddr))
	}
	if zone.Prefixlen == nil || *zone.Prefixlen != 64 || zone.Dev == nil || *zone.Dev != "lo0" {
		t.Errorf("zoned link-local = %+v", zone)
	}
	// A bare `scopeid 0x1` is an interface index on BSD, not an RT_SCOPE:
	// publishing "host" for it would be a confident wrong value (§1.3).
	if zone.Scope != nil {
		t.Errorf("scope = %q, want null: the source printed no scope word", *zone.Scope)
	}
	if _, dup := byAddr["fe80::1%lo0"]; dup {
		t.Error("the zone id leaked into the published address")
	}

	// The hardware line BSD prints has no txqueuelen keyword.
	en0 := res.links[1]
	if en0.MAC == nil || *en0.MAC != "3c:22:fb:aa:bb:cc" {
		t.Errorf("BSD ether line mac = %v", en0.MAC)
	}
	if en0.Kind == nil || *en0.Kind != "ether" {
		t.Errorf("BSD ether line kind = %v, want ether", en0.Kind)
	}
	// `options=…` is one token and must not be read as a type line.
	if _, has := byAddr["::1"]; !has {
		t.Error("::1 missing from the BSD dialect")
	}
}

func keysOf(m map[string]address) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
