package ip

import (
	"encoding/hex"
	"fmt"
	"math/bits"
	"net"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// readIfInet6 is tier 1 of the IPv6 addresses (SPECS.md §6.16). The file
// carries the address, the interface number, the prefix, the kernel scope and
// the IFA_F_* flags — and its absence is an answer ("no IPv6 on this kernel"),
// never a gap: §6.13's line between `unknown` and `not_found`.
func (r *run) readIfInet6() {
	const p = "net/if_inet6"
	b, truncated, err := r.ctx.Root.ReadFileLimited("/proc/net/if_inet6", maxIfInet6Bytes)
	if err != nil {
		out := outcomeOf(err)
		r.addSource(srcProc, p, out, nil, detailOf(err))
		if out == outcomeAbsent {
			r.procV6Absent = true
			return
		}
		// A refusal is permission_denied, anything else is incomplete_data;
		// both are gaps because the fact is then owned by no source.
		code := engine.CodeIncomplete
		if out == outcomeDenied {
			code = engine.CodePermission
		}
		r.gaps = append(r.gaps, gap{code: code, msg: fmt.Sprintf(
			"%s could not be read (%s): the IPv6 addresses it owns are missing", p, out)})
		return
	}
	if truncated {
		r.addBudgetSource(srcProc, p, fmt.Sprintf(
			"larger than the probe's %d-byte read budget: /proc/net/if_inet6 was not parsed",
			maxIfInet6Bytes))
		return
	}

	content := string(b)
	parsed := parseIfInet6(content)
	if content != "" && parsed.parsed == 0 {
		r.addUnparsableSource(srcProc, p, fmt.Sprintf(
			"%d line(s), none of them an if_inet6 record", parsed.malformed))
		return
	}

	dropped := r.appendAddrs(parsed.addrs, p)
	value := strconv.Itoa(len(parsed.addrs))
	var detail *string
	switch {
	case dropped > 0:
		detail = strptr(fmt.Sprintf("%d address(es) over the probe's %d-address budget were not published",
			dropped, maxAddresses))
	case parsed.malformed > 0:
		detail = strptr(fmt.Sprintf("%d malformed line(s) not published", parsed.malformed))
	}
	r.addSource(srcProc, p, outcomeRead, &value, detail)
	r.procV6Read = true
	r.ipv6Source = srcProc
	for _, s := range parsed.unknownScopes {
		r.addNote(s)
	}
}

// readProcRoutes is tier 1 of the routes, both families (SPECS.md §6.16).
// Both files dump the main table only (ID 254): policy routing, the `local`
// table and `ip rule` are invisible here, and that limit of the source is
// published as tables_visible rather than turned into a partial.
func (r *run) readProcRoutes() {
	// IPv4: Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
	const v4 = "net/route"
	b, truncated, err := r.ctx.Root.ReadFileLimited("/proc/net/route", maxRouteBytes)
	switch {
	case err != nil:
		// Absence gets no per-file gap: collectFactGaps owns "IPv4 routes
		// could not be read", which must fire only when no tier answered.
		// A refusal, on the other hand, is permission_denied and it is
		// reported whether or not a lower tier recovers (§6.16).
		r.addErrSource(srcProc, v4, err)
	case truncated:
		r.addBudgetSource(srcProc, v4, fmt.Sprintf(
			"larger than the probe's %d-byte read budget: /proc/net/route was not parsed",
			maxRouteBytes))
	default:
		content := string(b)
		res := parseProcRoutes(content)
		if content != "" && res.parsed == 0 && !res.headerSeen {
			r.addUnparsableSource(srcProc, v4, fmt.Sprintf(
				"%d line(s), none of them a route row", res.malformed))
			break
		}
		value := strconv.Itoa(len(res.routes))
		var detail *string
		if res.malformed > 0 {
			detail = strptr(fmt.Sprintf("%d malformed row(s) not published", res.malformed))
		}
		r.addSource(srcProc, v4, outcomeRead, &value, detail)
		r.procRouteOK = true
		r.appendRoutes(res.routes, v4)
	}

	// IPv6: dest dest_plen src src_plen gateway metric refcnt use flags iface
	const v6 = "net/ipv6_route"
	b6, truncated6, err6 := r.ctx.Root.ReadFileLimited("/proc/net/ipv6_route", maxRouteBytes)
	switch {
	case err6 != nil:
		r.addErrSource(srcProc, v6, err6)
	case truncated6:
		r.addBudgetSource(srcProc, v6, fmt.Sprintf(
			"larger than the probe's %d-byte read budget: /proc/net/ipv6_route was not parsed",
			maxRouteBytes))
	default:
		content := string(b6)
		res := parseIPv6Routes(content)
		if content != "" && res.parsed == 0 {
			r.addUnparsableSource(srcProc, v6, fmt.Sprintf(
				"%d line(s), none of them an ipv6_route row", res.malformed))
			break
		}
		value := strconv.Itoa(len(res.routes))
		var detail *string
		if res.malformed > 0 {
			detail = strptr(fmt.Sprintf("%d malformed row(s) not published", res.malformed))
		}
		r.addSource(srcProc, v6, outcomeRead, &value, detail)
		r.procV6RouteOK = true
		r.appendRoutes(res.routes, v6)
	}
}

// readFibTrie is tier 1 of "IPv4 address without dev" (SPECS.md §6.16). It is
// consulted only when no tier could attribute an IPv4 address, because its
// entries are the same addresses with the attribution missing — two entries
// for one address would be a duplicate, not a cross-check.
func (r *run) readFibTrie() {
	const p = "net/fib_trie"
	b, truncated, err := r.ctx.Root.ReadFileLimited("/proc/net/fib_trie", maxFibTrieBytes)
	if err != nil {
		out := outcomeOf(err)
		r.addSource(srcProc, p, out, nil, detailOf(err))
		switch out {
		case outcomeAbsent:
			// No per-file gap: "IPv4 addresses could not be read" in
			// collectFactGaps is the fact this file failed to answer.
		case outcomeDenied:
			r.gaps = append(r.gaps, gap{code: engine.CodePermission, msg: fmt.Sprintf(
				"%s was refused (denied): the IPv4 addresses it lists are missing", p)})
		default:
			r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete, msg: fmt.Sprintf(
				"%s could not be read (%s): the IPv4 addresses it lists are missing", p, out)})
		}
		return
	}
	if truncated {
		// Refuse to parse a fragment: a partial trie would yield a plausible
		// but wrong address list, and §1.3 prefers a hole to a wrong positive.
		r.addBudgetSource(srcProc, p, fmt.Sprintf(
			"larger than the probe's %d-byte read budget: /proc/net/fib_trie was not parsed",
			maxFibTrieBytes))
		return
	}

	content := string(b)
	res := parseFibTrie(content)
	if content != "" && res.aliases == 0 {
		r.addUnparsableSource(srcProc, p, fmt.Sprintf(
			"no leaf alias in %d line(s): this is not a fib_trie dump", countLines(content)))
		return
	}

	value := strconv.Itoa(len(res.locals))
	var detail *string
	if len(res.locals) == 0 {
		detail = strptr("no /32 host LOCAL leaf: the FIB lists no local IPv4 address")
	} else {
		detail = strptr("each address carries its /32 local route: interface and prefix are not in this file")
	}
	r.addSource(srcProc, p, outcomeRead, &value, detail)
	r.ipv4Source = srcProc
	local := make([]address, 0, len(res.locals))
	for _, s := range res.locals {
		local = append(local, address{
			// dev and prefixlen stay null on purpose: fib_trie names neither.
			// It shows each address as a /32 *local route*, which is a
			// statement about the forwarding plane, not about the interface's
			// prefix — publishing 32 would claim a subnet the kernel never
			// configured (§6.16).
			Dev:     nil,
			Family:  familyInet,
			Address: s,
			Class:   classify(s, familyInet),
			Flags:   nil, // no flag column: null means "cannot express", not "none"
			Source:  srcProc,
		})
	}
	r.appendAddrs(local, p)
}

// ---- parsers ---------------------------------------------------------------

type ifInet6Parse struct {
	addrs         []address
	parsed        int
	malformed     int
	unknownScopes []string
}

// parseIfInet6 parses /proc/net/if_inet6, whose kernel format is
// "%pi6 %02x %02x %02x %02x %8s": address, interface number, prefix length,
// scope, flags, device — all in hexadecimal except the name.
//
// The scope byte is ipv6_addr_scope() = the address type masked with 0x00f0
// (include/net/ipv6.h), so it is not the RT_SCOPE word `ip addr` prints, but
// it maps onto the same four names: 0x00 global, 0x10 IFA_HOST (the loopback
// bit), 0x20 IFA_LINK, 0x40 IFA_SITE. 0x80 is IPV6_ADDR_COMPATv4, a *type* bit
// that lands in the same byte for the deprecated ::a.b.c.d addresses; the
// kernel's own scope for them is global, which is what is published. Anything
// else is published as a null scope plus a note carrying the raw value — an
// unmapped kernel value is evidence, not something to average into a name.
func parseIfInet6(content string) ifInet6Parse {
	out := ifInet6Parse{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 6 {
			out.malformed++
			continue
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil || len(raw) != net.IPv6len {
			out.malformed++
			continue
		}
		ifindex, err := strconv.ParseUint(fields[1], 16, 32)
		if err != nil || ifindex == 0 {
			out.malformed++
			continue
		}
		prefix, err := strconv.ParseUint(fields[2], 16, 8)
		if err != nil || prefix > 128 {
			out.malformed++
			continue
		}
		scopeByte, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			out.malformed++
			continue
		}
		flagBits, err := strconv.ParseUint(fields[4], 16, 8)
		if err != nil {
			out.malformed++
			continue
		}
		if fields[5] == "" {
			out.malformed++
			continue
		}

		addr := net.IP(raw).String()
		p := int(prefix)
		idx := int(ifindex)
		a := address{
			Family:    familyInet6,
			Address:   addr,
			Prefixlen: &p,
			Class:     classify(addr, familyInet6),
			Flags:     decodeIFA(uint(flagBits), familyInet6),
			FlagsRaw:  strptr("0x" + fields[4]),
			Source:    srcProc,
			ifIndex:   &idx,
		}
		if scope, ok := scopeName(uint(scopeByte)); ok {
			a.Scope = strptr(scope)
		} else {
			out.unknownScopes = append(out.unknownScopes, fmt.Sprintf(
				"if_inet6 scope 0x%02x on %s is not a value this collector maps: scope left null",
				scopeByte, fields[5]))
		}
		out.addrs = append(out.addrs, a)
		out.parsed++
	}
	return out
}

// scopeName maps the if_inet6 scope byte onto §6.16's scope vocabulary.
func scopeName(b uint) (string, bool) {
	switch b {
	case 0x00:
		return "global", true
	case 0x10: // IFA_HOST: IPV6_ADDR_LOOPBACK
		return "host", true
	case 0x20: // IFA_LINK: IPV6_ADDR_LINKLOCAL
		return "link", true
	case 0x40: // IFA_SITE: IPV6_ADDR_SITELOCAL
		return "site", true
	case 0x80: // IPV6_ADDR_COMPATv4: a type bit in the scope byte, scope global
		return "global", true
	default:
		return "", false
	}
}

// The IFA_F_* flags a single if_inet6 byte can carry, in ascending bit order —
// the order the published array uses. The higher bits iproute2 prints
// (noprefixroute, mngtmpaddr, stable-privacy) never reach this file: the
// kernel casts the flag word to u8 when it prints it.
var ifaBits = []struct {
	bit  uint
	name string
}{
	{0x01, "temporary"}, // IFA_F_TEMPORARY == IFA_F_SECONDARY
	{0x02, "nodad"},
	{0x04, "optimistic"},
	{0x08, "dadfailed"},
	{0x10, "homeaddress"},
	{0x20, "deprecated"},
	{0x40, "tentative"},
	{0x80, "permanent"},
}

// decodeIFA renders the known address-flag bits as names, in bit order, in the
// vocabulary the record's family uses: IFA_F_TEMPORARY and IFA_F_SECONDARY are
// one bit (0x01), and iproute2 prints "temporary" for inet6 and "secondary"
// for inet — the source's own word is the one published, never the other
// family's. Always non-nil: it is a lookup, and "looked, none" is [] (§6.16).
func decodeIFA(bits uint, family string) []string {
	out := []string{}
	for _, b := range ifaBits {
		name := b.name
		if b.bit == 0x01 && family == familyInet {
			name = "secondary"
		}
		if bits&b.bit != 0 {
			out = append(out, name)
		}
	}
	return out
}

type routeParse struct {
	routes     []route
	parsed     int
	malformed  int
	headerSeen bool
}

// parseProcRoutes parses /proc/net/route. Destination, gateway and mask are
// 32-bit hex in *host (little-endian) byte order: the string is printed with
// %08X of the value as the kernel holds it, so the first byte of the string is
// the first octet of the address. Getting this backwards yields a plausible
// wrong answer — 0000FFFF is 255.255.0.0, never 0.0.255.255 (§6.16).
func parseProcRoutes(content string) routeParse {
	out := routeParse{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if fields[0] == "Iface" {
			out.headerSeen = true
			continue
		}
		if len(fields) < 11 {
			out.malformed++
			continue
		}
		dest, ok := leIPv4(fields[1])
		if !ok {
			out.malformed++
			continue
		}
		gateway, ok := leIPv4(fields[2])
		if !ok {
			out.malformed++
			continue
		}
		mask, ok := leIPv4(fields[7])
		if !ok {
			out.malformed++
			continue
		}
		flagBits, err := parseHexUint(fields[3])
		if err != nil {
			out.malformed++
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil || metric < 0 {
			out.malformed++
			continue
		}

		r := route{
			Family:      familyInet,
			Table:       "main", // the only table this file dumps (§6.16)
			Destination: dest.String(),
			Prefixlen:   onesCount4(mask),
			Metric:      intPtr(metric),
			Flags:       decodeRTF(flagBits),
			FlagsRaw:    strptr("0x" + fields[3]),
			// /proc/net/route has no route-type column: null, not "unicast"
			// — the source cannot express it (§6.16).
			Type:   nil,
			Source: srcProc,
		}
		if fields[0] != "" {
			dev := fields[0]
			r.Dev = &dev
		}
		if gw := gateway.String(); gw != net.IPv4zero.String() {
			r.Gateway = &gw
		}
		out.routes = append(out.routes, r)
		out.parsed++
	}
	return out
}

// parseIPv6Routes parses /proc/net/ipv6_route, whose columns are
// dest dest_plen src src_plen gateway metric refcnt use flags iface, every
// field hexadecimal and the device name space-padded (%8s). The route's own
// source address (the src/src_plen columns) is deliberately not published:
// §6.16 collects routes, and a source-specific route is a different fact.
func parseIPv6Routes(content string) routeParse {
	out := routeParse{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 10 {
			out.malformed++
			continue
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil || len(raw) != net.IPv6len {
			out.malformed++
			continue
		}
		prefix, err := strconv.ParseUint(fields[1], 16, 8)
		if err != nil || prefix > 128 {
			out.malformed++
			continue
		}
		gwRaw, err := hex.DecodeString(fields[4])
		if err != nil || len(gwRaw) != net.IPv6len {
			out.malformed++
			continue
		}
		metric, err := strconv.ParseUint(fields[5], 16, 32)
		if err != nil {
			out.malformed++
			continue
		}
		flagBits, err := parseHexUint(fields[8])
		if err != nil {
			out.malformed++
			continue
		}

		r := route{
			Family:      familyInet6,
			Table:       "main", // the only table this file dumps (§6.16)
			Destination: net.IP(raw).String(),
			Prefixlen:   int(prefix),
			Metric:      intPtr(int(metric)),
			Flags:       decodeRTF(flagBits),
			FlagsRaw:    strptr("0x" + fields[8]),
			Type:        nil, // the source has no route-type column (§6.16)
			Source:      srcProc,
		}
		if fields[9] != "" {
			r.Dev = &fields[9]
		}
		if gw := net.IP(gwRaw).String(); gw != net.IPv6zero.String() {
			r.Gateway = &gw
		}
		out.routes = append(out.routes, r)
		out.parsed++
	}
	return out
}

type fibTrieParse struct {
	locals  []string
	aliases int
}

// parseFibTrie extracts the addresses of *this host* from /proc/net/fib_trie.
// The dump is a binary trie per table ("Main:", "Local:", "Id N:"); a leaf is
//
//	|-- 192.168.1.10
//	          /32 host LOCAL
//
// and only that shape is an address: the /32 + host + LOCAL triple is exactly
// what the kernel's local route for a configured address looks like. The /8
// entry 127.0.0.0 carries the same "host LOCAL" marker (it is the loopback
// *network*, installed as `local 127.0.0.0/8`), and every network and
// broadcast leaf is `link UNICAST` or `link BROADCAST` — publishing any of
// those as an interface address would be a confident wrong value (§1.3).
// The same leaves appear under both "Main:" and "Local:", so they are
// deduplicated here.
func parseFibTrie(content string) fibTrieParse {
	out := fibTrieParse{}
	seen := map[string]bool{}
	pending := ""
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "|-- "):
			pending = strings.TrimSpace(strings.TrimPrefix(t, "|-- "))
		case strings.HasPrefix(t, "/"):
			out.aliases++
			fields := strings.Fields(t)
			if len(fields) == 3 && fields[0] == "/32" &&
				fields[1] == "host" && fields[2] == "LOCAL" &&
				isIPv4Literal(pending) && !seen[pending] {
				seen[pending] = true
				out.locals = append(out.locals, pending)
			}
		default:
			// Section headers, `+--` nodes and stats reset the leaf: an alias
			// line always follows its leaf directly.
			pending = ""
		}
	}
	return out
}

// leIPv4 decodes an 8-hex-digit host-order IPv4 word. The first pair of the
// string is the first octet of the address (§6.16's byte-order trap).
func leIPv4(s string) (net.IP, bool) {
	if len(s) != 8 {
		return nil, false
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return nil, false
	}
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)), true
}

// onesCount4 counts the set bits of a 4-byte mask: the prefix length of a
// contiguous mask, and never a lie about a non-contiguous one. It accepts both
// net.IP and net.IPMask (they are []byte) and, like prefixLen, reads a
// 16-byte mask through its last four bytes (§6.16's mask normalisation).
func onesCount4(mask []byte) int {
	v := mask
	if len(v) == net.IPv6len {
		v = v[net.IPv6len-net.IPv4len:]
	}
	if len(v) != net.IPv4len {
		return 0
	}
	n := 0
	for _, b := range v {
		n += bits.OnesCount8(b)
	}
	return n
}

// The RTF_* bits a route flag word can carry, in ascending bit order (§6.16's
// example, ["up","gateway"] for 0x0003, is exactly this order). A bit outside
// the table survives in flags_raw.
var rtfBits = []struct {
	bit  uint64
	name string
}{
	{0x0001, "up"},
	{0x0002, "gateway"},
	{0x0004, "host"},
	{0x0008, "reinstate"},
	{0x0010, "dynamic"},
	{0x0020, "modified"},
	{0x0040, "mtu"},
	{0x0080, "window"},
	{0x0100, "irtt"},
	{0x0200, "reject"},
	{0x0800, "static"},
	{0x1000, "xresolve"},
	{0x2000, "noforward"},
	{0x4000, "throw"},
	{0x8000, "nopmtudisc"},
	{0x00010000, "default"},
	{0x00040000, "addrconf"},
	{0x00080000, "prefix_rt"},
	{0x00100000, "anycast"},
	{0x00200000, "nonexthop"},
	{0x01000000, "cache"},
	{0x02000000, "flow"},
	{0x04000000, "policy"},
	{0x40000000, "pcpu"},
	{0x80000000, "local"},
}

// decodeRTF renders the known route-flag bits as names, in bit order.
func decodeRTF(bits uint64) []string {
	out := []string{}
	for _, b := range rtfBits {
		if bits&b.bit != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

// isIPv4Literal reports whether s is a dotted quad, so a stray leaf such as a
// hostname fragment can never be published as an address.
func isIPv4Literal(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
}

func countLines(s string) int {
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") && s != "" {
		n++
	}
	return n
}
