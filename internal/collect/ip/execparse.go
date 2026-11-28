package ip

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// execOut is one helper's parsed answer: the interfaces, addresses and routes
// its output carries. A rung of a ladder publishes it whole or is declared
// unparsable — a rung never silently keeps half a record (§6.16, §1.3).
type execOut struct {
	links  []execLink
	addrs  []address
	routes []route
	// malformed counts records the parser recognised as records but could not
	// read. It is published in the sources[] detail instead of dropped.
	malformed int
}

// execLink is one interface as an exec source describes it: everything except
// Type and the sysfs-only facts (carrier, physical, iflink), which no helper
// can express (§6.16's tier table).
type execLink struct {
	Name      string
	Index     *int
	MTU       *int
	Operstate *string
	MAC       *string
	Kind      *string
	Master    *string
	Flags     []string
	FlagsRaw  *string
}

// summary renders the sources[] detail for a successful rung.
func (o execOut) summary() string {
	var parts []string
	if n := len(o.links); n > 0 {
		parts = append(parts, fmt.Sprintf("%d interface(s)", n))
	}
	if n := len(o.addrs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d address(es)", n))
	}
	if n := len(o.routes); n > 0 {
		parts = append(parts, fmt.Sprintf("%d route(s)", n))
	}
	if o.malformed > 0 {
		parts = append(parts, fmt.Sprintf("%d record(s) not understood", o.malformed))
	}
	return strings.Join(parts, ", ")
}

// ---- iproute2 JSON ---------------------------------------------------------

// ipJSONLink is one object of `ip -j addr` / `ip -j link`.
type ipJSONLink struct {
	Ifindex   int          `json:"ifindex"`
	Ifname    string       `json:"ifname"`
	Flags     []string     `json:"flags"`
	MTU       int          `json:"mtu"`
	Operstate string       `json:"operstate"`
	LinkType  string       `json:"link_type"`
	Address   string       `json:"address"`
	Master    string       `json:"master"`
	AddrInfo  []ipJSONAddr `json:"addr_info"`
}

// ipJSONAddr is one entry of addr_info. Address flags arrive as boolean keys
// rather than a flag array (iproute2 prints each IFA_F_* bit as its own key
// and only the leftover bits as `ifa_flags`), which is why this is a struct of
// known keys: an unknown key is ignored, and its bits are still visible in
// ifa_flags when iproute2 had to print them there.
type ipJSONAddr struct {
	Family      string `json:"family"`
	Local       string `json:"local"`
	Addr        string `json:"address"` // the *peer* of a pointopoint route: not published (§6.16 has no field for it)
	Prefixlen   *int   `json:"prefixlen"`
	Scope       string `json:"scope"`
	IFAFlags    string `json:"ifa_flags"`
	Dynamic     bool   `json:"dynamic"`
	Temporary   bool   `json:"temporary"`
	Secondary   bool   `json:"secondary"`
	Nodad       bool   `json:"nodad"`
	Optimistic  bool   `json:"optimistic"`
	DadFailed   bool   `json:"dadfailed"`
	HomeAddress bool   `json:"homeaddress"`
	Deprecated  bool   `json:"deprecated"`
	Tentative   bool   `json:"tentative"`
	Noprefix    bool   `json:"noprefixroute"`
	MngTmpAddr  bool   `json:"mngtmpaddr"`
	StablePriv  bool   `json:"stable-privacy"`
	IOAm6       bool   `json:"ioam6"`
}

// parseIPJSON parses both `ip -j addr` and `ip -j link`: the same objects,
// with addr_info present only in the former.
func parseIPJSON(out string) (execOut, error) {
	trimmed := strings.TrimSpace(out)
	if !strings.HasPrefix(trimmed, "[") {
		return execOut{}, errors.New("not JSON: an older iproute2 or a busybox applet that rejects -j (SPECS.md §6.16)")
	}
	var raw []ipJSONLink
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return execOut{}, fmt.Errorf("not an iproute2 JSON array: %s", errReason(err))
	}

	res := execOut{}
	for _, l := range raw {
		if l.Ifname == "" {
			res.malformed++
			continue
		}
		link := execLink{
			Name:  l.Ifname,
			Flags: iffFromNames(l.Flags),
		}
		if l.Ifindex > 0 {
			link.Index = intPtr(l.Ifindex)
		}
		if l.MTU > 0 {
			link.MTU = intPtr(l.MTU)
		}
		if s := strings.ToLower(l.Operstate); s != "" {
			link.Operstate = strptr(s)
		}
		if looksLikeMAC(l.Address) {
			mac := normalizeMAC(l.Address)
			link.MAC = &mac
		}
		if l.LinkType != "" {
			kind := kindFromToken(l.LinkType)
			link.Kind = &kind
		}
		if l.Master != "" {
			link.Master = strptr(l.Master)
		}
		res.links = append(res.links, link)

		for _, a := range l.AddrInfo {
			addr, ok := jsonAddress(a, l.Ifname)
			if !ok {
				res.malformed++
				continue
			}
			res.addrs = append(res.addrs, addr)
		}
	}
	if len(res.links) == 0 && len(res.addrs) == 0 {
		return execOut{}, errors.New("JSON parsed but carried no record")
	}
	return res, nil
}

// jsonAddress normalises one addr_info entry. The record's own family word is
// authoritative and the literal must agree with it: a disagreement is not
// published (§1.3), it is counted as a record the parser could not read.
func jsonAddress(a ipJSONAddr, dev string) (address, bool) {
	if a.Local == "" {
		return address{}, false
	}
	ip := net.ParseIP(a.Local)
	if ip == nil {
		return address{}, false
	}
	family := a.Family
	if family == "" {
		family = familyInet6
		if ip.To4() != nil && !strings.Contains(a.Local, ":") {
			family = familyInet
		}
	}
	addr, ok := canonicalAddress(a.Local, family)
	if !ok {
		return address{}, false
	}

	out := address{
		Dev:     strptr(dev),
		Family:  family,
		Address: addr,
		Class:   classify(addr, family),
		Flags:   jsonAddrFlags(a, family),
		Source:  srcExec,
	}
	if a.Prefixlen != nil {
		out.Prefixlen = a.Prefixlen
	}
	if s := strings.ToLower(a.Scope); s != "" {
		out.Scope = strptr(s)
	}
	if a.IFAFlags != "" {
		out.FlagsRaw = strptr(hexPrefixed(a.IFAFlags))
	}
	return out, true
}

// jsonAddrFlags renders the address flags of one addr_info entry: the
// low-byte IFA_F_* table in bit order, then the higher bits and iproute2's
// own `dynamic` (the absence of IFA_F_PERMANENT) in their fixed order — the
// same canonical sequence every source produces (§6.16).
func jsonAddrFlags(a ipJSONAddr, family string) []string {
	b := addrFlagBuilder{family: family}
	for _, w := range []struct {
		word string
		on   bool
	}{
		{"temporary", a.Temporary || a.Secondary},
		{"nodad", a.Nodad},
		{"optimistic", a.Optimistic},
		{"dadfailed", a.DadFailed},
		{"homeaddress", a.HomeAddress},
		{"deprecated", a.Deprecated},
		{"tentative", a.Tentative},
		{"mngtmpaddr", a.MngTmpAddr},
		{"noprefixroute", a.Noprefix},
		{"stable-privacy", a.StablePriv},
		{"ioam6", a.IOAm6},
		{"dynamic", a.Dynamic},
	} {
		if w.on {
			b.add(w.word)
		}
	}
	return b.names()
}

// ---- iproute2 text (plain `ip addr`, `ip -o …`, `ip route …`) ---------------

// parseIPText parses the text shapes of iproute2: the multi-line blocks of
// `ip addr` / `ip link`, and the one-line `-o` variants (which join a block's
// lines with a backslash — every token still carries its keyword, so the
// parser reads tokens, not lines, and needs no un-escaping).
func parseIPText(out string) (execOut, error) {
	res := execOut{}
	cur := -1 // index in res.links of the interface a plain-mode line belongs to

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)

		switch {
		// "1: lo: <…>" (link) or "2: eth0  inet …" (-o addr): a record that
		// starts with an ifindex.
		case isIndexField(fields[0]) && len(fields) >= 2:
			name := strings.TrimSuffix(fields[1], ":")
			if name == "" {
				res.malformed++
				continue
			}
			rest := fields[2:]
			switch {
			case len(rest) > 0 && strings.HasPrefix(rest[0], "<"):
				link := execLink{Name: name}
				if idx, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":")); err == nil && idx > 0 {
					link.Index = intPtr(idx)
				}
				link.Flags = iffFromNames(splitFlagWord(rest[0]))
				res.links = append(res.links, link)
				cur = len(res.links) - 1
				scanLinkTokens(&res.links[cur], rest[1:])
			case len(rest) > 0 && (rest[0] == familyInet || rest[0] == familyInet6):
				// `ip -o addr` prints no link header, but the name and number
				// on the line are enough for a placeholder when no other
				// source carries the interface set.
				cur = ensureLink(&res, name, fields[0])
				res.addAddr(&res.links[cur], rest)
			default:
				res.malformed++
			}

		// Plain-mode address line: "    inet 192.168.1.10/24 …".
		case fields[0] == familyInet || fields[0] == familyInet6:
			if cur < 0 || cur >= len(res.links) {
				res.malformed++
				continue
			}
			res.addAddr(&res.links[cur], fields)

		// Plain-mode link line: "    link/ether 52:54:… brd ff:…".
		case strings.HasPrefix(fields[0], "link/"):
			if cur < 0 || cur >= len(res.links) {
				res.malformed++
				continue
			}
			scanLinkTokens(&res.links[cur], fields)

		default:
			// Continuation leftovers (valid_lft, group, qlen…): not records.
		}
	}

	if len(res.links) == 0 && len(res.addrs) == 0 {
		return execOut{}, errors.New("no interface or address record recognised in the output")
	}
	return res, nil
}

// addAddr parses one address record whose first field is the family word.
func (o *execOut) addAddr(link *execLink, fields []string) {
	addr, ok := parseAddrRecord(fields, link.Name, srcExec)
	if !ok {
		o.malformed++
		return
	}
	o.addrs = append(o.addrs, addr)
}

// ensureLink returns the index of a placeholder interface, creating it once.
func ensureLink(o *execOut, name, indexField string) int {
	for i := range o.links {
		if o.links[i].Name == name {
			return i
		}
	}
	link := execLink{Name: name}
	if idx, err := strconv.Atoi(strings.TrimSuffix(indexField, ":")); err == nil && idx > 0 {
		link.Index = intPtr(idx)
	}
	o.links = append(o.links, link)
	return len(o.links) - 1
}

// scanLinkTokens reads the keywords one link record can carry: mtu, state,
// master and the `link/<kind> [mac]` pair (which in a plain block sits on the
// next line and in a `-o` block sits after the backslash on the same one).
func scanLinkTokens(link *execLink, fields []string) {
	for i, f := range fields {
		switch {
		case f == "mtu" && i+1 < len(fields):
			if mtu, err := strconv.Atoi(fields[i+1]); err == nil && mtu > 0 {
				link.MTU = intPtr(mtu)
			}
		case f == "state" && i+1 < len(fields):
			if s := strings.ToLower(fields[i+1]); s != "" {
				link.Operstate = strptr(s)
			}
		case f == "master" && i+1 < len(fields):
			if m := fields[i+1]; m != "" {
				link.Master = strptr(m)
			}
		case strings.HasPrefix(f, "link/"):
			kind := kindFromToken(strings.TrimPrefix(f, "link/"))
			link.Kind = &kind
			if i+1 < len(fields) && looksLikeMAC(fields[i+1]) {
				mac := normalizeMAC(fields[i+1])
				link.MAC = &mac
			}
		}
	}
}

// parseAddrRecord reads one address record from the token after its family
// word. It is shared by every source that prints iproute2- or ifconfig-shaped
// addresses, because their tails differ only in spelling: `scope link` versus
// `Scope:Link`, `netmask 255.255.255.0` versus `Mask:255.255.255.0`, and the
// trailing `valid_lft` that follows iproute2's line-continuation backslash —
// which is precisely why the dev is passed in by the caller instead of being
// read from the tokens.
func parseAddrRecord(fields []string, dev, source string) (address, bool) {
	if len(fields) < 2 {
		return address{}, false
	}
	family := fields[0]
	if family != familyInet && family != familyInet6 {
		return address{}, false
	}

	// The address: the first token that is an IP literal, with the busybox
	// `addr:X` spelling unwrapped. Masks and broadcasts are either glued to a
	// keyword (`Mask:`, `netmask`) or come after the address, so the first
	// literal is always the address.
	idx, literal := -1, ""
	for i := 1; i < len(fields); i++ {
		tok := strings.TrimSuffix(fields[i], `\`)
		if after, cut := strings.CutPrefix(tok, "addr:"); cut {
			tok = after
		}
		head, _, _ := strings.Cut(tok, "/")
		if net.ParseIP(stripZone(head)) == nil {
			continue
		}
		idx, literal = i, tok
		break
	}
	if idx < 0 {
		return address{}, false
	}
	addr, ok := canonicalAddress(literal, family)
	if !ok {
		return address{}, false
	}

	out := address{
		Dev:     strptr(dev),
		Family:  family,
		Address: addr,
		Class:   classify(addr, family),
		Source:  source,
	}
	b := addrFlagBuilder{family: family}
	hasPrefix := false
	// The prefix travels inside the address token ("192.168.1.10/24"); the
	// tail keywords below only override it when they carry one (netmask,
	// prefixlen).
	if head, pref, slashed := strings.Cut(literal, "/"); slashed && stripZone(head) != "" {
		if p, err := strconv.Atoi(pref); err == nil && p >= 0 && p <= maxPrefix(family) {
			out.Prefixlen, hasPrefix = intPtr(p), true
		}
	}

	// The tail: keywords until `valid_lft`, which iproute2 prints after its
	// line-continuation backslash, and nothing after it is interesting.
	for i := idx + 1; i < len(fields); i++ {
		f := strings.TrimSuffix(fields[i], `\`)
		next := func() string {
			if i+1 < len(fields) {
				return strings.TrimSuffix(fields[i+1], `\`)
			}
			return ""
		}
		switch {
		case f == "valid_lft" || f == "preferred_lft":
			return finishAddr(out, b, hasPrefix) // lifetimes are never published (§6.16)
		case f == "/":
			// Never happens: iproute2 puts the prefix in the address token.
		case f == "netmask":
			if m := parseNetmask(next()); m != nil && !hasPrefix {
				p := onesCount4(m)
				out.Prefixlen, hasPrefix = intPtr(p), true
				i++
			}
		case strings.HasPrefix(f, "Mask:"):
			if m := parseNetmask(strings.TrimPrefix(f, "Mask:")); m != nil && !hasPrefix {
				p := onesCount4(m)
				out.Prefixlen, hasPrefix = intPtr(p), true
			}
		case f == "prefixlen":
			if p, err := strconv.Atoi(next()); err == nil && p >= 0 && p <= 128 {
				out.Prefixlen, hasPrefix = intPtr(p), true
				i++
			}
		case f == "scope":
			if s := strings.ToLower(next()); s != "" {
				out.Scope = strptr(s)
				i++
			}
		case strings.HasPrefix(f, "Scope:"):
			out.Scope = strptr(strings.ToLower(strings.TrimPrefix(f, "Scope:")))
		case f == "scopeid":
			// Linux net-tools prints `scopeid 0x10<host>`: the *word* after
			// the hex is the scope, and it is read as the source's own
			// vocabulary. BSD and macOS ifconfig print a bare `scopeid 0xe`
			// — an interface index, not an RT_SCOPE — so without a word
			// nothing is published: interpreting that hex as a scope would be
			// a confident wrong value on exactly the hosts that print it (§1.3).
			if word, known := scopeidWord(next()); known {
				out.Scope = strptr(word)
			}
			i++
		case f == "flags":
			if raw := next(); raw != "" {
				out.FlagsRaw = strptr(hexPrefixed(raw))
				i++
			}
		case strings.HasPrefix(f, "Bcast:"):
			// Glued to its value: one token, nothing to skip.
		case f == "brd" || f == "broadcast" || f == "peer" || f == "label" || f == "metric":
			i++ // keyword plus its separate value: consumed, never published
			// (§6.16's address shape has no field for any of them)
		default:
			b.add(f) // a flag word, or noise the builder ignores
		}
	}
	return finishAddr(out, b, hasPrefix)
}

// finishAddr attaches the flag list and returns the record. The prefix stays
// null unless a keyword supplied it: an address token without a slash and a
// source without a prefix column have no prefix to publish (§1.3).
func finishAddr(out address, b addrFlagBuilder, hasPrefix bool) (address, bool) {
	_ = hasPrefix // the prefix was attached while parsing
	out.Flags = b.names()
	return out, true
}

// stripZone removes a zone identifier ("fe80::1%en0"): it names the
// interface, which the record already carries as its dev — and net.ParseIP
// refuses a zoned literal, so leaving it on would drop every link-local of an
// ifconfig dialect that prints one (BSD and macOS do).
func stripZone(s string) string {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		return s[:i]
	}
	return s
}

// maxPrefix is the largest prefix a family admits — an address record whose
// slash says otherwise is not published with it (§1.3).
func maxPrefix(family string) int {
	if family == familyInet {
		return 32
	}
	return 128
}

// canonicalAddress renders an address literal in its canonical spelling for
// the family its record claims, refusing a literal that belongs to the other
// family. For inet6 the source's own spelling is kept when the standard
// library would render it as a dotted quad (an IPv4-mapped literal), because
// the record says inet6 and the literal says so too — only the spelling of a
// v6 address is normalised, never its family.
func canonicalAddress(literal, family string) (string, bool) {
	head, _, _ := strings.Cut(literal, "/")
	head = stripZone(head)
	ip := net.ParseIP(head)
	if ip == nil {
		return "", false
	}
	literal = head
	hasColon := strings.Contains(literal, ":")
	switch family {
	case familyInet:
		if ip.To4() == nil || hasColon {
			return "", false
		}
		return ip.To4().String(), true
	case familyInet6:
		if !hasColon {
			return "", false
		}
		if rendered := ip.String(); strings.Contains(rendered, ":") {
			return rendered, true
		}
		return literal, true
	default:
		return "", false
	}
}

// scopeidWord extracts the scope word of a Linux `scopeid 0x10<host>` value,
// mapping net-tools' "universe" onto the vocabulary `ip addr` prints.
func scopeidWord(v string) (string, bool) {
	open := strings.IndexByte(v, '<')
	if open < 0 {
		return "", false // a bare hex value: an interface index, not a scope
	}
	rest := v[open+1:]
	closing := strings.IndexByte(rest, '>')
	if closing < 0 {
		return "", false
	}
	switch word := strings.ToLower(rest[:closing]); word {
	case "global", "universe", "host", "link", "site", "nowhere":
		if word == "universe" {
			return "global", true // RT_SCOPE_UNIVERSE is printed as global
		}
		return word, true
	default:
		return "", false
	}
}

// parseNetmask reads a netmask in the two spellings ifconfig uses: the dotted
// quad Linux net-tools prints (`netmask 255.255.255.0`) and the 0x hex word
// BSD and macOS print (`netmask 0xff000000`). The hex word is big-endian —
// unlike /proc/net/route's columns, which are host-order — because it is a
// spelling of the dotted value, not a kernel struct dump (§6.16).
func parseNetmask(s string) net.IPMask {
	if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
		return net.IPMask(ip.To4())
	}
	v, err := parseHexUint(s)
	if err != nil || v == 0 && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "0x") {
		return nil
	}
	return net.IPMask{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// ---- ifconfig --------------------------------------------------------------

// parseIfconfig parses both dialects §6.16 names: net-tools
// (`eth0: flags=4163<UP,BROADCAST>  mtu 1500`) and busybox / old net-tools
// (`eth0  Link encap:Ethernet  HWaddr 00:…`, with the flags on their own
// line). Both share the address tail, which is why that part is one parser.
func parseIfconfig(out string) (execOut, error) {
	res := execOut{}
	cur := -1

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)

		switch {
		// net-tools modern: "eth0: flags=4163<UP,…>  mtu 1500".
		case strings.HasSuffix(fields[0], ":") && len(fields) >= 2 && strings.HasPrefix(fields[1], "flags="):
			name := strings.TrimSuffix(fields[0], ":")
			cur = ensureLink(&res, name, "")
			link := &res.links[cur]
			link.Flags = iffFromNames(splitFlagWord(fields[1]))
			scanLinkTokens(link, fields[2:])

		// busybox / old net-tools: "eth0      Link encap:Ethernet  HWaddr 00:…".
		case len(fields) >= 3 && fields[1] == "Link" && strings.HasPrefix(fields[2], "encap:"):
			cur = ensureLink(&res, fields[0], "")
			link := &res.links[cur]
			if kind := kindFromEncap(linkEncap(line)); kind != "" {
				link.Kind = &kind
			}
			if mac := linkHWAddr(line); mac != "" {
				m := normalizeMAC(mac)
				link.MAC = &m
			}

		case fields[0] == familyInet || fields[0] == familyInet6:
			if cur < 0 {
				res.malformed++
				continue
			}
			res.addAddr(&res.links[cur], fields)

		case cur >= 0:
			scanIfconfigTokens(&res.links[cur], fields)

		default:
			// A line before any header: not a record.
		}
	}

	if len(res.links) == 0 && len(res.addrs) == 0 {
		return execOut{}, errors.New("no interface or address record recognised in the output")
	}
	return res, nil
}

// scanIfconfigTokens reads the keywords that sit outside ifconfig's headers:
// the busybox flag line (`UP BROADCAST RUNNING MULTICAST  MTU:1500 Metric:1`)
// and the net-tools hardware line (`ether 52:54:…  txqueuelen 1000`).
func scanIfconfigTokens(link *execLink, fields []string) {
	for i, f := range fields {
		switch {
		case i == 0 && isHardwareLine(fields):
			// The hardware line's first token is the type word, the second is
			// the MAC (absent on loopback). It is checked before isIFFWord
			// because "loopback" is *both* a type word and an IFF name, and
			// the line's shape is what says which one it is here.
			kind := kindFromToken(f)
			link.Kind = &kind
			if len(fields) > 1 && looksLikeMAC(fields[1]) {
				mac := normalizeMAC(fields[1])
				link.MAC = &mac
			}
		case strings.HasPrefix(f, "MTU:"):
			if mtu, err := strconv.Atoi(strings.TrimPrefix(f, "MTU:")); err == nil && mtu > 0 {
				link.MTU = intPtr(mtu)
			}
		case isIFFWord(f):
			// The flag line of the busybox dialect: every word is an IFF
			// name, and the canonical order comes out of the re-rendering.
			link.Flags = iffFromNames(append(link.Flags, f))
		}
	}
}

// isHardwareLine reports whether a line is an ifconfig hardware line: a
// link-type word, then an optional MAC, then optionally net-tools'
// `txqueuelen`. The three shapes are `loopback txqueuelen …` (Linux
// net-tools), `ether 52:54:… txqueuelen …` and `ether 3c:22:…` (BSD and
// macOS, which print neither the keyword nor a type line for loopback). The
// type word is required so a one-token line like `options=1203<…>` can never
// be read as a hardware line.
func isHardwareLine(fields []string) bool {
	if !isTypeWord(fields[0]) {
		return false
	}
	switch {
	case len(fields) == 1:
		return true
	case looksLikeMAC(fields[1]):
		return true
	case fields[1] == "txqueuelen":
		return true
	}
	return false
}

// isTypeWord reports whether a token is a link-type word this collector maps
// onto §6.16's kind vocabulary. A word outside the vocabulary is not treated
// as a hardware line at all, so an unrecognised token leaves `kind` null —
// "the source printed a word" is not the same as "the source named a class",
// and null says only what was actually read.
func isTypeWord(tok string) bool {
	return kindFromToken(tok) != "unknown" || tok == "unknown"
}

// linkEncap extracts the value of `encap:` up to the two-space-before-HWaddr
// that ends it ("Local Loopback" carries a space of its own).
func linkEncap(line string) string {
	at := strings.Index(line, "encap:")
	if at < 0 {
		return ""
	}
	rest := line[at+len("encap:"):]
	if hw := strings.Index(rest, "  HWaddr"); hw >= 0 {
		rest = rest[:hw]
	}
	return strings.TrimSpace(rest)
}

// linkHWAddr extracts the hardware address after "HWaddr".
func linkHWAddr(line string) string {
	at := strings.Index(line, "HWaddr")
	if at < 0 {
		return ""
	}
	mac := strings.TrimSpace(line[at+len("HWaddr"):])
	if i := strings.IndexAny(mac, " \t"); i >= 0 {
		mac = mac[:i]
	}
	if looksLikeMAC(mac) {
		return mac
	}
	return ""
}

// kindFromEncap maps ifconfig's Link encap string. Only the spellings that
// name exactly one ARPHRD_* class are mapped: a Point-to-Point encap covers
// tun, ppp and several tunnels alike, so it maps to "unknown" rather than to
// one of them — an unmapped kind is evidence, never a guess (§6.16).
func kindFromEncap(encap string) string {
	switch {
	case encap == "":
		return ""
	case strings.Contains(encap, "Ethernet"):
		return "ether"
	case strings.Contains(encap, "Loopback"):
		return "loopback"
	case strings.Contains(encap, "UNSPEC"):
		return "none"
	default:
		return "unknown"
	}
}

// ---- `ip route` and `route -n` ---------------------------------------------

// ipJSONRoute is one object of `ip -j route show table all`.
type ipJSONRoute struct {
	Dst     string   `json:"dst"`
	Gateway string   `json:"gateway"`
	Via     string   `json:"via"` // older iproute2 spelled the key "via"
	Dev     string   `json:"dev"`
	Metric  *int     `json:"metric"`
	Table   string   `json:"table"`
	Type    string   `json:"type"`
	Flags   []string `json:"flags"`
	Pref    string   `json:"pref"`
}

// parseIPRouteJSON parses `ip -j route show table all`.
func parseIPRouteJSON(out string) ([]route, int, error) {
	trimmed := strings.TrimSpace(out)
	if !strings.HasPrefix(trimmed, "[") {
		return nil, 0, errors.New("not JSON: an older iproute2 or a busybox applet that rejects -j (SPECS.md §6.16)")
	}
	var raw []ipJSONRoute
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return nil, 0, fmt.Errorf("not an iproute2 JSON array: %s", errReason(err))
	}
	res := []route{}
	malformed := 0
	for _, j := range raw {
		gw := firstNonEmpty(j.Gateway, j.Via)
		family, dest, prefix, ok := routeDest(j.Dst, v6Evidence(j.Pref, gw))
		if !ok {
			malformed++
			continue
		}
		r := route{
			Family:      family,
			Table:       routeTable(j.Table),
			Destination: dest,
			Prefixlen:   prefix,
			Flags:       sortedNames(j.Flags),
			// iproute2 prints `type` only when rtm_type != RTN_UNICAST
			// (ip/iproute.c), so an absent key is the answer "unicast", not an
			// unknown: this source can express the type.
			Type:   strptr(routeType(j.Type)),
			Source: srcExec,
		}
		if gw != "" {
			r.Gateway = strptr(gw)
		}
		if j.Dev != "" {
			r.Dev = strptr(j.Dev)
		}
		if j.Metric != nil {
			r.Metric = j.Metric
		}
		res = append(res, r)
	}
	if len(res) == 0 {
		return nil, malformed, errors.New("JSON parsed but carried no route")
	}
	return res, malformed, nil
}

// parseIPRouteText parses `ip -j …`'s text siblings: `ip -o route show table
// all` and plain `ip route show table all` — the same records, one per line.
func parseIPRouteText(out string) ([]route, int, error) {
	res := []route{}
	malformed := 0

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)

		// An optional leading type keyword: iproute2 prints it only when the
		// type is not unicast (ip/iproute.c), so its absence means unicast.
		typ := ""
		if isRouteTypeWord(fields[0]) {
			typ = fields[0]
			fields = fields[1:]
		}
		if len(fields) == 0 {
			malformed++
			continue
		}
		family, dest, prefix, ok := routeDest(fields[0], textHasV6Evidence(fields))
		if !ok {
			malformed++
			continue
		}

		r := route{
			Family:      family,
			Table:       "main", // `table NAME` below overrides it (§6.16)
			Destination: dest,
			Prefixlen:   prefix,
			Type:        strptr(routeType(typ)),
			Source:      srcExec,
		}
		for i := 1; i < len(fields); i++ {
			next := func() string {
				if i+1 < len(fields) {
					return fields[i+1]
				}
				return ""
			}
			switch fields[i] {
			case "via":
				if gw := next(); gw != "" {
					r.Gateway = strptr(gw)
					i++
				}
			case "dev":
				if d := next(); d != "" {
					r.Dev = strptr(d)
					i++
				}
			case "metric":
				if m, err := strconv.Atoi(next()); err == nil && m >= 0 {
					r.Metric = intPtr(m)
					i++
				}
			case "table":
				if t := next(); t != "" {
					r.Table = t
					i++
				}
			}
		}
		res = append(res, r)
	}
	if len(res) == 0 {
		return nil, malformed, errors.New("no route record recognised in the output")
	}
	return res, malformed, nil
}

// parseRouteN parses `route -n` (net-tools): the main table only, which is
// exactly what §6.16 says it is worth — a fallback for a host where /proc is
// unreadable and ifconfig still answered.
func parseRouteN(out string) ([]route, int, error) {
	res := []route{}
	malformed := 0
	sawHeader := false

	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Kernel IP routing table") {
			sawHeader = true
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "Destination" {
			continue
		}
		// Destination Gateway Genmask Flags Metric Ref Use Iface
		if len(fields) < 8 {
			malformed++
			continue
		}
		dest, ok := nettoolsDest(fields[0])
		if !ok {
			malformed++
			continue
		}
		mask := parseNetmask(fields[2])
		if mask == nil {
			malformed++
			continue
		}
		gwIP := net.ParseIP(fields[1])
		if gwIP == nil || gwIP.To4() == nil {
			malformed++
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil || metric < 0 {
			malformed++
			continue
		}

		r := route{
			Family:      familyInet,
			Table:       "main", // route -n reads the main table only (§6.16)
			Destination: dest,
			Prefixlen:   onesCount4(mask),
			Metric:      intPtr(metric),
			Flags:       decodeRTF(nettoolsFlagBits(fields[3])),
			// The letters net-tools prints are the raw form of this source.
			FlagsRaw: strptr(fields[3]),
			Type:     nil, // no route-type column: the source cannot express it
			Source:   srcExec,
		}
		if gw := gwIP.To4().String(); gw != net.IPv4zero.String() {
			r.Gateway = &gw
		}
		if iface := fields[7]; iface != "" {
			r.Dev = &iface
		}
		res = append(res, r)
	}
	if len(res) == 0 && !sawHeader {
		return nil, malformed, errors.New("no route table recognised in the output")
	}
	return res, malformed, nil
}

// nettoolsDest reads a Destination column: a dotted quad, or the word
// `default` (netstat -rn prints that instead of 0.0.0.0).
func nettoolsDest(s string) (string, bool) {
	if s == "default" {
		return "0.0.0.0", true
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return "", false
	}
	return ip.To4().String(), true
}

// nettoolsFlagBits maps net-tools' flag letters onto the RTF_* bits, so the
// published names come out in the same canonical order as /proc's hex.
func nettoolsFlagBits(letters string) uint64 {
	var bits uint64
	for _, c := range letters {
		switch c {
		case 'U':
			bits |= 0x0001 // RTF_UP
		case 'G':
			bits |= 0x0002 // RTF_GATEWAY
		case 'H':
			bits |= 0x0004 // RTF_HOST
		case 'D':
			bits |= 0x0010 // RTF_DYNAMIC
		case 'M':
			bits |= 0x0020 // RTF_MODIFIED
		case 'R':
			bits |= 0x0200 // RTF_REJECT
		}
	}
	return bits
}

// routeDest splits a destination token into family, canonical network address
// and prefix length. `default` becomes 0.0.0.0 or :: — one vocabulary, no
// `default` string in an address column (§6.16).
//
// A bare `default` carries no family: iproute2 prints the word for both. The
// family then comes from the record's v6 evidence (a colon in the gateway, or
// the `pref` keyword RFC 4191 routes carry), and a record with neither is
// read as the far more common IPv4 default — documented here as the one place
// where a route's family is inferred rather than read.
func routeDest(dst string, v6 bool) (family, dest string, prefix int, ok bool) {
	if dst == "default" {
		if v6 {
			return familyInet6, "::", 0, true
		}
		return familyInet, "0.0.0.0", 0, true
	}
	if strings.Contains(dst, ":") {
		addr, pref, slashed := splitAddrPrefix(dst)
		ip := net.ParseIP(addr)
		if ip == nil || !strings.Contains(addr, ":") {
			return "", "", 0, false
		}
		if !slashed {
			pref = "128" // iproute2 prints a bare address only for a host route
		}
		n, err := strconv.Atoi(pref)
		if err != nil || n < 0 || n > 128 {
			return "", "", 0, false
		}
		return familyInet6, canonicalV6(addr, ip), n, true
	}
	addr, pref, slashed := splitAddrPrefix(dst)
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() == nil {
		return "", "", 0, false
	}
	if !slashed {
		pref = "32" // a bare IPv4 destination is a host route
	}
	n, err := strconv.Atoi(pref)
	if err != nil || n < 0 || n > 32 {
		return "", "", 0, false
	}
	return familyInet, ip.To4().String(), n, true
}

// canonicalV6 normalises an IPv6 literal without letting the standard library
// collapse an IPv4-mapped address into a dotted quad (which would put an inet
// spelling in an inet6 column).
func canonicalV6(literal string, ip net.IP) string {
	if rendered := ip.String(); strings.Contains(rendered, ":") {
		return rendered
	}
	return literal
}

// v6Evidence reports whether a JSON route record shows it is an IPv6 route.
func v6Evidence(pref, gateway string) bool {
	return pref != "" || strings.Contains(gateway, ":")
}

// textHasV6Evidence is the text sibling of v6Evidence: the `pref` keyword or a
// `via <colon literal>`.
func textHasV6Evidence(fields []string) bool {
	for i, f := range fields {
		if f == "pref" {
			return true
		}
		if f == "via" && i+1 < len(fields) && strings.Contains(fields[i+1], ":") {
			return true
		}
	}
	return false
}

// isRouteTypeWord reports whether a token is iproute2's leading route-type
// keyword (printed only when the type is not unicast).
func isRouteTypeWord(s string) bool {
	switch s {
	case "unicast", "local", "broadcast", "anycast", "multicast",
		"blackhole", "unreachable", "prohibit", "throw", "nat", "xresolve":
		return true
	}
	return false
}

// routeType normalises an iproute2 type word onto the published vocabulary.
// The empty word is "unicast", because iproute2 prints the keyword only when
// the type is not unicast (ip/iproute.c print_route).
func routeType(s string) string {
	if s == "" || !isRouteTypeWord(s) {
		return "unicast"
	}
	return s
}

// routeTable normalises the `table` key: absent means main (iproute2 prints
// the key only for tables other than main).
func routeTable(s string) string {
	if s == "" {
		return "main"
	}
	return s
}

// ---- shared bits -----------------------------------------------------------

// addrFlagBuilder collects flag words from any source and renders them once,
// in §6.16's canonical order: the low-byte IFA_F_* table in bit order, then
// the higher bits and iproute2's `dynamic` in their fixed order.
type addrFlagBuilder struct {
	family string
	bits   uint
	extra  []string
}

// addrExtraFlags are the flags outside the if_inet6 byte: the higher IFA_F_*
// bits and ip's `dynamic` for a non-permanent address, published in this
// order after the bit table.
var addrExtraFlags = []string{"mngtmpaddr", "noprefixroute", "stable-privacy", "ioam6", "dynamic"}

func (b *addrFlagBuilder) add(word string) {
	word = strings.ToLower(strings.TrimSpace(word))
	switch word {
	case "temporary", "secondary":
		b.bits |= 0x01
	case "nodad":
		b.bits |= 0x02
	case "optimistic":
		b.bits |= 0x04
	case "dadfailed":
		b.bits |= 0x08
	case "homeaddress":
		b.bits |= 0x10
	case "deprecated":
		b.bits |= 0x20
	case "tentative":
		b.bits |= 0x40
	case "permanent":
		b.bits |= 0x80
	default:
		if containsStr(addrExtraFlags, word) && !containsStr(b.extra, word) {
			b.extra = append(b.extra, word)
		}
		// Unknown words are dropped: the raw form stays in flags_raw, and the
		// published list only ever names bits the collector knows (§6.16).
	}
}

func (b *addrFlagBuilder) names() []string {
	out := decodeIFA(b.bits, b.family)
	for _, f := range addrExtraFlags {
		if containsStr(b.extra, f) {
			out = append(out, f)
		}
	}
	return out
}

// kindFromToken maps a source's link-type word (iproute2's `link/…` and
// `link_type`, net-tools' hardware-line word) onto §6.16's closed kind
// vocabulary. An unmapped word is "unknown": the source did report a class,
// this collector just does not map it — never a guess (§6.16).
func kindFromToken(tok string) string {
	switch tok {
	case "ether", "loopback", "none", "ppp", "tunnel":
		return tok
	case "sit", "ip6tnl", "ipip", "gre", "ip6gre", "vti", "vti6", "gretap", "ip6gretap":
		return "tunnel"
	case "tun":
		return "none" // ARPHRD_NONE, §6.16's "none for tun"
	case "tap":
		return "ether"
	default:
		return "unknown"
	}
}

// isIndexField reports whether a token is an ifindex prefix ("1:").
func isIndexField(s string) bool {
	if !strings.HasSuffix(s, ":") {
		return false
	}
	_, err := strconv.Atoi(strings.TrimSuffix(s, ":"))
	return err == nil
}

// splitFlagWord extracts the names inside `<UP,BROADCAST,…>`.
func splitFlagWord(tok string) []string {
	open := strings.IndexByte(tok, '<')
	closing := strings.LastIndexByte(tok, '>')
	if open < 0 || closing < open {
		return nil
	}
	out := []string{}
	for _, f := range strings.Split(tok[open+1:closing], ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// isIFFWord reports whether a bare token is one of the flag words ifconfig
// prints on its own line ("UP BROADCAST RUNNING MULTICAST").
func isIFFWord(tok string) bool {
	strip := func(s string) string {
		s = strings.ToUpper(s)
		return strings.NewReplacer("_", "", "-", "").Replace(s)
	}
	for _, b := range iffBits {
		if strip(tok) == strip(b.name) {
			return true
		}
	}
	return false
}

// looksLikeMAC reports whether a token is a six-octet hardware address.
func looksLikeMAC(s string) bool {
	if len(s) != 17 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i%3 == 2 {
			if s[i] != ':' {
				return false
			}
			continue
		}
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// hexPrefixed normalizes a raw hex word to the 0x form flags_raw publishes.
func hexPrefixed(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s
	}
	return "0x" + s
}

// sortedNames renders source words in a fixed (alphabetical) order: a
// helper's route flags are words, not bits, so the canonical order has to be
// imposed rather than read off a bit table (§1.6: arrays are sorted).
func sortedNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !containsStr(out, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func splitAddrPrefix(s string) (addr, rest string, slashed bool) {
	addr, rest, slashed = strings.Cut(s, "/")
	return addr, rest, slashed
}
