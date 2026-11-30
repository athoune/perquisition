package ip

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/athoune/perquisition/internal/engine"
)

// sysfsFileAttrs is the ten attributes §6.16 reads per interface, and nothing
// else: no counters, no speed, no duplex, so a driver that blocks on link
// negotiation is never poked (SPECS.md §6.16). The order is the read order;
// the published arrays are sorted elsewhere.
var sysfsFileAttrs = []string{
	"address", "addr_len", "mtu", "type", "operstate", "carrier", "flags", "iflink",
}

// attrRead is the raw fate of one sysfs attribute, before the caller decides
// whether its content parses. Nothing is recorded while reading: a file that
// was read but not understood must publish `unparsable`, never `read`, and a
// gap must name the outcome the source actually produced.
type attrRead struct {
	attr    string
	path    string
	content string
	outcome string
	detail  *string
	err     error
	// budget marks a read stopped by one of our own caps, so the gap carries
	// code budget_exceeded and the sentence blames our limit (AGENTS.md rule 8).
	budget bool
}

// readAttr reads one sysfs attribute through the injected root. It records
// nothing: recording and the gap policy live with the caller, because only
// the caller knows what the attribute means.
func (r *run) readAttr(name, attr string) attrRead {
	a := attrRead{
		attr: attr,
		path: "class/net/" + name + "/" + attr,
	}
	b, truncated, err := r.ctx.Root.ReadFileLimited("/sys/class/net/"+name+"/"+attr, maxSysFileBytes)
	switch {
	case err != nil:
		a.outcome = outcomeOf(err)
		a.detail = detailOf(err)
		a.err = err
		return a
	case truncated:
		a.outcome = outcomeFailed
		a.budget = true
		a.detail = strptr(fmt.Sprintf(
			"larger than the probe's %d-byte read budget: the value was not trusted", maxSysFileBytes))
		return a
	}
	a.outcome = outcomeRead
	a.content = strings.TrimSpace(string(b))
	return a
}

// readSysfs is tier 1 of the interface set and of every link attribute
// (SPECS.md §6.16). It answers the set, the ten attributes, and nothing that
// would need a privilege or a kernel call.
func (r *run) readSysfs() {
	const dir = "class/net"
	entries, err := r.ctx.Root.ReadDir("/sys/class/net")
	if err != nil {
		r.sysfsListFailed = true
		r.addErrSource(srcSysfs, dir, err)
		return
	}
	if total := len(entries); total > maxInterfaces {
		r.addBudgetSource(srcSysfs, dir, fmt.Sprintf(
			"/sys/class/net lists more than the %d-interface budget: the inventory is a lower bound", maxInterfaces))
		entries = entries[:maxInterfaces]
	} else {
		count := strconv.Itoa(total)
		r.addSource(srcSysfs, dir, outcomeRead, &count, nil)
	}

	for _, e := range entries {
		name := e.Name()
		// /sys/class/net is not a pure list of interfaces: the bonding driver
		// publishes control files there (bonding_masters, and bonding_slaves on
		// older kernels) as regular files. Reading <name>/address on one
		// returns ENOTDIR, which would publish a phantom interface and turn ten
		// failed reads into a partial result for an artifact that was never an
		// interface (§1.3). Stat follows the symlink a real interface uses, so
		// it answers what the directory entry's own type cannot.
		info, statErr := r.ctx.Root.Stat("/sys/class/net/" + name)
		switch {
		case statErr != nil:
			r.addErrSource(srcSysfs, "class/net/"+name, statErr)
		case !info.IsDir():
			r.addSource(srcSysfs, "class/net/"+name, outcomeNotAttempted, nil,
				strptr("not an interface directory: /sys/class/net also holds driver control files"))
		default:
			r.readSysfsIface(name)
		}
	}

	if len(r.carrierUnknown) > 0 {
		sort.Strings(r.carrierUnknown)
		r.addNote(fmt.Sprintf(
			"carrier is null on %s: the attribute is absent there or the kernel refuses it on that device (EINVAL/EOPNOTSUPP)",
			noteCap(r.carrierUnknown, 6)))
	}
}

// readSysfsIface reads the ten attributes of one interface and the two
// symlinks that answer `master` and `physical`.
func (r *run) readSysfsIface(name string) {
	in := &iface{Name: name}

	for _, attr := range sysfsFileAttrs {
		a := r.readAttr(name, attr)
		switch a.outcome {
		case outcomeRead:
			if a.content == "" {
				// An empty file is an answer with no value in it — not a
				// failure, and never a zero we would have to defend.
				r.addSource(srcSysfs, a.path, outcomeRead, nil, strptr("file is empty"))
				continue
			}
			r.applyAttr(in, a)
		default:
			r.addSource(srcSysfs, a.path, a.outcome, nil, a.detail)
			r.attrFailure(a)
		}
	}

	r.readSysfsMaster(in, name)
	r.readSysfsDevice(in, name)

	r.ifaces[name] = in
	r.order = append(r.order, name)
}

// applyAttr parses one attribute that was read, records it with its value, and
// turns content it cannot understand into an explicit `unparsable` gap rather
// than a plausible default.
func (r *run) applyAttr(in *iface, a attrRead) {
	unparsable := func(reason string) {
		r.addSource(srcSysfs, a.path, outcomeUnparsable, nil, strptr(reason))
		r.gaps = append(r.gaps, gap{
			code: engine.CodeIncomplete,
			msg:  a.path + ": " + reason,
		})
	}

	switch a.attr {
	case "address":
		// Published lowercased so a source that prints it uppercased (net-tools
		// does) cannot fork the vocabulary for one field. Normalising a
		// representation is not averaging two measurements.
		mac := strings.ToLower(a.content)
		r.addSource(srcSysfs, a.path, outcomeRead, &mac, nil)
		in.MAC = &mac

	case "addr_len":
		// No published field: it is read because §6.16 says these ten are the
		// contract, and its source entry is the evidence that we did.
		if _, err := strconv.Atoi(a.content); err != nil {
			unparsable("addr_len is not a number: " + strconv.Quote(a.content))
			return
		}
		r.addSource(srcSysfs, a.path, outcomeRead, &a.content, nil)

	case "mtu":
		mtu, err := strconv.Atoi(a.content)
		if err != nil || mtu <= 0 {
			unparsable("mtu is not a positive number: " + strconv.Quote(a.content))
			return
		}
		r.addSource(srcSysfs, a.path, outcomeRead, &a.content, nil)
		in.MTU = intPtr(mtu)

	case "type":
		// The raw ARPHRD_* number is published as-is; `kind` is its decoded
		// name. An unmapped number still reaches the envelope as evidence
		// (§6.16), which is why kind falls back to "unknown" and never to a
		// guess.
		raw, err := strconv.Atoi(a.content)
		if err != nil {
			unparsable("type is not an ARPHRD number: " + strconv.Quote(a.content))
			return
		}
		r.addSource(srcSysfs, a.path, outcomeRead, &a.content, nil)
		in.Type = intPtr(raw)
		kind := kindFor(raw)
		in.Kind = &kind

	case "operstate":
		state := strings.ToLower(a.content)
		r.addSource(srcSysfs, a.path, outcomeRead, &state, nil)
		in.Operstate = &state

	case "carrier":
		var carrier bool
		switch a.content {
		case "1":
			carrier = true
		case "0":
		default:
			unparsable("carrier is not 0 or 1: " + strconv.Quote(a.content))
			return
		}
		r.addSource(srcSysfs, a.path, outcomeRead, &a.content, nil)
		in.Carrier = &carrier

	case "flags":
		bits, err := parseHexUint(a.content)
		if err != nil {
			unparsable("flags is not a hex word: " + strconv.Quote(a.content))
			return
		}
		// flags_raw is what the file printed, so an unknown bit is never
		// dropped in silence (§6.16).
		raw := a.content
		r.addSource(srcSysfs, a.path, outcomeRead, &raw, nil)
		in.Flags = decodeIFF(bits)
		in.FlagsRaw = &raw

	case "iflink":
		iflink, err := strconv.Atoi(a.content)
		if err != nil || iflink < 0 {
			unparsable("iflink is not an interface number: " + strconv.Quote(a.content))
			return
		}
		// Recorded before the semantic decision: the kernel answered, so the
		// value is evidence whatever we make of it.
		r.addSource(srcSysfs, a.path, outcomeRead, &a.content, nil)
		// 0 is the kernel saying this device has no peer link. Every fallback
		// tunnel reports it — tunl0, gre0, gretap0, erspan0, ip_vti0, sit0,
		// ip6tnl0, ip6gre0 — which is every host with those modules loaded, so
		// treating 0 as an unparsable *index* made `ip` partial on ordinary
		// servers. It is not published as peer_index either: 0 is not an
		// interface index, and a consumer joining on it would join nothing.
		// The read stays in sources[], the peer stays null.
		if iflink > 0 {
			in.iflink = intPtr(iflink)
		}
	}
}

// attrFailure records the verdict for an attribute that did not read. The
// policy is §6.16's: a refusal is a gap named after the file, an absent
// attribute is the device saying it does not have one (an answer, not a gap),
// and the kernel refusing `carrier` is a property of a virtual device that
// becomes a null and a note — never a claim that the device is down.
func (r *run) attrFailure(a attrRead) {
	if a.attr == "carrier" &&
		(a.outcome == outcomeAbsent ||
			errors.Is(a.err, syscall.EINVAL) ||
			errors.Is(a.err, syscall.EOPNOTSUPP)) {
		r.carrierUnknown = append(r.carrierUnknown, nameOfAttrPath(a.path))
		return
	}
	switch a.outcome {
	case outcomeDenied:
		r.gaps = append(r.gaps, gap{code: engine.CodePermission, msg: fmt.Sprintf(
			"%s was refused (denied): the interface attribute it carries is missing", a.path)})
	case outcomeAbsent:
		// The device has no such attribute: an answer, not a gap.
	case outcomeFailed:
		// The source entry is already recorded (with our budget in its
		// detail); only the verdict is still missing.
		if a.budget {
			r.gaps = append(r.gaps, gap{
				code: engine.CodeBudget,
				msg:  a.path + ": " + deref(a.detail),
			})
			return
		}
		r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete, msg: fmt.Sprintf(
			"%s could not be read (%s): the interface attribute it carries is missing",
			a.path, deref(a.detail))})
	}
}

// readSysfsMaster resolves /sys/class/net/<if>/master to the bridge or bond
// that enslaves the interface. Absence is the normal case (nothing enslaves
// this interface) and publishes null, never an empty string.
func (r *run) readSysfsMaster(in *iface, name string) {
	const attr = "master"
	p := "class/net/" + name + "/" + attr
	target, err := r.ctx.Root.Readlink("/sys/class/net/" + name + "/master")
	switch {
	case err == nil:
		r.addSource(srcSysfs, p, outcomeRead, &target, nil)
		// The symlink's target is a path; the fact is its basename.
		in.Master = strptr(path.Base(target))
	case errors.Is(err, fs.ErrNotExist):
		r.addSource(srcSysfs, p, outcomeAbsent, nil, strptr("not enslaved"))
	default:
		out := outcomeOf(err)
		r.addSource(srcSysfs, p, out, nil, detailOf(err))
		if out == outcomeDenied {
			r.gaps = append(r.gaps, gap{code: engine.CodePermission, msg: fmt.Sprintf(
				"%s was refused (denied): whether the interface is enslaved is unknown", p)})
		}
	}
}

// readSysfsDevice resolves /sys/class/net/<if>/device, whose presence is what
// `physical` means (§6.16). A symlink that is not there means the device has
// no parent device — that is knowledge, so it publishes false, while a check
// that could not run at all publishes null.
func (r *run) readSysfsDevice(in *iface, name string) {
	const attr = "device"
	p := "class/net/" + name + "/" + attr
	target, err := r.ctx.Root.Readlink("/sys/class/net/" + name + "/device")
	switch {
	case err == nil:
		r.addSource(srcSysfs, p, outcomeRead, &target, nil)
		physical := true
		in.Physical = &physical
	case errors.Is(err, fs.ErrNotExist):
		physical := false
		in.Physical = &physical
		r.addSource(srcSysfs, p, outcomeAbsent, nil, strptr("no parent device"))
	default:
		out := outcomeOf(err)
		r.addSource(srcSysfs, p, out, nil, detailOf(err))
		if out == outcomeDenied {
			r.gaps = append(r.gaps, gap{code: engine.CodePermission, msg: fmt.Sprintf(
				"%s was refused (denied): whether the interface is physical is unknown", p)})
		}
	}
}

// kindFor decodes an ARPHRD_* number onto §6.16's closed vocabulary. The raw
// number reaches the envelope too, so an unmapped kind is evidence rather than
// a hole; nothing here is a guess about what the device "really" is.
func kindFor(arphrd int) string {
	switch arphrd {
	case 1: // ARPHRD_ETHER, including tap and every vlan on top of it
		return "ether"
	case 512: // ARPHRD_PPP
		return "ppp"
	case 768, 769, 776, 778: // ARPHRD_TUNNEL, TUNNEL6, SIT, IPGRE
		return "tunnel"
	case 772: // ARPHRD_LOOPBACK
		return "loopback"
	case 65534: // ARPHRD_NONE: tun (without PI), WireGuard
		return "none"
	default:
		return "unknown"
	}
}

// The IFF_* bits a sysfs `flags` word can carry, in ascending bit order — the
// order the published array uses (§6.16's example is exactly this order), so
// two runs print the same bytes and the array's order carries no meaning a
// consumer could mistake for rank. A bit outside this table survives in
// flags_raw.
var iffBits = []struct {
	bit  uint64
	name string
}{
	{0x0001, "up"},
	{0x0002, "broadcast"},
	{0x0004, "debug"},
	{0x0008, "loopback"},
	{0x0010, "pointopoint"},
	{0x0020, "notrailers"},
	{0x0040, "running"},
	{0x0080, "noarp"},
	{0x0100, "promisc"},
	{0x0200, "allmulti"},
	{0x0400, "master"},
	{0x0800, "slave"},
	{0x1000, "multicast"},
	{0x2000, "portsel"},
	{0x4000, "automedia"},
	{0x8000, "dynamic"},
	{0x10000, "lower_up"},
	{0x20000, "dormant"},
	{0x40000, "echo"},
}

// decodeIFF renders the known bits of a flag word as names, in bit order.
// Always non-nil: it is a lookup, and "looked, none" is [] (§6.16).
func decodeIFF(bits uint64) []string {
	out := []string{}
	for _, b := range iffBits {
		if bits&b.bit != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

// nameOfAttrPath extracts the interface name from "class/net/<if>/<attr>",
// for the carrier note.
func nameOfAttrPath(p string) string {
	parts := strings.Split(p, "/")
	if len(parts) >= 3 {
		return parts[2]
	}
	return p
}

// parseHexUint accepts a hex word with or without the 0x prefix, which is how
// sysfs prints `flags` and how a kernel column prints a mask.
func parseHexUint(s string) (uint64, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	return strconv.ParseUint(s, 16, 64)
}
