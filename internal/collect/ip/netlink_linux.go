//go:build linux

package ip

import (
	"fmt"
	"net"
	"strconv"
)

// The two netlink questions this collector asks, published as the value of
// their sources[] entries (netlink has no path, so the value carries the
// artifact's identity the way a path does for a file).
const (
	nlLinkQuery = "RTM_GETLINK"
	nlAddrQuery = "RTM_GETADDR"
)

// readNetlink is tier 2 of §6.16: the running kernel, asked directly.
//
// It is not an exec and not a command — net.Interfaces() and
// Interface.Addrs() speak AF_NETLINK (RTM_GETLINK / RTM_GETADDR) from the
// standard library: no dependency, no cgo, no external binary, no root, and
// the attribution is the kernel's own. That is why it ranks above the exec
// tier (§1.1) while still being a fallback for the files: /sys owns the link
// attributes, netlink owns IPv4 attribution.
//
// Three constraints keep it honest (§6.16):
//
//   - it is consulted only when ctx.Root.Live() is true, because AF_NETLINK
//     describes the *running* kernel. A fixture root publishes not_attempted
//     instead of the developer machine's addresses — the same leak the exec
//     tier avoids by resolving helpers inside the audited root;
//   - an address dump that failed for even one interface is discarded whole:
//     a partial dump would publish the interfaces that answered and silently
//     drop the ones that did not, which is the silent gap §1.3 exists to
//     forbid. The ladder then falls back to the file and exec tiers;
//   - a refusal is not a gap on its own. A sandbox that rejects AF_NETLINK is
//     a documented failure mode of §6.16: the file tiers carry the answer, and
//     a fact gap fires only if they fail too.
//
// The socket itself is local IPC with the kernel, the category the Docker
// unix socket already occupies (§1.2): no AF_INET, no AF_INET6, ever.
func (r *run) readNetlink() {
	if !r.ctx.Root.Live() {
		detail := "the audited root is not the live host: AF_NETLINK describes the running kernel"
		r.addArtifact(srcNetlink, outcomeNotAttempted, strptr(nlLinkQuery), strptr(detail))
		r.addArtifact(srcNetlink, outcomeNotAttempted, strptr(nlAddrQuery), strptr(detail))
		return
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		out := outcomeOf(err)
		r.addArtifact(srcNetlink, out, strptr(nlLinkQuery), detailOf(err))
		r.addArtifact(srcNetlink, outcomeNotAttempted, strptr(nlAddrQuery),
			strptr("the link dump did not answer"))
		return
	}
	count := strconv.Itoa(len(ifaces))
	r.addArtifact(srcNetlink, outcomeRead, strptr(nlLinkQuery), strptr(count+" interface(s)"))

	for _, f := range ifaces {
		r.mergeNetlinkIface(f)
	}
	r.readNetlinkAddrs(ifaces)
}

// mergeNetlinkIface folds one interface of the link dump into the set. The
// index is netlink's gift (sysfs deliberately does not carry it, §6.16), and
// it is what lets /proc/net/if_inet6's interface *number* become a name in
// finalize(). Attributes are not filled from netlink: /sys owns them. What
// both sources can see — MTU and MAC — is *compared*, and a disagreement is
// published as a note naming the field (§6.13's rule, §6.16's restatement).
func (r *run) mergeNetlinkIface(f net.Interface) {
	name := f.Name
	index := f.Index

	if known, ok := r.ifaces[name]; ok {
		if known.Index == nil && index > 0 {
			known.Index = intPtr(index)
		}
		if known.MTU != nil && f.MTU > 0 && *known.MTU != f.MTU {
			r.addNote(fmt.Sprintf(
				"%s: mtu differs between sysfs (%d) and AF_NETLINK (%d)", name, *known.MTU, f.MTU))
		}
		if known.MAC != nil && len(f.HardwareAddr) > 0 {
			if mac := normalizeMAC(f.HardwareAddr.String()); mac != *known.MAC {
				r.addNote(fmt.Sprintf(
					"%s: mac differs between sysfs (%s) and AF_NETLINK (%s)", name, *known.MAC, mac))
			}
		}
		if index > 0 {
			r.indexToName[index] = name
		}
		return
	}

	// sysfs did not list this interface (masked or absent sysfs): netlink
	// publishes the set with the four attributes it can express, and
	// collectFactGaps reports that the link attributes lost their owner.
	in := &iface{Name: name}
	if index > 0 {
		in.Index = intPtr(index)
		r.indexToName[index] = name
	}
	if len(f.HardwareAddr) > 0 {
		mac := normalizeMAC(f.HardwareAddr.String())
		in.MAC = &mac
	}
	if f.MTU > 0 {
		in.MTU = intPtr(f.MTU)
	}
	in.Flags = iffFromNames(netFlagNames(f.Flags))
	if len(in.Flags) > 0 {
		raw := fmt.Sprintf("0x%x", uint(f.Flags))
		in.FlagsRaw = &raw
	}
	r.ifaces[name] = in
	r.order = append(r.order, name)
}

// netFlagNames renders net.Flags as the lowercase IFF words the published
// arrays use. The standard library carries six of the nineteen bits sysfs
// shows (it is an abstraction, not the kernel's word), so the list is a
// subset by construction — and a subset is an answer, not a hole.
func netFlagNames(flags net.Flags) []string {
	names := []string{}
	if flags&net.FlagUp != 0 {
		names = append(names, "up")
	}
	if flags&net.FlagBroadcast != 0 {
		names = append(names, "broadcast")
	}
	if flags&net.FlagLoopback != 0 {
		names = append(names, "loopback")
	}
	if flags&net.FlagPointToPoint != 0 {
		names = append(names, "pointopoint")
	}
	if flags&net.FlagMulticast != 0 {
		names = append(names, "multicast")
	}
	if flags&net.FlagRunning != 0 {
		names = append(names, "running")
	}
	return names
}

// readNetlinkAddrs is the tier the whole collector exists for: netlink is the
// only source that answers "which interface holds this IPv4 address" without
// inference (§6.16's gap analysis). The result is published whole or not at
// all, and IPv6 joins it only when /proc/net/if_inet6 did not answer — the
// ladder is per fact, and proc owns IPv6.
func (r *run) readNetlinkAddrs(ifaces []net.Interface) {
	var (
		v4      []address
		v6      []address
		failed  []string
		totalOK = true
	)
	for _, f := range ifaces {
		addrs, err := f.Addrs()
		if err != nil {
			totalOK = false
			failed = append(failed, f.Name)
			continue
		}
		for _, a := range addrs {
			parsed, ok := netlinkAddress(a, f.Name)
			if !ok {
				continue
			}
			if parsed.Family == familyInet {
				v4 = append(v4, parsed)
			} else {
				v6 = append(v6, parsed)
			}
		}
	}

	if !totalOK {
		r.addArtifact(srcNetlink, outcomeFailed, strptr(nlAddrQuery), strptr(fmt.Sprintf(
			"address dump failed for %s: a partial dump is not an answer, so it was discarded",
			noteCap(failed, 3))))
		return
	}

	count := strconv.Itoa(len(v4) + len(v6))
	r.addArtifact(srcNetlink, outcomeRead, strptr(nlAddrQuery), strptr(count+" address(es)"))

	// A successful dump is an answer even with zero IPv4 addresses: an
	// IPv6-only host has answered the IPv4 question, and fib_trie would only
	// repeat what the kernel just said (§6.16's "never averaged").
	r.ipv4Source = srcNetlink
	if len(v4) > 0 {
		r.appendAddrs(v4, "AF_NETLINK")
	}
	if !r.procV6Read {
		r.ipv6Source = srcNetlink
		if len(v6) > 0 {
			r.appendAddrs(v6, "AF_NETLINK")
		}
	}
}

// netlinkAddress normalises one Interface.Addrs() entry into a published
// address. Scope and flags stay null: the standard library exposes neither,
// and null means "this source cannot express it" (§6.16's example is exactly
// such an address).
func netlinkAddress(a net.Addr, dev string) (address, bool) {
	var (
		ip   net.IP
		mask net.IPMask
	)
	switch v := a.(type) {
	case *net.IPNet:
		ip, mask = v.IP, v.Mask
	case *net.IPAddr:
		ip = v.IP
	default:
		return address{}, false
	}

	family := familyInet6
	addr := ip.String()
	if ip4 := ip.To4(); ip4 != nil {
		family = familyInet
		addr = ip4.String()
	}
	prefix, hasPrefix := prefixLen(ip, mask)

	out := address{
		Dev:     strptr(dev),
		Family:  family,
		Address: addr,
		Class:   classify(addr, family),
		Source:  srcNetlink,
	}
	if hasPrefix {
		out.Prefixlen = intPtr(prefix)
	}
	return out, true
}
