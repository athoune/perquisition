package ip

import (
	"fmt"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
)

// The ten helper commands of §6.16's exec tier, in ladder order. The string is
// both the argv[0]+" "+args identity the sources[] value carries and the key
// that keeps every command's entry to exactly one — §6.16 publishes one entry
// per consulted artifact.
const (
	cmdIPAddrJSON  = "ip -j addr"
	cmdIPAddrOne   = "ip -o addr"
	cmdIPAddrPlain = "ip addr"
	cmdIPLinkJSON  = "ip -j link"
	cmdIPLinkOne   = "ip -o link"
	cmdIPLinkPlain = "ip link"
	cmdIfconfig    = "ifconfig -a"
	cmdIPRouteJSON = "ip -j route show table all"
	cmdIPRouteText = "ip route show table all"
	cmdRouteN      = "route -n"
)

// execAddrLadder is §6.16's "IPv4 address with dev" ladder after AF_NETLINK:
// `ip -j addr` → `ip -o addr` → `ip addr` (busybox) → `ifconfig -a`. The order
// is decided by evidence, not by version number: the JSON rung first, and when
// its output is not JSON — an older iproute2 that rejects -j, or a busybox
// applet — the one-line shape, then the plain one. Its link objects fill the
// interface set and the attributes when /sys could not, and its addresses
// carry the attribution the ladder exists for.
func (r *run) execAddrLadder() {
	if r.ipv4Attributed() {
		// Only netlink can have answered at this point: fib_trie runs after
		// the ladders, precisely because attribution must have failed first.
		reason := strptr("AF_NETLINK answered the IPv4 attribution")
		for _, c := range []string{cmdIPAddrJSON, cmdIPAddrOne, cmdIPAddrPlain} {
			r.execSource(c, outcomeNotAttempted, reason)
		}
		return
	}

	for _, rung := range []struct {
		cmd   string
		args  []string
		parse func(string) (execOut, error)
	}{
		{cmdIPAddrJSON, []string{"-j", "addr"}, parseIPJSON},
		{cmdIPAddrOne, []string{"-o", "addr"}, parseIPText},
		{cmdIPAddrPlain, []string{"addr"}, parseIPText},
	} {
		out, ok := r.runCmd(rung.cmd, rung.args...)
		if !ok {
			continue // absent or failed: the entry is already recorded
		}
		parsed, err := rung.parse(out)
		if err != nil {
			r.execSource(rung.cmd, outcomeUnparsable, strptr(err.Error()))
			continue
		}
		r.execSource(rung.cmd, outcomeRead, strptr(parsed.summary()))
		r.applyExec(parsed, rung.cmd, true)
		// A successful read of the address question *is* the answer, even
		// with zero IPv4 addresses: an IPv6-only host has answered it, and
		// fib_trie would only repeat what the kernel just said (§6.16,
		// never averaged).
		r.ipv4Source = srcExec
		answered := rung.cmd
		for _, rest := range []string{cmdIPAddrJSON, cmdIPAddrOne, cmdIPAddrPlain} {
			if rest != answered {
				r.execSource(rest, outcomeNotAttempted, strptr("answered by "+answered))
			}
		}
		// ifconfig is the last rung of this ladder; the same output already
		// carried every link attribute it could have (§6.16: `ip` does not
		// fall back to `ifconfig` for attributes — /sys owns them, and this
		// output stands in only when /sys could not).
		r.execSource(cmdIfconfig, outcomeNotAttempted, strptr("answered by "+answered))
		return
	}

	// Every `ip` rung is out. ifconfig is both the last rung here and §6.16's
	// tier 3 for the attributes, so it runs once for both questions.
	r.ifconfigRung(true)
}

// execLinkLadder is the interface-set ladder the address ladder did not cover:
// `ip -j link` → `ip -o link` → `ip link`, and `ifconfig -a` for the set or
// the attributes when /sys/class/net could not answer them.
func (r *run) execLinkLadder() {
	if len(r.ifaces) > 0 {
		reason := strptr("the interface set already has an answer: no helper is needed")
		for _, c := range []string{cmdIPLinkJSON, cmdIPLinkOne, cmdIPLinkPlain} {
			r.execSource(c, outcomeNotAttempted, reason)
		}
	} else {
		for _, rung := range []struct {
			cmd   string
			args  []string
			parse func(string) (execOut, error)
		}{
			{cmdIPLinkJSON, []string{"-j", "link"}, parseIPJSON},
			{cmdIPLinkOne, []string{"-o", "link"}, parseIPText},
			{cmdIPLinkPlain, []string{"link"}, parseIPText},
		} {
			out, ok := r.runCmd(rung.cmd, rung.args...)
			if !ok {
				continue
			}
			parsed, err := rung.parse(out)
			if err != nil {
				r.execSource(rung.cmd, outcomeUnparsable, strptr(err.Error()))
				continue
			}
			r.execSource(rung.cmd, outcomeRead, strptr(parsed.summary()))
			r.applyExec(parsed, rung.cmd, false)
			answered := rung.cmd
			for _, rest := range []string{cmdIPLinkJSON, cmdIPLinkOne, cmdIPLinkPlain} {
				if rest != answered {
					r.execSource(rest, outcomeNotAttempted, strptr("answered by "+answered))
				}
			}
			break
		}
	}

	if r.cmdDone[cmdIfconfig] {
		return // the address ladder already decided its fate
	}
	switch {
	case len(r.ifaces) == 0:
		r.ifconfigRung(false) // last resort for the set itself
	case r.sysfsListFailed && !r.execAttrsOK:
		r.ifconfigRung(false) // §6.16: ifconfig -a is the attributes' tier 3
	case r.sysfsListFailed && r.execAttrsOK:
		r.execSource(cmdIfconfig, outcomeNotAttempted, strptr("answered by "+r.execLinkSource))
	default:
		r.execSource(cmdIfconfig, outcomeNotAttempted,
			strptr("/sys/class/net answered the interface attributes"))
	}
}

// ifconfigRung runs the lossy last resort of §6.16. Its output is published
// like any other source's, and the verdict says what it cost: ifconfig reads
// SIOCGIFADDR and shows one address per family per interface, so a run whose
// IPv4 addresses come from here can never be ok. wantAddrs follows the ladder
// that asked for it — the interface-set ladder only wants the attributes.
func (r *run) ifconfigRung(wantAddrs bool) {
	out, ok := r.runCmd(cmdIfconfig, "-a")
	if !ok {
		return
	}
	parsed, err := parseIfconfig(out)
	if err != nil {
		r.execSource(cmdIfconfig, outcomeUnparsable, strptr(err.Error()))
		return
	}
	r.execSource(cmdIfconfig, outcomeRead, strptr(parsed.summary()))
	r.applyExec(parsed, cmdIfconfig, wantAddrs)
	if wantAddrs {
		// The same rule as the `ip` rungs: a successful read of the address
		// question *is* the answer, even with zero IPv4 addresses (§6.16 —
		// never averaged with fib_trie, which would repeat it unattributed).
		r.ipv4Source = srcExec
	}
}

// execRouteLadder is the routes ladder: `ip -j route show table all` →
// `ip route show table all` → `route -n`. It runs only when /proc left a
// family unanswered, and what it brings back is filtered to the families that
// are still missing — sources are complementary, never averaged (§6.16), and
// two entries for one route would be a duplicate, not a cross-check.
func (r *run) execRouteLadder() {
	needV4, needV6 := !r.procRouteOK, !r.procV6RouteOK
	if !needV4 && !needV6 {
		reason := strptr("the /proc routing tables answered both families")
		for _, c := range []string{cmdIPRouteJSON, cmdIPRouteText, cmdRouteN} {
			r.execSource(c, outcomeNotAttempted, reason)
		}
		return
	}

	for _, rung := range []struct {
		cmd   string
		args  []string
		parse func(string) ([]route, int, error)
	}{
		{cmdIPRouteJSON, []string{"-j", "route", "show", "table", "all"}, parseIPRouteJSON},
		{cmdIPRouteText, []string{"route", "show", "table", "all"}, parseIPRouteText},
	} {
		out, ok := r.runCmd(rung.cmd, rung.args...)
		if !ok {
			continue
		}
		routes, malformed, err := rung.parse(out)
		if err != nil {
			r.execSource(rung.cmd, outcomeUnparsable, strptr(err.Error()))
			continue
		}
		r.execSource(rung.cmd, outcomeRead, strptr(
			execOut{routes: routes, malformed: malformed}.summary()))
		r.applyExecRoutes(routes, rung.cmd, needV4, needV6, true)
		answered := rung.cmd
		for _, rest := range []string{cmdIPRouteJSON, cmdIPRouteText, cmdRouteN} {
			if rest != answered {
				r.execSource(rest, outcomeNotAttempted, strptr("answered by "+answered))
			}
		}
		return
	}

	// route -n: main table only, which is exactly what §6.16 says it is
	// worth — kept for the case where /proc is unreadable and ifconfig still
	// answered (the same class of stripped toolset).
	out, ok := r.runCmd(cmdRouteN, "-n")
	if !ok {
		return
	}
	routes, malformed, err := parseRouteN(out)
	if err != nil {
		r.execSource(cmdRouteN, outcomeUnparsable, strptr(err.Error()))
		return
	}
	r.execSource(cmdRouteN, outcomeRead, strptr(
		execOut{routes: routes, malformed: malformed}.summary()))
	r.applyExecRoutes(routes, cmdRouteN, needV4, needV6, false)
}

// ---- execution -------------------------------------------------------------

// helper resolves a tier-3 helper the way §6.16 defines it: a capability
// check first (ctx.Exec.LookPath), then the gate that the helper exists
// *inside the audited root*. The gate is not decoration: LookPath walks the
// auditor's filesystem, which in a fixture root is not the audited tree (the
// vpn collector refuses the same trap for tailscaled) — without it a fixture
// run would execute the developer machine's `ip` and publish its addresses as
// the fixture's, which is exactly the leak the Live() gate closes for
// netlink.
func (r *run) helper(name string) (bool, string) {
	if r.ctx.Exec == nil {
		return false, "the probe has no exec runner"
	}
	foundInRoot := false
	if r.ctx.Config != nil {
		for _, dir := range r.ctx.Config.Exec.Path {
			if dir == "" {
				continue
			}
			if r.ctx.Root.Exists(path.Join(dir, name)) {
				foundInRoot = true
				break
			}
		}
	}
	if !foundInRoot {
		return false, "not present in the audited root"
	}
	if _, err := r.ctx.Exec.LookPath(name); err != nil {
		return false, "present in the audited root but not resolvable on the probe's PATH"
	}
	return true, ""
}

// execSource records one command's fate exactly once (first call wins): §6.16
// publishes one entry per consulted artifact, and a command inside two ladders
// must still appear once.
func (r *run) execSource(cmd, outcome string, detail *string) {
	if r.cmdDone == nil {
		r.cmdDone = map[string]bool{}
	}
	if r.cmdDone[cmd] {
		return
	}
	r.cmdDone[cmd] = true
	r.addArtifact(srcExec, outcome, strptr(cmd), detail)
}

// runCmd runs one helper under the runner's policy (explicit PATH, clean
// environment, deadline, output cap) and returns its stdout. Failures are
// recorded here — read versus unparsable belongs to the parser, which is the
// only part that can tell them apart.
func (r *run) runCmd(cmd string, args ...string) (string, bool) {
	if r.cmdDone[cmd] {
		return "", false // already consulted: its entry stands (§6.16)
	}
	name := strings.Fields(cmd)[0]
	avail, why := r.helper(name)
	if !avail {
		r.execSource(cmd, outcomeAbsent, strptr(why))
		return "", false
	}

	res, err := r.ctx.Exec.Run(r.ctx, name, args...)
	outCap := r.ctx.Exec.MaxOutput
	if outCap <= 0 {
		outCap = execx.DefaultMaxOutput
	}
	if res != nil && res.Truncated {
		// §6.16's budget: exec output is capped by the runner, and a fragment
		// of a table is not parsed — the sentence names our cap (rule 8).
		msg := fmt.Sprintf(
			"%s: output larger than the probe's %d-byte helper-output budget: not parsed (the lists are lower bounds)",
			cmd, outCap)
		r.execSource(cmd, outcomeFailed, strptr("output larger than the probe's helper-output cap: not parsed"))
		if !r.gapMentions("helper-output budget") {
			r.gaps = append(r.gaps, gap{code: engine.CodeBudget, msg: msg})
		}
		return "", false
	}
	if err != nil {
		r.execSource(cmd, outcomeFailed, strptr(execFailureDetail(err, res)))
		return "", false
	}
	return string(res.Stdout), true
}

// execFailureDetail is the first line of what the helper said, so the
// sources[] entry carries the helper's own words rather than a generic error.
func execFailureDetail(err error, res *execx.Result) string {
	if res != nil {
		if s := strings.TrimSpace(string(res.Stderr)); s != "" {
			return oneLine(s, 200)
		}
		if res.ExitCode != 0 {
			return fmt.Sprintf("exit status %d", res.ExitCode)
		}
	}
	return errReason(err)
}

// oneLine collapses text to its first line, capped — a detail is context, and
// a usage message is 40 lines of it.
func oneLine(s string, max int) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	runes := []rune(s)
	if len(runes) > max {
		return string(runes[:max]) + "…"
	}
	return s
}

// ---- merging ---------------------------------------------------------------

// applyExec folds one helper's answer into the collection. Interfaces only
// ever fill fields that are still null: /sys owns the link attributes, and an
// exec value must never overwrite a file value (§6.16 — sources are
// complementary, never averaged). Addresses are split by family, because the
// ladder's two facts have different owners: IPv4 comes from here, and IPv6
// only when /proc/net/if_inet6 could not answer.
//
// wantAddrs is false for the interface-set ladder, whose rungs exist to name
// interfaces and fill attributes: by the time that ladder runs, the address
// question is already owned by netlink (the ladder above was skipped because
// of it) or by the address ladder itself, and taking addresses from a second
// source would publish them twice.
func (r *run) applyExec(o execOut, cmd string, wantAddrs bool) {
	for i := range o.links {
		r.mergeExecLink(&o.links[i])
	}
	if len(o.links) > 0 {
		r.execAttrsOK = true
		r.execLinkSource = cmd
	}

	if !wantAddrs {
		return
	}
	var v4, v6 []address
	for _, a := range o.addrs {
		if a.Family == familyInet {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	if len(v4) > 0 {
		if cmd == cmdIfconfig {
			r.ifconfigUsed = true
		}
		r.appendAddrs(v4, cmd)
	}
	// /proc owns IPv6: when it answered, the helper's IPv6 entries would be a
	// second spelling of the same addresses.
	if !r.procV6Read && len(v6) > 0 {
		r.ipv6Source = srcExec
		r.appendAddrs(v6, cmd)
	}
}

// mergeExecLink fills the null fields of one interface, or adds it when no
// other tier carries its name at all.
func (r *run) mergeExecLink(l *execLink) {
	if l.Name == "" {
		return
	}
	known, ok := r.ifaces[l.Name]
	if !ok {
		in := &iface{
			Name:      l.Name,
			Index:     l.Index,
			Kind:      l.Kind,
			MAC:       l.MAC,
			MTU:       l.MTU,
			Operstate: l.Operstate,
			Flags:     l.Flags,
			FlagsRaw:  l.FlagsRaw,
			Master:    l.Master,
		}
		r.ifaces[l.Name] = in
		r.order = append(r.order, l.Name)
		if l.Index != nil {
			r.indexToName[*l.Index] = l.Name
		}
		return
	}
	fill := func(dst **int, src *int) {
		if *dst == nil && src != nil {
			*dst = src
		}
	}
	fillStr := func(dst **string, src *string) {
		if *dst == nil && src != nil {
			*dst = src
		}
	}
	fill(&known.Index, l.Index)
	fill(&known.MTU, l.MTU)
	fillStr(&known.MAC, l.MAC)
	fillStr(&known.Operstate, l.Operstate)
	fillStr(&known.Kind, l.Kind)
	fillStr(&known.Master, l.Master)
	fillStr(&known.FlagsRaw, l.FlagsRaw)
	if known.Flags == nil {
		known.Flags = l.Flags
	}
	if known.Index != nil {
		r.indexToName[*known.Index] = known.Name
	}
}

// applyExecRoutes keeps only the families /proc left unanswered, so a helper
// that dumps the whole table cannot duplicate the routes the files already
// published. `table all` is what makes every table visible (§6.16's
// tables_visible), whatever is kept from its output.
func (r *run) applyExecRoutes(routes []route, cmd string, needV4, needV6, tableAll bool) {
	if tableAll {
		r.execRouteTableAll = true
	}
	kept := make([]route, 0, len(routes))
	sawV4, sawV6 := false, false
	for _, rt := range routes {
		switch rt.Family {
		case familyInet:
			if !needV4 {
				continue
			}
			sawV4 = true
		default:
			if !needV6 {
				continue
			}
			sawV6 = true
		}
		kept = append(kept, rt)
	}
	if len(kept) > 0 {
		r.appendRoutes(kept, cmd)
		r.routesFromExec = true
	}
	if sawV4 {
		r.execRouteV4 = true
	}
	if sawV6 {
		r.execRouteV6 = true
	}
}
