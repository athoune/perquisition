// Package ip answers what this host's IP configuration actually is: the
// interfaces, their addresses and the routing table — the facts `ip address
// list` and `ip route list` show — on a machine whose toolset is unknown ahead
// of time (SPECS.md §6.16).
//
// One structural fact shapes the whole collector: no file maps an IPv4 address
// to an interface. IPv6 has /proc/net/if_inet6, which carries the interface
// number; IPv4 has nothing. Crossing /proc/net/fib_trie with /proc/net/route
// would be an inference that is silently wrong with two interfaces on one
// prefix, an address alias or a VRF, so it is rejected here (SPECS.md §1.3):
// addresses are a flat list with a nullable `dev`, never nested under the
// interface they "belong" to, because nesting has nowhere to put the answer
// when attribution is unknown. An address whose interface no source could name
// makes the result partial — the hole is ours and it is named as ours.
//
// Sources are a ladder per fact, files first (SPECS.md §1.1):
//
//	interface set    /sys/class/net → AF_NETLINK → `ip link` → ifconfig -a
//	link attributes  /sys/class/net/<if>/ → (no tier 2) → ifconfig -a
//	IPv6 addresses   /proc/net/if_inet6 → AF_NETLINK → `ip`
//	IPv4 + dev       AF_NETLINK → `ip -j addr` → `-o` → plain → ifconfig -a
//	IPv4 without dev /proc/net/fib_trie (only when nothing above answered)
//	routes           /proc/net/route + /proc/net/ipv6_route → `ip … table all` → route -n
//
// AF_NETLINK is net.Interfaces()/net.Interface.Addrs() from the standard
// library: no dependency, no cgo, no command, no privilege. It is consulted
// only when ctx.Root.Live() is true, because it describes the *running*
// kernel — which is what keeps a fixture root from leaking the developer
// machine's addresses into a test assertion. The exec tier resolves a helper
// only inside the audited root, for the same reason.
//
// Every artifact that was consulted — and every rung skipped by a condition —
// lands in sources[] with a closed outcome (read, absent, denied, unparsable,
// not_attempted, failed), because a source that could not answer is a finding,
// not something to pass over in silence (SPECS.md §6.13).
//
// The verdict follows §6.16: ok when every consulted source has an outcome and
// no expected one failed; partial when an address carries `dev: null`, when
// ifconfig answered (its secondary addresses are invisible by construction),
// when a file was refused or when one of our own caps was hit; error not_found
// only when nothing answered at all. `tables_visible` is the disclosure about
// policy routing, never a degradation: a host that never configured a second
// table must not be reported as incomplete.
package ip

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// Budgets (SPECS.md §1.4, §6.16). Every cap is a var so a test can exercise
// it without a multi-megabyte fixture, exactly like the listings of §6.13.
var (
	maxInterfaces   = 512
	maxAddresses    = 4096
	maxRoutes       = 4096
	maxSysFileBytes = int64(4 << 10) // each /sys attribute file
	maxIfInet6Bytes = int64(1 << 20) // /proc/net/if_inet6
	maxRouteBytes   = int64(4 << 20) // each of /proc/net/route, ipv6_route
	maxFibTrieBytes = int64(8 << 20) // /proc/net/fib_trie
)

// The closed outcome vocabulary of sources[]. A source that could not answer
// says so; it is never omitted (SPECS.md §6.13).
const (
	outcomeRead         = "read"
	outcomeAbsent       = "absent"
	outcomeDenied       = "denied"
	outcomeUnparsable   = "unparsable"
	outcomeNotAttempted = "not_attempted"
	outcomeFailed       = "failed"
)

// The source families of sources[]. Paths are relative to the filesystem the
// source lives in (/sys for sysfs, /proc for proc, in the §6.8 sense) and null
// for netlink and exec: data must not carry absolute host paths that vary per
// run (AGENTS.md rule 5).
const (
	srcSysfs   = "sysfs"
	srcProc    = "proc"
	srcNetlink = "netlink"
	srcExec    = "exec"
)

// The address classes, derived from the address itself (SPECS.md §6.16). They
// are always present, because a derivation is a computation on data the
// collector already has — unlike `scope`, which a source must report.
const (
	classLoopback    = "loopback"
	classLinkLocal   = "link-local"
	classPrivate     = "private"
	classUniqueLocal = "unique-local"
	classGlobal      = "global"
	classMulticast   = "multicast"
)

const (
	familyInet  = "inet"
	familyInet6 = "inet6"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "ip",
		Summary:     "Interfaces, addresses and routes",
		RuntimeOnly: true,
		Privileged:  false,
		Priority:    10, // cheap identity: a few hundred short reads
	}
}

// data is the published payload (SPECS.md §6.16). Every slice is non-nil so an
// empty answer marshals as [] and never as null: "looked, none" and "never
// looked" must not share a representation.
type data struct {
	Interfaces []iface   `json:"interfaces"`
	Addresses  []address `json:"addresses"`
	Routes     []route   `json:"routes"`
	// TablesVisible names the routing tables this run could actually see:
	// ["main"] from /proc or route -n, ["all"] when an `ip … table all` exec
	// answered. It is the disclosure about policy routing, never a
	// degradation (§6.16): turning it into a partial would fire on every host
	// that never configured policy routing.
	TablesVisible []string `json:"tables_visible"`
	Sources       []source `json:"sources"`
}

// iface is one network interface. Every attribute is a pointer: the sysfs tier
// reads exactly ten files per interface, and a source that cannot express a
// field publishes null rather than a plausible default (§1.3).
type iface struct {
	Name string `json:"name"`
	// Index is the kernel interface number. sysfs does not carry it (§6.16's
	// ten-attribute list deliberately stops before ifindex), so it comes from
	// netlink or exec and stays null when neither answered.
	Index *int `json:"index"`
	// Type is the raw ARPHRD_* number, published whenever a source gives it,
	// so an unmapped kind is evidence rather than a hole.
	Type      *int    `json:"type"`
	Kind      *string `json:"kind"`
	MAC       *string `json:"mac"`
	MTU       *int    `json:"mtu"`
	Operstate *string `json:"operstate"`
	// Carrier is null when the kernel refuses the attribute (EINVAL or
	// EOPNOTSUPP, which virtual devices do) — "down" would be a claim about
	// the host we did not measure.
	Carrier  *bool    `json:"carrier"`
	Flags    []string `json:"flags"`
	FlagsRaw *string  `json:"flags_raw"`
	Master   *string  `json:"master"`
	// PeerIndex is the iflink of a veth or tunnel peer, published only when
	// this interface's own index is known and differs: iflink alone cannot
	// tell whether it names a peer or the interface itself.
	PeerIndex *int `json:"peer_index"`
	// Physical is the presence of the /sys/class/net/<if>/device symlink:
	// true when it is there, false when its absence was verified, null when
	// the check itself could not run. A symlink's absence is positive
	// knowledge (the device has no parent device), not an unknown — §6.16's
	// "null when the attribute or the symlink is absent" cannot mean
	// otherwise here, or `physical` would have no false value at all and
	// Phase 2 could never tell a virtual device from an unread one.
	Physical *bool `json:"physical"`

	// iflink is /sys/class/net/<if>/iflink, read with the other sysfs
	// attributes and only meaningful once an index exists. Never published:
	// it is published as peer_index instead, which is the fact that
	// distinguishes a peer from the interface itself.
	iflink *int
}

// address is one interface address, flat and with a nullable dev on purpose
// (SPECS.md §6.16): an unknown attribution is published as unknown, never by
// nesting the address under an interface it was merely inferred to sit on.
type address struct {
	Dev     *string `json:"dev"`
	Family  string  `json:"family"`
	Address string  `json:"address"`
	// Prefixlen is null when the source does not report the configured
	// prefix: /proc/net/fib_trie shows each address as a /32 *local route*,
	// a statement about the kernel's forwarding plane rather than about the
	// interface's prefix, and publishing 32 here would claim a subnet the
	// kernel never configured.
	Prefixlen *int   `json:"prefixlen"`
	Class     string `json:"class"`
	// Scope is the kernel's RT_SCOPE, present only when a source reports it
	// (null for IPv4 from /proc and from netlink, which have no such column).
	Scope *string `json:"scope"`
	// Flags is null when the source cannot express address flags (netlink
	// has no address-flag word, fib_trie has no column), [] when looked and
	// none.
	Flags    []string `json:"flags"`
	FlagsRaw *string  `json:"flags_raw"`
	Source   string   `json:"source"`

	// ifIndex is /proc/net/if_inet6's interface number, resolved to Dev
	// before publication. Never published: it is kernel-internal state that
	// changes across boots, and §1.6 forbids exactly that kind of value.
	ifIndex *int
}

// route is one entry of the routing table. `destination` is the network
// address in canonical form — the default route is 0.0.0.0 or :: with
// prefixlen 0, never the string "default" mixed into an address column.
type route struct {
	Family      string   `json:"family"`
	Table       string   `json:"table"`
	Destination string   `json:"destination"`
	Prefixlen   int      `json:"prefixlen"`
	Gateway     *string  `json:"gateway"`
	Dev         *string  `json:"dev"`
	Metric      *int     `json:"metric"`
	Flags       []string `json:"flags"`
	FlagsRaw    *string  `json:"flags_raw"`
	Type        *string  `json:"type"`
	Source      string   `json:"source"`
}

// source is one consulted artifact. Value and Detail are always present in the
// JSON (null when unused): an omitted field reads as "not consulted", which is
// exactly the silent gap the spec forbids (SPECS.md §6.13).
type source struct {
	Source  string  `json:"source"`
	Path    *string `json:"path"`
	Outcome string  `json:"outcome"`
	Value   *string `json:"value"`
	Detail  *string `json:"detail"`
}

// gap is one reason the result cannot be `ok`. Gaps carry their own code so
// the verdict can pick the most actionable one: a refusal the operator can
// retry as root outranks a budget they cannot change, which outranks a hole
// they can only read about.
type gap struct {
	code engine.Code
	msg  string
}

// run carries one collection. All state is per-call: the collector itself is
// shared by the registry and must stay stateless.
type run struct {
	ctx *engine.Context

	sources []source
	gaps    []gap
	notes   []string

	ifaces map[string]*iface
	order  []string // first-seen order, replaced by sorted order at the end
	addrs  []address
	routes []route

	// Per-fact answers. A fact no source answered is a gap; a fact answered
	// by a lesser tier keeps its `source` and may still be partial.
	sysfsListFailed   bool   // /sys/class/net did not list the interfaces
	procV6Read        bool   // /proc/net/if_inet6 answered IPv6
	procV6Absent      bool   // no /proc/net/if_inet6: "no IPv6 on this kernel"
	procRouteOK       bool   // /proc/net/route answered IPv4 routes
	procV6RouteOK     bool   // /proc/net/ipv6_route answered IPv6 routes
	routesFromExec    bool   // a helper answered the routing table
	execRouteTableAll bool   // and it was `ip … table all`, so every table is visible
	ipv4Source        string // netlink | exec | proc: who answers IPv4
	ipv6Source        string // proc | netlink | exec: who answers IPv6

	// Exec-tier state (SPECS.md §6.16).
	cmdDone        map[string]bool // one sources[] entry per command, ever
	ifconfigUsed   bool            // IPv4 came from ifconfig: lossy by construction
	execAttrsOK    bool            // a helper answered the link attributes
	execLinkSource string          // and it was this command
	execRouteV4    bool            // a helper answered the IPv4 routes
	execRouteV6    bool            // and the IPv6 ones

	// carrierUnknown collects the interfaces whose carrier attribute could
	// not be measured, for the one note §6.16 asks for (a count, never a
	// claim that the device is down).
	carrierUnknown []string

	// indexToName maps kernel interface numbers to names across every tier
	// that carries an index, because /proc/net/if_inet6 names only the
	// number (§6.16).
	indexToName map[int]string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	// The engine already skips RuntimeOnly collectors in --root mode; this
	// guard keeps a direct call (a test, a future caller) honest too.
	if ctx.Offline {
		return engine.Skipped(engine.CodeOffline, "offline mode: runtime data unavailable")
	}

	r := &run{
		ctx:         ctx,
		sources:     []source{},
		ifaces:      map[string]*iface{},
		cmdDone:     map[string]bool{},
		indexToName: map[int]string{},
	}

	r.readSysfs()
	r.readIfInet6()
	r.readNetlink()
	r.readProcRoutes()
	r.execAddrLadder()
	r.execLinkLadder()
	// Tier 1 of "IPv4 address without dev" is only worth consulting when the
	// tiers of "IPv4 address with dev" left nothing behind: fib_trie would
	// publish the same addresses without an interface, and two entries for
	// one address are a duplicate, not a cross-check — sources are
	// complementary, never averaged (§6.16).
	if !r.ipv4Attributed() {
		r.readFibTrie()
	} else {
		// The tier ladder decided not to consult it: publish the condition, so
		// a consumer can tell "fib_trie would only repeat what an attributed
		// source already said" from "fib_trie was forgotten" (§6.13).
		r.addSource(srcProc, "net/fib_trie", outcomeNotAttempted, nil, strptr(fmt.Sprintf(
			"the %s tier answered the IPv4 attribution: fib_trie would publish the same addresses without an interface",
			r.ipv4Source)))
	}
	r.execRouteLadder()

	r.finalize()
	return r.finish()
}

// ipv4Attributed reports whether a source answered the IPv4-with-dev fact.
// It stays false until such a source read successfully, which is exactly when
// fib_trie must be consulted to publish the attribution hole.
func (r *run) ipv4Attributed() bool {
	return r.ipv4Source != "" && r.ipv4Source != srcProc
}

// finalize resolves everything that depends on more than one source: the
// peer_index decision (sysfs carries iflink, but not the index it must be
// compared against) and the /proc/net/if_inet6 addresses, whose dev is an
// interface *number* that only another tier can turn into a name.
func (r *run) finalize() {
	for _, name := range r.order {
		iface := r.ifaces[name]
		if iface == nil || iface.Index == nil || iface.iflink == nil {
			continue
		}
		// iflink alone cannot tell a peer from the interface itself, so it
		// becomes peer_index only when it differs from the index we know.
		if *iface.iflink != *iface.Index {
			iface.PeerIndex = intPtr(*iface.iflink)
		}
	}

	var v4holes, v6holes []string
	for i := range r.addrs {
		a := &r.addrs[i]
		if a.Dev != nil {
			continue
		}
		if a.ifIndex != nil {
			if name, ok := r.indexToName[*a.ifIndex]; ok {
				dev := name
				a.Dev = &dev
				continue
			}
		}
		switch a.Family {
		case familyInet:
			v4holes = append(v4holes, a.Address)
		default:
			v6holes = append(v6holes, a.Address)
		}
	}
	if len(v4holes) > 0 {
		r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete, msg: fmt.Sprintf(
			"%d IPv4 address(es) carry no interface attribution (%s): no file maps an IPv4 address to an interface, and the tiers that could name one did not answer",
			len(v4holes), noteCap(v4holes, 3))})
	}
	if len(v6holes) > 0 {
		r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete, msg: fmt.Sprintf(
			"%d IPv6 address(es) name an interface index no consulted source resolves to a name (%s)",
			len(v6holes), noteCap(v6holes, 3))})
	}
}

// finish turns the collected facts into a status. The order of the verdict
// rules is fixed by §6.16: a refusal the operator can act on outranks our own
// budget, which outranks an attribution hole, and `error` is reserved for the
// case where nothing answered at all.
func (r *run) finish() *engine.Result {
	out := data{
		Interfaces:    []iface{},
		Addresses:     []address{},
		Routes:        []route{},
		TablesVisible: []string{},
		Sources:       r.sources,
	}
	for _, name := range r.order {
		if iface := r.ifaces[name]; iface != nil {
			out.Interfaces = append(out.Interfaces, *iface)
		}
	}
	out.Addresses = r.addrs
	if out.Addresses == nil {
		out.Addresses = []address{}
	}
	out.Routes = r.routes
	if out.Routes == nil {
		out.Routes = []route{}
	}
	out.TablesVisible = r.tablesVisible()

	sortIfaces(out.Interfaces)
	sortAddresses(out.Addresses)
	sortRoutes(out.Routes)
	sortSources(out.Sources)

	if !r.anyRead() {
		return engine.Failed(engine.CodeNotFound,
			"nothing answered: no interface set, no address table and no routing table could be read on this host", nil)
	}

	r.collectFactGaps()
	res := r.verdict(out)
	seen := map[string]bool{}
	if res.Error != nil {
		seen[res.Error.Message] = true
	}
	for _, g := range r.gaps {
		if seen[g.msg] {
			continue
		}
		seen[g.msg] = true
		res = res.WithNote(g.msg)
	}
	for _, n := range r.notes {
		res = res.WithNote(n)
	}
	return res
}

// anyRead reports whether at least one artifact answered. The empty root of
// the conformance suite has none, and that is `error`/`not_found`, not an
// empty `ok` (SPECS.md §6.16).
func (r *run) anyRead() bool {
	for _, s := range r.sources {
		if s.Outcome == outcomeRead {
			return true
		}
	}
	return false
}

// collectFactGaps adds the gap for a fact no source answered at all. It runs
// once the sources are in, so it can name the fact rather than the file.
func (r *run) collectFactGaps() {
	if len(r.ifaces) == 0 {
		r.gaps = append(r.gaps, gap{
			code: engine.CodeIncomplete,
			msg:  "no interface could be enumerated: /sys/class/net lists none and no other tier carries interface names",
		})
	}
	// The interface set came from a fallback tier: the attributes have lost
	// their owner. A refusal of /sys/class/net already speaks for itself
	// (permission first, and the message would only be repeated here).
	if r.sysfsListFailed && len(r.ifaces) > 0 && !r.gapMentions("class/net") {
		r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete, msg: fmt.Sprintf(
			"/sys/class/net did not answer: physical is null on all %d interfaces, and operstate, carrier and type are only as complete as the fallback tier that named them",
			len(r.ifaces))})
	}
	if r.ipv4Source == "" {
		r.gaps = append(r.gaps, gap{
			code: engine.CodeIncomplete,
			msg:  "IPv4 addresses could not be read: no source answered for them on this host",
		})
	}
	if !r.ipv6Answered() {
		r.gaps = append(r.gaps, gap{
			code: engine.CodeIncomplete,
			msg:  "IPv6 addresses could not be read: /proc/net/if_inet6 did not answer and no other tier carries them",
		})
	}
	// A family's routes are expected exactly when the host has addresses of
	// that family: a kernel without IPv4 (or without IPv6) answers `absent`
	// for the file, and "nothing to route" is not a gap — while a host that
	// *does* hold addresses and got no table from any tier is incomplete, and
	// the absence of /proc/net/if_inet6 says nothing about it (that file can
	// be gone while another source publishes IPv6 addresses).
	if !r.procRouteOK && !r.execRouteV4 && !r.gapMentions("net/route") &&
		hasFamily(r.addrs, familyInet) {
		r.gaps = append(r.gaps, gap{
			code: engine.CodeIncomplete,
			msg:  "IPv4 routes could not be read: /proc/net/route did not answer and no helper carried them",
		})
	}
	if !r.procV6RouteOK && !r.execRouteV6 && !r.gapMentions("net/ipv6_route") &&
		hasFamily(r.addrs, familyInet6) {
		r.gaps = append(r.gaps, gap{
			code: engine.CodeIncomplete,
			msg:  "IPv6 routes could not be read: /proc/net/ipv6_route did not answer and no helper carried them",
		})
	}
	// §6.16's lossy tier: ifconfig reads SIOCGIFADDR and shows one address per
	// family per interface, so a run whose IPv4 addresses come from it can
	// never be ok — the secondary addresses are invisible by construction.
	if r.ifconfigUsed {
		r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete,
			msg: "IPv4 addresses came from ifconfig: it shows one address per family per interface, so secondary addresses are invisible by construction, and a run from this tier can never be ok"})
	}
}

// hasFamily reports whether any address of that family was published — the
// condition under which that family's routing table is expected to exist.
func hasFamily(list []address, family string) bool {
	for _, a := range list {
		if a.Family == family {
			return true
		}
	}
	return false
}

// gapMentions reports whether a gap already names this path or marker, so a
// refusal or a budget is reported once, not twice.
func (r *run) gapMentions(sub string) bool {
	for _, g := range r.gaps {
		if strings.Contains(g.msg, sub) {
			return true
		}
	}
	return false
}

// appendAddrs adds a batch of addresses behind §6.16's budget. Over the cap
// the list stops growing and the gap names *our* cap: the published count is
// then a lower bound, never a claim about how many addresses the host has
// (AGENTS.md rule 8). The gap is recorded once, however many sources hit it.
func (r *run) appendAddrs(batch []address, origin string) int {
	room := maxAddresses - len(r.addrs)
	if room < 0 {
		room = 0
	}
	dropped := 0
	if len(batch) > room {
		dropped = len(batch) - room
		if !r.gapMentions("address budget") {
			r.gaps = append(r.gaps, gap{code: engine.CodeBudget, msg: fmt.Sprintf(
				"%s: %d address(es) over the probe's %d-address budget were not published: the address list is a lower bound",
				origin, dropped, maxAddresses)})
		}
		batch = batch[:room]
	}
	r.addrs = append(r.addrs, batch...)
	return dropped
}

// appendRoutes adds a batch of routes behind §6.16's route budget, with the
// same rule: over the cap, the list is a lower bound and the sentence names
// our limit.
func (r *run) appendRoutes(batch []route, origin string) {
	room := maxRoutes - len(r.routes)
	if room < 0 {
		room = 0
	}
	if len(batch) > room {
		if !r.gapMentions("route budget") {
			r.gaps = append(r.gaps, gap{code: engine.CodeBudget, msg: fmt.Sprintf(
				"%s: %d route(s) over the probe's %d-route budget were not published: the route list is a lower bound",
				origin, len(batch)-room, maxRoutes)})
		}
		batch = batch[:room]
	}
	r.routes = append(r.routes, batch...)
}

// ipv6Answered reports whether some tier answered the IPv6 question. The
// absence of /proc/net/if_inet6 is an answer ("no IPv6 on this kernel"), not a
// gap — §6.13's line between `unknown` and `not_found`.
func (r *run) ipv6Answered() bool {
	return r.procV6Read || r.procV6Absent || r.ipv6Source != ""
}

// verdict picks the status. Permission first (retrying as root is an action),
// then our own budget, then the holes we can only disclose. The chosen gap
// becomes the result's Error; every other gap follows as a note.
func (r *run) verdict(out data) *engine.Result {
	// Permission first (retrying as root is an action), then our own budget,
	// then the holes we can only disclose.
	priority := []engine.Code{
		engine.CodePermission, // a file the audit needed was refused
		engine.CodeBudget,     // one of our own caps stopped a read
		engine.CodeIncomplete, // usable data with a named hole
	}
	for _, code := range priority {
		for _, g := range r.gaps {
			if g.code == code {
				return engine.Partial(code, g.msg, out)
			}
		}
	}
	return engine.OK(out)
}

func (r *run) tablesVisible() []string {
	switch {
	case r.execRouteTableAll:
		return []string{"all"}
	case r.procRouteOK || r.procV6RouteOK || r.routesFromExec:
		return []string{"main"}
	default:
		return []string{}
	}
}

// addSource appends one consulted *file* artifact. File sources always carry a
// root-relative path (§6.8).
func (r *run) addSource(sourceName, path, outcome string, value, detail *string) {
	p := path
	r.sources = append(r.sources, source{
		Source:  sourceName,
		Path:    &p,
		Outcome: outcome,
		Value:   value,
		Detail:  detail,
	})
}

// addArtifact appends one consulted artifact that has no path — the netlink
// queries and the helper commands. Their Path is null, and their Value carries
// the artifact's identity instead ("RTM_GETADDR", "ip -j addr"), so two
// pathless entries of one family stay distinguishable (§6.16).
func (r *run) addArtifact(sourceName, outcome string, value, detail *string) {
	r.sources = append(r.sources, source{
		Source:  sourceName,
		Path:    nil,
		Outcome: outcome,
		Value:   value,
		Detail:  detail,
	})
}

// addErrSource records a file that could not be read. Absence is an answer;
// a refusal or a failure is a gap, named after the file and never after the
// host (AGENTS.md rule 8).
func (r *run) addErrSource(sourceName, path string, err error) {
	out := outcomeOf(err)
	r.addSource(sourceName, path, out, nil, detailOf(err))
	switch out {
	case outcomeAbsent, outcomeRead:
	default:
		code := engine.CodeIncomplete
		if out == outcomeDenied {
			code = engine.CodePermission
		}
		r.gaps = append(r.gaps, gap{code: code, msg: fmt.Sprintf(
			"%s could not be read (%s): the fact it owns is incomplete", path, out)})
	}
}

// addBudgetSource records a read our own cap stopped. The sentence names the
// limit as ours, because blaming the host for a budget we imposed is the bug
// this spec has already fixed four times (AGENTS.md rule 8).
func (r *run) addBudgetSource(sourceName, path, detail string) {
	r.addSource(sourceName, path, outcomeFailed, nil, &detail)
	r.gaps = append(r.gaps, gap{code: engine.CodeBudget, msg: path + ": " + detail})
}

// addUnparsableSource records a file that was read but not understood. The
// gap says so instead of publishing a partial parse as if it were the truth.
func (r *run) addUnparsableSource(sourceName, path, detail string) {
	r.addSource(sourceName, path, outcomeUnparsable, nil, &detail)
	r.gaps = append(r.gaps, gap{code: engine.CodeIncomplete, msg: path + ": " + detail})
}

// addNote records context that is not a verdict reason (a kernel refusal we
// measured, a disagreement between two sources).
func (r *run) addNote(msg string) { r.notes = append(r.notes, msg) }

// Sorting (SPECS.md §1.6). Every comparison is total, including the tie-breaks
// the spec does not spell out, which are exactly the ones a map iteration or a
// source's own ordering would randomise.

func sortIfaces(list []iface) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		// Interfaces are ordered by index; one without an index (a source
		// that cannot express it) sorts last, then by name.
		switch {
		case a.Index != nil && b.Index != nil:
			if *a.Index != *b.Index {
				return *a.Index < *b.Index
			}
		case a.Index != nil:
			return true
		case b.Index != nil:
			return false
		}
		return a.Name < b.Name
	})
}

func sortAddresses(list []address) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		// (dev, family, address, prefixlen) with a null dev first.
		switch {
		case a.Dev == nil && b.Dev != nil:
			return true
		case a.Dev != nil && b.Dev == nil:
			return false
		case a.Dev != nil && b.Dev != nil && *a.Dev != *b.Dev:
			return *a.Dev < *b.Dev
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		switch {
		case a.Prefixlen == nil && b.Prefixlen != nil:
			return true
		case a.Prefixlen != nil && b.Prefixlen == nil:
			return false
		case a.Prefixlen != nil && b.Prefixlen != nil && *a.Prefixlen != *b.Prefixlen:
			return *a.Prefixlen < *b.Prefixlen
		}
		return a.Source < b.Source
	})
}

func sortRoutes(list []route) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Prefixlen != b.Prefixlen {
			return a.Prefixlen > b.Prefixlen // longest prefix first
		}
		if a.Destination != b.Destination {
			return a.Destination < b.Destination
		}
		// A route whose source has no metric column sorts first; a measured
		// metric of 0 is data and outranks a missing one.
		switch {
		case a.Metric != nil && b.Metric != nil:
			if *a.Metric != *b.Metric {
				return *a.Metric < *b.Metric
			}
		case a.Metric != nil:
			return false
		case b.Metric != nil:
			return true
		}
		switch {
		case a.Dev == nil && b.Dev != nil:
			return true
		case a.Dev != nil && b.Dev == nil:
			return false
		case a.Dev != nil && b.Dev != nil && *a.Dev != *b.Dev:
			return *a.Dev < *b.Dev
		}
		return a.Table < b.Table
	})
}

// sortSources orders by (source, path, value, outcome). The spec fixes the
// first two; the rest are tie-breaks so the order is total even for the exec
// and netlink families, whose path is always null.
func sortSources(list []source) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		switch {
		case a.Path != nil && b.Path != nil:
			if *a.Path != *b.Path {
				return *a.Path < *b.Path
			}
		case a.Path != nil:
			return false
		case b.Path != nil:
			return true
		}
		if av, bv := deref(a.Value), deref(b.Value); av != bv {
			return av < bv
		}
		if a.Outcome != b.Outcome {
			return a.Outcome < b.Outcome
		}
		return deref(a.Detail) < deref(b.Detail)
	})
}

// classify derives the address class from the address itself. It is a
// computation on data the collector already has, which is why it is always
// present while `scope` is not (§6.16).
func classify(s string, family string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return classGlobal
	}
	if family == familyInet6 {
		switch {
		case ip.IsLoopback():
			return classLoopback
		case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
			return classLinkLocal
		case ip.IsMulticast():
			return classMulticast
		case ip.To4() == nil && len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc:
			// Unique local addresses are fc00::/7. net.IP has no helper for
			// it, and IsPrivate() only knows the RFC 1918 ranges.
			return classUniqueLocal
		default:
			return classGlobal
		}
	}
	switch {
	case ip.IsLoopback():
		return classLoopback
	case ip.IsMulticast():
		return classMulticast
	case ip.IsLinkLocalUnicast():
		return classLinkLocal
	case ip.IsPrivate():
		return classPrivate
	default:
		return classGlobal
	}
}

// prefixLen reads a prefix from an address/mask pair that may be in 4-byte or
// 16-byte form (SPECS.md §6.16): `net` returns IPv4 addresses in either form
// with a mask in the matching form, and Mask.Size() on a 16-byte mask for a
// 4-byte address yields 120 where the truth is 24. The mask is normalised
// through To4() and its *last four bytes* first, and both forms are covered by
// tests, because a plausible wrong prefix is worse than a missing one (§1.3).
// A mask the kernel cannot express as a prefix yields false, and the published
// prefixlen stays null.
func prefixLen(ip net.IP, mask net.IPMask) (int, bool) {
	if ip.To4() != nil {
		m := mask
		if len(m) == net.IPv6len {
			m = m[net.IPv6len-net.IPv4len:]
		}
		if len(m) != net.IPv4len {
			return 0, false
		}
		ones, bits := m.Size()
		if bits != net.IPv4len*8 {
			return 0, false // non-contiguous: not a prefix (§1.3)
		}
		return ones, true
	}
	if len(mask) != net.IPv6len {
		return 0, false
	}
	ones, bits := mask.Size()
	if bits != net.IPv6len*8 {
		return 0, false
	}
	return ones, true
}

// flagNameAliases maps the words sources spell differently from the IFF name
// onto it. Only spellings that really occur are listed: an alias table is a
// vocabulary decision, and one entry that does not occur costs nothing while
// one that does and is missing silently drops a flag.
var flagNameAliases = map[string]string{
	"point_to_point": "pointopoint", // ifconfig-style "point-to-point"
}

// flagBitsFromNames maps source-printed flag words (UP, lower_up, multicast…)
// onto the IFF bit set the published arrays are ordered by, so every source
// yields the same vocabulary in the same order. An unknown word contributes
// nothing and is not an error: the source's raw form stays in flags_raw.
func flagBitsFromNames(names []string) uint64 {
	bits := uint64(0)
	for _, n := range names {
		n = strings.ReplaceAll(strings.TrimSpace(n), "-", "_")
		if alias, ok := flagNameAliases[strings.ToLower(n)]; ok {
			n = alias
		}
		for _, b := range iffBits {
			if strings.EqualFold(n, b.name) {
				bits |= b.bit
			}
		}
	}
	return bits
}

// iffFromNames renders source-printed flag names in §6.16's canonical order.
// Display-only tokens such as iproute2's NO-CARRIER are dropped on purpose:
// they are not bits, and the absence of "running" already says what they say.
func iffFromNames(names []string) []string {
	return decodeIFF(flagBitsFromNames(names))
}

// normalizeMAC lowercases a hardware address so one interface cannot have two
// spellings of one field across sources (§6.13 publishes disagreements, it
// does not invent them).
func normalizeMAC(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + ('a' - 'A')
		}
	}
	return string(out)
}

// outcomeOf maps an error onto the closed outcome vocabulary.
func outcomeOf(err error) string {
	switch {
	case err == nil:
		return outcomeRead
	case errors.Is(err, fs.ErrNotExist):
		return outcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return outcomeDenied
	default:
		return outcomeFailed
	}
}

// detailOf is the cause alone, without the path the source entry already
// carries root-relative.
func detailOf(err error) *string {
	s := errReason(err)
	if errors.Is(err, fs.ErrNotExist) {
		s = "does not exist"
	}
	if errors.Is(err, fs.ErrPermission) {
		s = "permission denied"
	}
	return &s
}

// errReason is the cause an error carries, without its path. A deadline is
// named as a deadline: "signal: killed" would blame the host for our timeout.
func errReason(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		if rest := strings.TrimSpace(msg[i+2:]); rest != "" {
			return rest
		}
	}
	return msg
}

func strptr(s string) *string { return &s }

func intPtr(v int) *int { return &v }

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// noteCap joins a list for a note or a gap message, capped: notes are context,
// and a list of 4096 addresses is data — it is already in `data`.
func noteCap(list []string, max int) string {
	if max < 1 {
		max = 1
	}
	if len(list) <= max {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:max], ", ") + fmt.Sprintf(" and %d more", len(list)-max)
}
