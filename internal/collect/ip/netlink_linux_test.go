//go:build linux

package ip

import (
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// TestNetlinkAgainstTheLiveKernel is the only test that exercises the
// AF_NETLINK tier for real, and it exists because the tier is otherwise only
// reachable in production: enginetest roots are never live (§6.16's
// determinism rule), so this one runs on Linux — CI, or any developer machine
// — against "/" and asserts invariants rather than values, because hosts
// differ.
//
// The invariants are the contract: the link dump publishes an interface set
// with an index each, every index resolves back to a name (which is what lets
// /proc/net/if_inet6 attribute its addresses), and every sources[] entry
// carries an outcome.
func TestNetlinkAgainstTheLiveKernel(t *testing.T) {
	ctx := enginetest.Context(t, "/", enginetest.Options{})
	if !ctx.Root.Live() {
		t.Fatal("the root of this test must be live: netlink is gated on Live()")
	}

	r := &run{
		ctx:         ctx,
		sources:     []source{},
		ifaces:      map[string]*iface{},
		indexToName: map[int]string{},
	}
	r.readNetlink()

	var sawLink, sawAddr bool
	for _, s := range r.sources {
		if s.Source != srcNetlink {
			continue
		}
		switch deref(s.Value) {
		case nlLinkQuery:
			sawLink = true
		case nlAddrQuery:
			sawAddr = true
		}
		switch s.Outcome {
		case outcomeRead, outcomeFailed, outcomeDenied, outcomeAbsent:
		default:
			t.Errorf("netlink source %q has outcome %q, which is not an answer", deref(s.Value), s.Outcome)
		}
		if s.Path != nil {
			t.Errorf("netlink source carries a path (%q), want null", deref(s.Path))
		}
	}
	if !sawLink || !sawAddr {
		t.Fatalf("netlink sources = link:%v addr:%v, want both queries published", sawLink, sawAddr)
	}

	if len(r.ifaces) == 0 {
		t.Fatal("netlink listed no interfaces: the link dump did not read")
	}
	for name, in := range r.ifaces {
		if in.Index == nil || *in.Index <= 0 {
			t.Errorf("%s: index = %v, want a positive kernel index", name, in.Index)
			continue
		}
		if r.indexToName[*in.Index] != name {
			t.Errorf("%s: index %d does not resolve back to a name", name, *in.Index)
		}
		if in.MAC != nil && *in.MAC != normalizeMAC(*in.MAC) {
			t.Errorf("%s: mac %q is not normalised", name, *in.MAC)
		}
		if in.Flags == nil {
			t.Errorf("%s: flags = null, a source that reports flags must not publish null", name)
		}
	}
	if r.ipv4Source != srcNetlink && r.ipv4Source != "" {
		t.Errorf("ipv4Source = %q, want netlink (or empty when the dump failed)", r.ipv4Source)
	}
	for _, a := range r.addrs {
		if a.Dev == nil {
			t.Errorf("%s: a netlink address without an interface: %+v", a.Address, a)
		}
		if a.Source != srcNetlink {
			t.Errorf("%s: source = %q, want netlink", a.Address, a.Source)
		}
	}
}
