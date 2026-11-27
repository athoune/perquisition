package vpn

import (
	"fmt"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func wireGuard(t *testing.T, d data) instance {
	t.Helper()
	if len(d.Technologies) != 1 {
		t.Fatalf("technologies = %s, want exactly wireguard", enginetest.JSON(t, d.Technologies))
	}
	tech := d.Technologies[0]
	if tech.Product != productWireGuard {
		t.Fatalf("product = %q, want %q", tech.Product, productWireGuard)
	}
	if len(tech.Instances) != 1 {
		t.Fatalf("instances = %s, want exactly one", enginetest.JSON(t, tech.Instances))
	}
	return tech.Instances[0]
}

// TestWireGuardInstance covers the normal case: a wg-quick file, one peer with
// an endpoint, and a device the kernel has.
func TestWireGuardInstance(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/wireguard/wg0.conf":  wgConf,
		"/proc/net/dev":            procNetDev("wg0"),
		"/sys/class/net/wg0/flags": "0x1003",
	}, enginetest.Options{})

	inst := wireGuard(t, d)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if inst.Name != "wg0" || inst.Interface == nil || *inst.Interface != "wg0" {
		t.Fatalf("name/interface = %q/%v, want wg0/wg0", inst.Name, inst.Interface)
	}
	if inst.State != stateUp {
		t.Fatalf("state = %q, want up", inst.State)
	}
	if got := strings.Join(inst.Evidence, ","); got != "config,proc" {
		t.Fatalf("evidence = %q, want config,proc", got)
	}
	if inst.Listen == nil || inst.Listen.Proto != "udp" || inst.Listen.Port != 51820 {
		t.Fatalf("listen = %v, want udp/51820", inst.Listen)
	}
	if inst.Role != rolePeer {
		t.Fatalf("role = %q, want %q (a port and a reachable peer)", inst.Role, rolePeer)
	}
	if inst.RoleEvidence == nil {
		t.Fatal("role_evidence is null: a verdict never travels alone")
	}
	if inst.PeerCount == nil || *inst.PeerCount != 1 || len(inst.Peers) != 1 {
		t.Fatalf("peer_count/peers = %v/%d, want 1/1", inst.PeerCount, len(inst.Peers))
	}
	p := inst.Peers[0]
	if p.Endpoint == nil || *p.Endpoint != "203.0.113.7:51820" {
		t.Fatalf("endpoint = %v", p.Endpoint)
	}
	if got := strings.Join(p.AllowedIPs, ","); got != "10.8.0.2/32,10.9.0.0/24" {
		t.Fatalf("allowed_ips = %q, want sorted", got)
	}
	if p.PublicKeyPrefix == nil || len(*p.PublicKeyPrefix) != keyPrefixLen {
		t.Fatalf("public_key_prefix = %v, want %d characters", p.PublicKeyPrefix, keyPrefixLen)
	}
	if got := strings.Join(inst.ConfigPaths, ","); got != "etc/wireguard/wg0.conf" {
		t.Fatalf("config_paths = %q, want a root-relative path", got)
	}
}

// TestWireGuardConfiguredButDown: the configuration names wg0 and the kernel
// has no such device. That is a finding ("declared, not mounted"), not an
// error: the status stays ok and the state says down.
func TestWireGuardConfiguredButDown(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/wireguard/wg0.conf": wgConf,
		"/proc/net/dev":           procNetDev("lo"),
	}, enginetest.Options{})

	inst := wireGuard(t, d)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a stopped tunnel is a fact, not a failure", res.Status, res.Error)
	}
	if inst.State != stateDown {
		t.Fatalf("state = %q, want down", inst.State)
	}
	if got := strings.Join(inst.Evidence, ","); got != "config" {
		t.Fatalf("evidence = %q, want config only", got)
	}
}

// TestWireGuardModuleOnly: the kernel side is loaded and no configuration
// exists. The product is installed, not configured, and says so.
func TestWireGuardModuleOnly(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/proc/net/dev":                procNetDev(),
		"/sys/module/wireguard/refcnt": "0\n",
	}, enginetest.Options{})

	tech := d.Technologies[0]
	if !tech.Installed || tech.Configured {
		t.Fatalf("installed/configured = %v/%v, want true/false", tech.Installed, tech.Configured)
	}
	if len(tech.Instances) != 0 {
		t.Fatalf("instances = %s, want none", enginetest.JSON(t, tech.Instances))
	}
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
}

// TestWireGuardPeerBudget: the cap must truncate the list, keep the declared
// count, and name our budget rather than blaming the host.
func TestWireGuardPeerBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("[Interface]\nListenPort = 51820\nPrivateKey = " + confidentialKey + "\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = peer%03dAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 198.51.100.%d:51820\n", i, i%256)
	}

	res, d := collect(t, map[string]string{
		"/etc/wireguard/big.conf": b.String(),
		"/proc/net/dev":           procNetDev(),
	}, enginetest.Options{})

	inst := wireGuard(t, d)
	if len(inst.Peers) != 256 {
		t.Fatalf("peers = %d, want the 256 cap", len(inst.Peers))
	}
	if !inst.PeersTruncated {
		t.Fatal("peers_truncated is false, want true")
	}
	if inst.PeerCount == nil || *inst.PeerCount != 300 {
		t.Fatalf("peer_count = %v, want the declared 300", inst.PeerCount)
	}
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "our budget") {
		t.Fatalf("message = %q, want it to name our own budget", res.Error.Message)
	}
}

// TestForeignConfIsNotAnInstance: a *.conf without a WireGuard section is not
// a tunnel, and reporting it as an empty instance would be an invented fact.
func TestForeignConfIsNotAnInstance(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/wireguard/notes.conf":    "# nothing here\njust some prose\n",
		"/proc/net/dev":                procNetDev(),
		"/sys/module/wireguard/refcnt": "0\n",
	}, enginetest.Options{})

	if len(d.Technologies[0].Instances) != 0 {
		t.Fatalf("instances = %s, want none", enginetest.JSON(t, d.Technologies[0].Instances))
	}
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "not a WireGuard configuration") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want one saying the file is not a WireGuard configuration", res.Notes)
	}
}
