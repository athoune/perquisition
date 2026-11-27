package vpn

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// kitchenSink is one host running all four products, each with a secret that
// must not survive the trip.
func kitchenSink() map[string]string {
	return map[string]string{
		"/etc/wireguard/wg0.conf":             wgConf,
		"/etc/openvpn/server.conf":            openvpnServer,
		"/etc/openvpn/ccd/alice":              "ifconfig-push 10.8.0.2 255.255.255.0\n",
		"/etc/ipsec.conf":                     ipsecResponder,
		"/etc/ipsec.secrets":                  "%any SENTINEL-IPSEC-PSK\n",
		"/etc/default/tailscaled":             "FLAGS=\"--login-server=https://hs.example.org\"\n",
		"/var/lib/tailscale/tailscaled.state": nodeKeySentinel + "\n",
		"/proc/net/dev":                       procNetDev("wg0", "tun0", "tailscale0"),
		"/sys/class/net/wg0/flags":            "0x1003",
		"/sys/class/net/tun0/flags":           "0x1003",
		"/sys/class/net/tailscale0/flags":     "0x1003",
	}
}

// TestAllProductsTogether: four ladders, one envelope. The products are
// sorted, every secret stays out, and two runs produce identical bytes.
func TestAllProductsTogether(t *testing.T) {
	res, d := collect(t, kitchenSink(), enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if len(d.Technologies) != 4 {
		t.Fatalf("technologies = %d, want 4", len(d.Technologies))
	}
	want := []string{productIPsec, productOpenVPN, productTailscale, productWireGuard}
	for i, product := range want {
		if d.Technologies[i].Product != product {
			t.Fatalf("technologies[%d] = %q, want %q (sorted by product)",
				i, d.Technologies[i].Product, product)
		}
		if size := len(d.Technologies[i].Instances); size == 0 {
			t.Fatalf("%s has no instance", product)
		}
	}

	out := enginetest.JSON(t, res.Data)
	for _, secret := range []string{
		confidentialKey,
		confidentialPSK,
		nodeKeySentinel,
		"SENTINEL-IPSEC-PSK",
		"alice",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("%q leaked with four products in play", secret)
		}
	}

	_, twice := collect(t, kitchenSink(), enginetest.Options{})
	if a, b := enginetest.JSON(t, d), enginetest.JSON(t, twice); a != b {
		t.Fatalf("two runs differ:\n%s\n---\n%s", a, b)
	}
}

// TestOfflineKeepsTheConfiguration: --root has no kernel, so all four ladders
// answer from files and every state is unknown. The status stays ok — only a
// skip would be worse than an answer (SPECS.md §6.15).
func TestOfflineKeepsTheConfiguration(t *testing.T) {
	files := kitchenSink()
	delete(files, "/proc/net/dev")
	delete(files, "/sys/class/net/wg0/flags")
	delete(files, "/sys/class/net/tun0/flags")
	delete(files, "/sys/class/net/tailscale0/flags")

	res, d := collect(t, files, enginetest.Options{Offline: true})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok in offline mode", res.Status, res.Error)
	}
	if len(d.Technologies) != 4 {
		t.Fatalf("technologies = %d, want the four configured products", len(d.Technologies))
	}
	for _, tech := range d.Technologies {
		for _, inst := range tech.Instances {
			if inst.State != stateUnknown {
				t.Errorf("%s/%s state = %q, want unknown in an image", tech.Product, inst.Name, inst.State)
			}
		}
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "offline mode") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want one naming offline mode", res.Notes)
	}
}
