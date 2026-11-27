package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

const nodeKeySentinel = "SENTINEL-TAILSCALE-NODE-KEY-abc123"

func tailscaleTech(t *testing.T, d data) technology {
	t.Helper()
	for _, tech := range d.Technologies {
		if tech.Product == productTailscale {
			return tech
		}
	}
	t.Fatalf("no tailscale technology in %s", enginetest.JSON(t, d.Technologies))
	return technology{}
}

// TestTailscaleEnrolledNode: a node key on disk, a self-hosted control plane in
// the flags, and an interface that is up. The state file itself never leaks.
func TestTailscaleEnrolledNode(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/usr/sbin/tailscaled":                "binary-bytes\n",
		"/etc/default/tailscaled":             "FLAGS=\"--login-server=https://hs.example.org --port 41641\"\n",
		"/var/lib/tailscale/tailscaled.state": nodeKeySentinel + "\n",
		"/proc/net/dev":                       procNetDev("tailscale0"),
		"/sys/class/net/tailscale0/flags":     "0x1003",
	}, enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	tech := tailscaleTech(t, d)
	if !tech.Installed || !tech.Configured {
		t.Fatalf("installed/configured = %v/%v, want true/true", tech.Installed, tech.Configured)
	}
	if tech.Implementation == nil || *tech.Implementation != "headscale" {
		t.Fatalf("implementation = %v, want headscale: a self-hosted control plane is a different trust decision", tech.Implementation)
	}
	inst := tech.Instances[0]
	if inst.LoginServer == nil || *inst.LoginServer != "https://hs.example.org" {
		t.Fatalf("login_server = %v, want the configured URL", inst.LoginServer)
	}
	if inst.State != stateUp {
		t.Fatalf("state = %q, want up", inst.State)
	}
	if got := strings.Join(inst.Secrets, ","); got != "node_key" {
		t.Fatalf("secrets = %q, want node_key", got)
	}
	if inst.PeerCount != nil {
		t.Fatalf("peer_count = %d, want null: the peers live in the control plane", *inst.PeerCount)
	}
	if strings.Contains(enginetest.JSON(t, res.Data), nodeKeySentinel) {
		t.Fatal("the node private key leaked into the audit")
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "tailscale status --json") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want the exec gap named", res.Notes)
	}
}

// TestTailscaleInterfaceOnly: the device is there and nothing else readable.
// The node is installed with an up tunnel, and its identity stays unknown —
// never "no tailnet".
func TestTailscaleInterfaceOnly(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/proc/net/dev":                   procNetDev("tailscale0"),
		"/sys/class/net/tailscale0/flags": "0x1003",
	}, enginetest.Options{})

	tech := tailscaleTech(t, d)
	if !tech.Installed {
		t.Fatal("installed = false, want true: the interface is evidence")
	}
	if tech.Configured {
		t.Fatal("configured = true, want false: no node key and no control plane were readable")
	}
	inst := tech.Instances[0]
	if inst.State != stateUp || inst.LoginServer != nil {
		t.Fatalf("state/login_server = %q/%v, want up/null", inst.State, inst.LoginServer)
	}
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: an absent state file is not a gap", res.Status, res.Error)
	}
}

// TestTailscaleInstalledButNotEnrolled: the binary and the daemon flags are
// there, the node key is not. `installed` says yes, `configured` says no — and
// the note names the possibility we cannot exclude, because a non-default
// --statedir is our blind spot, not a property of the host.
func TestTailscaleInstalledButNotEnrolled(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/usr/sbin/tailscaled":    "binary-bytes\n",
		"/etc/default/tailscaled": "FLAGS=\"--port 41641\"\n",
		"/proc/net/dev":           procNetDev(),
	}, enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: an absent state file is not a gap", res.Status, res.Error)
	}
	tech := tailscaleTech(t, d)
	if !tech.Installed {
		t.Fatal("installed = false, want true: the daemon is on disk")
	}
	if tech.Configured {
		t.Fatal("configured = true without a node key or a control plane: that claim contradicts the same result saying enrolment is unknown")
	}
	if got := tech.Instances[0].State; got != stateDown {
		t.Fatalf("state = %q, want down: the device the product creates is absent", got)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "--statedir") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want one naming the --statedir blind spot", res.Notes)
	}
}

// TestTailscaleDeniedStateFileIsAGap: /var/lib/tailscale is 0700, so without
// root "not enrolled" cannot be claimed.
func TestTailscaleDeniedStateFileIsAGap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: mode 0000 does not deny access")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/usr/sbin/tailscaled":                "binary-bytes\n",
		"/var/lib/tailscale/tailscaled.state": nodeKeySentinel + "\n",
		"/proc/net/dev":                       procNetDev("tailscale0"),
	})
	if err := os.Chmod(filepath.Join(dir, "var/lib/tailscale"), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "var/lib/tailscale"), 0o755) })

	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if strings.Contains(enginetest.JSON(t, res.Data), nodeKeySentinel) {
		t.Fatal("the node private key leaked while the directory was unreadable")
	}
}

// TestLoginServerFlagForms covers both spellings the flag is written in, on the
// value side of FLAGS= (the parser has already separated key from value).
func TestLoginServerFlagForms(t *testing.T) {
	cases := map[string]string{
		`"--login-server=https://a.example --port 41641"`: "https://a.example",
		`"--login-server https://b.example"`:              "https://b.example",
		`"--port 41641"`:                                  "",
		`'--login-server=https://c.example'`:              "https://c.example",
	}
	for flags, want := range cases {
		if got := loginServer(flags); got != want {
			t.Errorf("loginServer(%q) = %q, want %q", flags, got, want)
		}
	}
}
