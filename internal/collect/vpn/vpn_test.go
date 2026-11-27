package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// procNetDev is a fixture /proc/net/dev with the given interfaces, each
// administratively up. Live-mode tests must provide it: a fixture tree has no
// /proc, and a collector that reads runtime state has to say so rather than
// crash (or, worse, report every tunnel down).
func procNetDev(names ...string) string {
	var b strings.Builder
	b.WriteString("Inter-|   Receive                                                |  Transmit\n")
	b.WriteString(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
	b.WriteString("    lo: 1234 12 0 0 0 0 0 0 1234 12 0 0 0 0 0 0\n")
	for _, n := range names {
		b.WriteString("  " + n + ": 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
	}
	return b.String()
}

const confidentialKey = "SENTINEL-WG-PRIVATE-abc123"
const confidentialPSK = "SENTINEL-WG-PSK-def456"

// wgConf is a WireGuard configuration that carries both kinds of secret and
// one peer reachable at an endpoint.
const wgConf = `[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = ` + confidentialKey + `
SessionKey = SENTINEL-INVENTED-789
CustomVendorOption = SENTINEL-VENDOR-000

[Peer]
PublicKey = xTIBA5rboUvp9Q0VQ0VQ0VQ0VQ0VQ0VQ0VQ0VQ0=
AllowedIPs = 10.8.0.2/32, 10.9.0.0/24
Endpoint = 203.0.113.7:51820
PresharedKey = ` + confidentialPSK + `
`

func collect(t *testing.T, files map[string]string, opts enginetest.Options) (*engine.Result, data) {
	t.Helper()
	dir := enginetest.Tree(t, files)
	res := enginetest.Run(t, &collector{}, dir, opts)
	d, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data has type %T, want vpn.data", res.Data)
	}
	if d.Technologies == nil || d.Sources == nil {
		t.Fatalf("technologies/sources must be arrays, not null: %s", enginetest.JSON(t, d))
	}
	return res, d
}

// TestNoSecretReachesTheOutput is the test this collector exists around: the
// audit is archived and transmitted, and a leaked WireGuard private key is the
// whole mesh. It greps the marshalled output rather than a named field, so a
// new field cannot quietly become an escape hatch.
func TestNoSecretReachesTheOutput(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/wireguard/wg0.conf":  wgConf,
		"/proc/net/dev":            procNetDev("wg0"),
		"/sys/class/net/wg0/flags": "0x1003",
	}, enginetest.Options{})

	out := enginetest.JSON(t, res.Data)
	for name, secret := range map[string]string{
		"private key":        confidentialKey,
		"PSK":                confidentialPSK,
		"invented directive": "SENTINEL-INVENTED-789",
		"vendor directive":   "SENTINEL-VENDOR-000",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("%s leaked into the audit output:\n%s", name, out)
		}
	}

	// The facts those secrets support must still be published.
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	inst := d.Technologies[0].Instances[0]
	if got := strings.Join(inst.Secrets, ","); got != "private_key,psk" {
		t.Errorf("secrets = %q, want private_key,psk", got)
	}
	if inst.Auth != authMixed {
		t.Errorf("auth = %q, want %q", inst.Auth, authMixed)
	}
}

// TestUnlistedDirectiveIsDropped proves the allowlist, not just the redaction
// list: a directive nobody has heard of yet must not be published either.
func TestUnlistedDirectiveIsDropped(t *testing.T) {
	_, d := collect(t, map[string]string{
		"/etc/wireguard/weird.conf": "[Interface]\nListenPort = 51821\nBrandNewKnob = SENTINEL-KNOB\n",
		"/proc/net/dev":             procNetDev(),
	}, enginetest.Options{})

	if got := d.Technologies[0].Instances[0].Listen; got == nil || got.Port != 51821 {
		t.Fatalf("listen = %v, want udp/51821", got)
	}
	if strings.Contains(enginetest.JSON(t, d), "SENTINEL-KNOB") {
		t.Fatal("an allowlisted-only parser published an unknown directive's value")
	}
}

// TestNothingFoundIsAnAnswer: an empty host is an `ok` with no technology and
// the negative evidence in sources[], never a `skipped`. Absence of evidence
// and evidence of absence must stay distinguishable (SPECS.md §1.3).
func TestNothingFoundIsAnAnswer(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/proc/net/dev": procNetDev(),
	}, enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if len(d.Technologies) != 0 {
		t.Fatalf("technologies = %s, want none", enginetest.JSON(t, d.Technologies))
	}
	if len(d.Sources) == 0 {
		t.Fatal("sources is empty: a scan that found nothing must still publish what it looked at")
	}
	var absent int
	for _, s := range d.Sources {
		if s.Outcome == outcomeAbsent {
			absent++
		}
	}
	if absent < 2 {
		t.Fatalf("sources has %d absent outcomes, want the module and the config dir: %s",
			absent, enginetest.JSON(t, d.Sources))
	}
}

// TestMissingProcNetDevIsOurGap: without /proc/net/dev the state is unknown,
// and unknown must never be published as down (AGENTS.md rule 8).
func TestMissingProcNetDevIsOurGap(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/wireguard/wg0.conf": wgConf,
	}, enginetest.Options{})

	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if got := d.Technologies[0].Instances[0].State; got != stateUnknown {
		t.Fatalf("state = %q, want unknown when /proc/net/dev is unreadable", got)
	}
	if !strings.Contains(res.Error.Message, "unknown, not down") {
		t.Fatalf("message = %q, want it to name the consequence", res.Error.Message)
	}
}

// TestDeniedConfigDirIsPermissionDenied: an unreadable /etc/wireguard is a
// permission finding, and the source names the directory rather than a file we
// never saw.
func TestDeniedConfigDirIsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: mode 0000 does not deny access")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/wireguard/wg0.conf": wgConf,
		"/proc/net/dev":           procNetDev(),
	})
	if err := os.Chmod(filepath.Join(dir, "etc/wireguard"), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "etc/wireguard"), 0o755) })

	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if !strings.Contains(enginetest.JSON(t, res.Data), `"path": "etc/wireguard"`) {
		t.Fatalf("sources does not name the refused directory: %s", enginetest.JSON(t, res.Data))
	}
}

// TestOfflineReportsConfigOnly: --root has no kernel, so the configuration is
// the answer and the state is unknown. The status stays ok — turning this into
// a skip would throw away the only facts an image can give (SPECS.md §6.15).
func TestOfflineReportsConfigOnly(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/wireguard/wg0.conf": wgConf,
	}, enginetest.Options{Offline: true})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok in offline mode", res.Status, res.Error)
	}
	inst := d.Technologies[0].Instances[0]
	if inst.State != stateUnknown {
		t.Fatalf("state = %q, want unknown", inst.State)
	}
	if inst.Listen == nil || inst.Listen.Port != 51820 {
		t.Fatalf("listen = %v, want the configured port: config must answer in an image", inst.Listen)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "offline mode") {
		t.Fatalf("notes = %v, want one naming offline mode", res.Notes)
	}
	for _, s := range d.Sources {
		if s.Path != nil && *s.Path == "proc/net/dev" && s.Outcome != outcomeNotAttempted {
			t.Fatalf("proc/net/dev outcome = %q, want not_attempted in offline mode", s.Outcome)
		}
	}
}

// TestDeterministic: same fixture, same bytes. Every array is sorted and no
// volatile value is published (SPECS.md §1.6).
func TestDeterministic(t *testing.T) {
	files := map[string]string{
		"/etc/wireguard/wg0.conf":  wgConf,
		"/proc/net/dev":            procNetDev("wg0"),
		"/sys/class/net/wg0/flags": "0x1003",
	}
	_, first := collect(t, files, enginetest.Options{})
	_, second := collect(t, files, enginetest.Options{})
	if a, b := enginetest.JSON(t, first), enginetest.JSON(t, second); a != b {
		t.Fatalf("two runs differ:\n%s\n---\n%s", a, b)
	}
}
