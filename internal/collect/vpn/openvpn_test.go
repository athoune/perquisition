package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// openvpnServer is a server configuration: the grammar states the role, the
// port, the device and the PKI references, and it names a client-config-dir.
const openvpnServer = `port 1195
proto udp
dev tun0
mode server
tls-server
ca /etc/openvpn/ca.crt
cert /etc/openvpn/server.crt
key /etc/openvpn/server.key
dh /etc/openvpn/dh.pem
client-config-dir /etc/openvpn/ccd
`

// openvpnClient is a client configuration: it dials a remote and authenticates
// with a password file.
const openvpnClient = `client
dev tun
proto udp
remote vpn.example.net 443
auth-user-pass
ca /etc/openvpn/ca.crt
`

func openVPN(t *testing.T, d data) technology {
	t.Helper()
	for _, tech := range d.Technologies {
		if tech.Product == productOpenVPN {
			return tech
		}
	}
	t.Fatalf("no openvpn technology in %s", enginetest.JSON(t, d.Technologies))
	return technology{}
}

// TestOpenVPNServer: role from the grammar, with the directive as evidence,
// listen from the configuration, peers counted from the client-config-dir (and
// their names withheld), secrets as kinds.
func TestOpenVPNServer(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/openvpn/server.conf":       openvpnServer,
		"/etc/openvpn/ccd/alice":         "ifconfig-push 10.8.0.2 255.255.255.0\n",
		"/etc/openvpn/ccd/bob":           "ifconfig-push 10.8.0.3 255.255.255.0\n",
		"/etc/openvpn/ccd/carol":         "ifconfig-push 10.8.0.4 255.255.255.0\n",
		"/run/openvpn-server/server.pid": "1234\n",
		"/proc/net/dev":                  procNetDev("tun0"),
		"/sys/class/net/tun0/flags":      "0x1003",
	}, enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	tech := openVPN(t, d)
	if !tech.Installed || !tech.Configured {
		t.Fatalf("installed/configured = %v/%v, want true/true", tech.Installed, tech.Configured)
	}
	inst := tech.Instances[0]
	if inst.Role != roleServer {
		t.Fatalf("role = %q, want server", inst.Role)
	}
	if inst.RoleEvidence == nil || *inst.RoleEvidence != "mode server" {
		t.Fatalf("role_evidence = %v, want the directive that decided it", inst.RoleEvidence)
	}
	if inst.Listen == nil || inst.Listen.Port != 1195 || inst.Listen.Proto != "udp" {
		t.Fatalf("listen = %v, want udp/1195", inst.Listen)
	}
	if inst.Interface == nil || *inst.Interface != "tun0" || inst.State != stateUp {
		t.Fatalf("interface/state = %v/%q, want tun0/up", inst.Interface, inst.State)
	}
	if inst.Auth != authCertificate {
		t.Fatalf("auth = %q, want certificate", inst.Auth)
	}
	if got := strings.Join(inst.Secrets, ","); got != "private_key" {
		t.Fatalf("secrets = %q, want private_key", got)
	}
	if inst.PeerCount == nil || *inst.PeerCount != 3 {
		t.Fatalf("peer_count = %v, want 3 from the ccd", inst.PeerCount)
	}
	if inst.PIDFilePresent == nil || !*inst.PIDFilePresent {
		t.Fatalf("pidfile_present = %v, want true", inst.PIDFilePresent)
	}
	out := enginetest.JSON(t, res.Data)
	for _, name := range []string{"alice", "bob", "carol"} {
		if strings.Contains(out, name) {
			t.Errorf("client identity %q leaked into the audit", name)
		}
	}
}

// TestOpenVPNClient: the device is `tun` with no number, so the interface is
// not invented; the role and the remote endpoint come from the file.
func TestOpenVPNClient(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/openvpn/client.conf": openvpnClient,
		"/proc/net/dev":            procNetDev("tun0"),
	}, enginetest.Options{})

	inst := openVPN(t, d).Instances[0]
	if inst.Role != roleClient || inst.RoleEvidence == nil {
		t.Fatalf("role/evidence = %q/%v, want client with evidence", inst.Role, inst.RoleEvidence)
	}
	if inst.Interface != nil {
		t.Fatalf("interface = %v, want null: `dev tun` is a default, not a fact", *inst.Interface)
	}
	if inst.State != stateUnknown {
		t.Fatalf("state = %q, want unknown", inst.State)
	}
	if len(inst.Peers) != 1 || *inst.Peers[0].Endpoint != "vpn.example.net:443" {
		t.Fatalf("peers = %s, want the declared remote", enginetest.JSON(t, inst.Peers))
	}
	if inst.Auth != authPassword {
		t.Fatalf("auth = %q, want password", inst.Auth)
	}
	if got := strings.Join(inst.Secrets, ","); got != "password" {
		t.Fatalf("secrets = %q, want password", got)
	}
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
}

// TestOpenVPNFollowsOneIncludeLevel: a `config` directive points at a file
// that holds the port. One level is followed, and the second level is
// announced rather than silently dropped.
func TestOpenVPNFollowsOneIncludeLevel(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/openvpn/tunnel.conf": "config /etc/openvpn/common.conf\ndev tun0\n",
		"/etc/openvpn/common.conf": "port 1196\nproto tcp\nconfig /etc/openvpn/deeper.conf\n",
		"/etc/openvpn/deeper.conf": "port 1197\n",
		"/proc/net/dev":            procNetDev(),
	}, enginetest.Options{})

	// Every *.conf in the directory is its own instance (systemd's openvpn@
	// template starts one per file), so the include file is one too: the
	// instance under test is the one that included it.
	inst := instanceNamed(t, openVPN(t, d), "tunnel")
	if inst.Listen == nil || inst.Listen.Port != 1196 || inst.Listen.Proto != "tcp" {
		t.Fatalf("listen = %v, want tcp/1196 from the first include", inst.Listen)
	}
	if got := strings.Join(inst.ConfigPaths, ","); got != "etc/openvpn/common.conf,etc/openvpn/tunnel.conf" {
		t.Fatalf("config_paths = %q, want the main file and the include", got)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "includes of includes are not followed") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want the second level announced", res.Notes)
	}
}

// instanceNamed picks one instance by name.
func instanceNamed(t *testing.T, tech technology, name string) instance {
	t.Helper()
	for _, inst := range tech.Instances {
		if inst.Name == name {
			return inst
		}
	}
	t.Fatalf("no instance named %q in %s", name, enginetest.JSON(t, tech.Instances))
	return instance{}
}

// TestOpenVPNMissingServerConfIsNotAGap: a client host has no server.conf, and
// its absence is a fact about the host, not a gap in the audit.
func TestOpenVPNMissingServerConfIsNotAGap(t *testing.T) {
	res, _ := collect(t, map[string]string{
		"/etc/openvpn/client.conf": openvpnClient,
		"/proc/net/dev":            procNetDev(),
	}, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
}

// TestOpenVPNPidFileInEitherDir: /run/openvpn and /run/openvpn-server are both
// configured, and a pid file in either is the fact. A later empty directory
// must not overwrite it.
func TestOpenVPNPidFileInEitherDir(t *testing.T) {
	_, d := collect(t, map[string]string{
		"/etc/openvpn/server.conf": openvpnServer,
		"/run/openvpn/server.pid":  "1234\n",
		"/proc/net/dev":            procNetDev("tun0"),
	}, enginetest.Options{})

	inst := instanceNamed(t, openVPN(t, d), "server")
	if inst.PIDFilePresent == nil || !*inst.PIDFilePresent {
		t.Fatalf("pidfile_present = %v, want true from /run/openvpn", inst.PIDFilePresent)
	}
}

// TestOpenVPNDeniedRuntimeDirIsAGap: an unreadable /run/openvpn is a
// permission finding, and "no pid file" must not be inferred from it.
func TestOpenVPNDeniedRuntimeDirIsAGap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: mode 0000 does not deny access")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/openvpn/server.conf": openvpnServer,
		"/run/openvpn/server.pid":  "1234\n",
		"/proc/net/dev":            procNetDev("tun0"),
	})
	if err := os.Chmod(filepath.Join(dir, "run/openvpn"), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "run/openvpn"), 0o755) })

	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
}
