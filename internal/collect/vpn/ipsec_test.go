package vpn

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// ipsecResponder is a road-warrior connection: the server side names a wildcard
// peer and waits (`auto=add`).
const ipsecResponder = `config setup

conn %default
	keyexchange=ikev2

conn roadwarrior
	left=203.0.113.5
	leftsubnet=10.0.0.0/24
	right=%any
	rightsubnet=10.8.0.0/24
	auto=add
	authby=secret
	type=tunnel
`

// ipsecSiteToSite is a peer connection: two explicit subnets, both sides
// brought up.
const ipsecSiteToSite = `conn branch
	left=198.51.100.1
	leftsubnet=10.1.0.0/24
	right=203.0.113.9
	rightsubnet=10.2.0.0/24
	auto=start
	leftcert=left.pem
	type=tunnel
`

func ipsecTech(t *testing.T, d data) technology {
	t.Helper()
	for _, tech := range d.Technologies {
		if tech.Product == productIPsec {
			return tech
		}
	}
	t.Fatalf("no ipsec technology in %s", enginetest.JSON(t, d.Technologies))
	return technology{}
}

// TestIPsecResponder: a wildcard peer plus auto=add is a server, published with
// the directive that says so, and `%any` is kept literally.
func TestIPsecResponder(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/ipsec.conf": ipsecResponder,
		"/proc/net/dev":   procNetDev(),
	}, enginetest.Options{})

	tech := ipsecTech(t, d)
	if !tech.Installed || !tech.Configured {
		t.Fatalf("installed/configured = %v/%v, want true/true", tech.Installed, tech.Configured)
	}
	var rw *instance
	for i := range tech.Instances {
		if tech.Instances[i].Name == "roadwarrior" {
			rw = &tech.Instances[i]
		}
	}
	if rw == nil {
		t.Fatalf("instances = %s, want roadwarrior", enginetest.JSON(t, tech.Instances))
	}
	if rw.Role != roleServer {
		t.Fatalf("role = %q, want server", rw.Role)
	}
	if rw.RoleEvidence == nil || !strings.Contains(*rw.RoleEvidence, "%any") {
		t.Fatalf("role_evidence = %v, want the wildcard that decided it", rw.RoleEvidence)
	}
	if rw.State != stateUnknown {
		t.Fatalf("state = %q, want unknown: no SA is readable without exec", rw.State)
	}
	if len(rw.Peers) != 1 || rw.Peers[0].Endpoint == nil || *rw.Peers[0].Endpoint != "%any" {
		t.Fatalf("peers = %s, want the literal %%any", enginetest.JSON(t, rw.Peers))
	}
	if got := strings.Join(rw.Peers[0].AllowedIPs, ","); got != "10.0.0.0/24,10.8.0.0/24" {
		t.Fatalf("allowed_ips = %q, want both subnets", got)
	}
	if rw.Auth != authPSK {
		t.Fatalf("auth = %q, want psk from authby=secret", rw.Auth)
	}
	var defaultNoted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "%default is a defaults template") {
			defaultNoted = true
		}
	}
	if !defaultNoted {
		t.Fatalf("notes = %v, want conn %%default announced as skipped", res.Notes)
	}
}

// TestIPsecSiteToSite: two explicit subnets with auto=start is a peer, and the
// implementation is named only when strongSwan's own files exist.
func TestIPsecSiteToSite(t *testing.T) {
	_, d := collect(t, map[string]string{
		"/etc/ipsec.conf":               ipsecSiteToSite,
		"/etc/strongswan.conf":          "charon { load_modular = yes }\n",
		"/etc/ipsec.d/site/branch.conf": "conn branch-extra\n\tleft=198.51.100.2\n\tright=203.0.113.10\n\tauto=start\n",
		"/proc/net/dev":                 procNetDev(),
	}, enginetest.Options{})

	tech := ipsecTech(t, d)
	if tech.Implementation == nil || *tech.Implementation != "strongswan" {
		t.Fatalf("implementation = %v, want strongswan", tech.Implementation)
	}
	inst := instanceNamed(t, tech, "branch")
	if inst.Role != rolePeer {
		t.Fatalf("role = %q, want peer between two explicit subnets", inst.Role)
	}
	if inst.Auth != authCertificate {
		t.Fatalf("auth = %q, want certificate from leftcert", inst.Auth)
	}
	// The extra file under ipsec.d is its own instance.
	instanceNamed(t, tech, "branch-extra")
}

// TestIPsecSecretsAndPrivateKeysStayOut: /etc/ipsec.secrets is published as a
// presence and a mode, its content and the private key directory are never
// listed.
func TestIPsecSecretsAndPrivateKeysStayOut(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/ipsec.conf":               ipsecResponder,
		"/etc/ipsec.secrets":            "%any SENTINEL-IPSEC-PSK-xyz123\n",
		"/etc/ipsec.d/private/left.pem": "SENTINEL-PRIVATE-PEM\n",
		"/proc/net/dev":                 procNetDev(),
	}, enginetest.Options{})

	out := enginetest.JSON(t, res.Data)
	for _, secret := range []string{"SENTINEL-IPSEC-PSK-xyz123", "SENTINEL-PRIVATE-PEM", "left.pem"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q leaked into the audit:\n%s", secret, out)
		}
	}
	var found bool
	for _, s := range d.Sources {
		if s.Path != nil && *s.Path == "etc/ipsec.secrets" {
			found = true
			if s.Outcome != outcomeRead || s.Value == nil || *s.Value != "present" {
				t.Fatalf("ipsec.secrets source = %+v, want read/present", s)
			}
		}
	}
	if !found {
		t.Fatalf("sources = %s, want an entry for ipsec.secrets", enginetest.JSON(t, d.Sources))
	}
}

// TestIPsecCountersAreEvidenceNotVerdict: a non-zero /proc/net/xfrm_stat is
// published as a source value, and the state stays unknown with the exec gap
// named.
func TestIPsecCountersAreEvidenceNotVerdict(t *testing.T) {
	res, d := collect(t, map[string]string{
		"/etc/ipsec.conf":     ipsecResponder,
		"/proc/net/dev":       procNetDev(),
		"/proc/net/xfrm_stat": "XfrmInError 0\nXfrmInStateInvalid 3\n",
	}, enginetest.Options{})

	if got := ipsecTech(t, d).Instances[0].State; got != stateUnknown {
		t.Fatalf("state = %q, want unknown even with xfrm activity", got)
	}
	var value string
	for _, s := range d.Sources {
		if s.Path != nil && *s.Path == "proc/net/xfrm_stat" && s.Value != nil {
			value = *s.Value
		}
	}
	if value != "nonzero" {
		t.Fatalf("xfrm_stat source value = %q, want nonzero", value)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "ip xfrm state") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want the exec gap named", res.Notes)
	}
}
