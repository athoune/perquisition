package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// run collects from a fixture tree and returns the typed payload. Every test
// goes through enginetest.Run, so a panic, an invalid status or an
// unmarshalable payload fails before an assertion is reached.
func run(t *testing.T, files map[string]string) (*engine.Result, data) {
	t.Helper()
	dir := enginetest.Tree(t, files)
	res := enginetest.Run(t, enginetest.Lookup(t, "vault"), dir, enginetest.Options{})
	out, ok := res.Data.(data)
	if !ok && res.Data != nil {
		t.Fatalf("data is %T, want vault.data", res.Data)
	}
	return res, out
}

// refs maps a secret's key to its form and reference, for the two tests that
// care about the difference between "in a file" and "in clear".
func refs(list []secretRef) map[string]string {
	out := map[string]string{}
	for _, r := range list {
		value := r.Source
		if r.Ref != nil {
			value += ":" + *r.Ref
		}
		out[r.Key] = value
	}
	return out
}

const raftServer = `ui            = true
disable_mlock = true
api_addr      = "https://10.0.0.5:8200"
cluster_addr  = "https://10.0.0.5:8201"

storage "raft" {
  path    = "/opt/vault/data"
  node_id = "raft_node_1"

  retry_join {
    leader_api_addr = "https://10.0.0.6:8200"
    client_key_file = "/etc/vault.d/tls/peer.key"
  }
  retry_join {
    auto_join = "provider=aws region=eu-west-3 tag_key=vault tag_value=prod secret_access_key=wJalrXUtnFEMI"
  }
}

listener "tcp" {
  address                = "0.0.0.0:8200"
  tls_cert_file          = "/etc/vault.d/tls/vault.crt"
  tls_key_file           = "/etc/vault.d/tls/vault.key"
  tls_min_version        = "tls12"
  tls_disable_client_certs = "true"

  telemetry {
    unauthenticated_metrics_access = true
  }
}

seal "awskms" {
  region     = "eu-west-3"
  kms_key_id = "alias/vault-unseal"
  pin        = "file:///etc/vault/seal-pin"
}

service_registration "consul" {
  address = "127.0.0.1:8500"
}
`

const agentConfig = `pid_file = "/run/vault-agent.pid"

vault {
  address           = "https://vault-fqdn:8200"
  tls_skip_verify   = true
  client_key        = "/etc/vault/agent.key"

  retry {
    num_retries = 5
  }
}

auto_auth {
  method "aws" {
    mount_path = "auth/aws-subaccount"
    config = {
      type      = "iam"
      role      = "foobar"
      secret_id = "s3cr3t"
    }
  }

  sink "file" {
    wrap_ttl = "5m"
    config = {
      path = "/tmp/file-foo"
      mode = "0600"
    }
  }
}

template {
  source      = "/etc/vault/server.key.ctmpl"
  destination = "/etc/vault/server.key"
  perms       = "0600"
}

template {
  contents    = "{{ with secret \"secret/data/app\" }}{{ .Data.data.key }}{{ end }}"
  destination = "/etc/app/secrets.env"
}

exec {
  command = ["/usr/local/bin/app", "--env", "prod"]
}

cache {
  use_auto_auth_token = "force"
}

telemetry {
  statsd_address = "127.0.0.1:8125"
}
`

func TestPackagedServerAndAgent(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/vault.hcl":        raftServer,
		"/etc/vault.d/agent-config.hcl": agentConfig,
		"/etc/vault.d/tls/vault.crt":    "cert",
		"/etc/vault.d/tls/vault.key":    "key",
		"/etc/vault.d/tls/peer.key":     "peer",
		"/etc/vault/seal-pin":           "1234",
		"/opt/vault/data/vault.db":      "bolt",
		"/opt/vault/data/raft/raft.db":  "raft",
		"/opt/vault/data/node-id":       "6f1c2b34-1111-2222-3333-444455556666",
		"/etc/vault/server.key.ctmpl":   "tmpl",
	})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if out.Server == nil || out.Agent == nil {
		t.Fatalf("server = %v, agent = %v, want both", out.Server, out.Agent)
	}

	// The two files carry different stanza families, and each was classified.
	srv := out.Server
	if got := strings.Join(srv.ConfigPaths, ","); got != "/etc/vault.d/vault.hcl" {
		t.Errorf("server config_paths = %s", got)
	}
	if got := strings.Join(out.Agent.ConfigPaths, ","); got != "/etc/vault.d/agent-config.hcl" {
		t.Errorf("agent config_paths = %s", got)
	}

	d := srv.Declared
	if d == nil {
		t.Fatal("server declared is nil")
	}
	if d.UI == nil || !*d.UI {
		t.Errorf("ui = %v, want true", d.UI)
	}
	if d.DisableMlock == nil || !*d.DisableMlock {
		t.Errorf("disable_mlock = %v, want true", d.DisableMlock)
	}
	if d.APIAddr == nil || *d.APIAddr != "https://10.0.0.5:8200" {
		t.Errorf("api_addr = %v", d.APIAddr)
	}
	if d.Storage == nil {
		t.Fatal("storage is nil")
	}
	if d.Storage.Type == nil || *d.Storage.Type != "raft" {
		t.Errorf("storage.type = %v, want raft", d.Storage.Type)
	}
	if d.Storage.Path == nil || *d.Storage.Path != "/opt/vault/data" {
		t.Errorf("storage.path = %v", d.Storage.Path)
	}
	if d.Storage.NodeID == nil || *d.Storage.NodeID != "raft_node_1" {
		t.Errorf("storage.node_id = %v", d.Storage.NodeID)
	}
	if len(d.Storage.RetryJoin) != 2 {
		t.Fatalf("retry_join = %d, want 2", len(d.Storage.RetryJoin))
	}
	// Sorted by leader address, so the go-discover target (no address) comes
	// first; each one is found by what it declares rather than by position.
	var autoJoin, withKey retryJoin
	for _, rj := range d.Storage.RetryJoin {
		if rj.AutoJoinProvider != nil {
			autoJoin = rj
		}
		if rj.ClientKeyPresent != nil {
			withKey = rj
		}
	}
	if autoJoin.AutoJoinProvider == nil || *autoJoin.AutoJoinProvider != "aws" {
		t.Errorf("auto_join provider = %v", autoJoin.AutoJoinProvider)
	}
	if got := strings.Join(autoJoin.AutoJoinKeys, ","); got != "region,secret_access_key,tag_key,tag_value" {
		t.Errorf("auto_join keys = %s", got)
	}
	if withKey.ClientKeyPresent == nil || !*withKey.ClientKeyPresent {
		t.Errorf("client_key_present = %v, want true", withKey.ClientKeyPresent)
	}

	if len(d.Listeners) != 1 {
		t.Fatalf("listeners = %d, want 1", len(d.Listeners))
	}
	l := d.Listeners[0]
	if l.Type == nil || *l.Type != "tcp" {
		t.Errorf("listener type = %v", l.Type)
	}
	if l.CertPresent == nil || !*l.CertPresent || l.KeyPresent == nil || !*l.KeyPresent {
		t.Errorf("cert/key presence = %v/%v, want true/true", l.CertPresent, l.KeyPresent)
	}
	if l.DisableClientCerts == nil || !*l.DisableClientCerts {
		t.Errorf("tls_disable_client_certs = %v, want true (string spelling)", l.DisableClientCerts)
	}
	if l.UnauthenticatedMetrics == nil || !*l.UnauthenticatedMetrics {
		t.Errorf("unauthenticated_metrics_access = %v", l.UnauthenticatedMetrics)
	}

	if d.Seal == nil {
		t.Fatal("seal is nil")
	}
	if d.Seal.Type == nil || *d.Seal.Type != "awskms" {
		t.Errorf("seal.type = %v", d.Seal.Type)
	}
	if got := d.Seal.Settings["kms_key_id"]; got != "alias/vault-unseal" {
		t.Errorf("seal.kms_key_id = %q", got)
	}
	if _, leaked := d.Seal.Settings["pin"]; leaked {
		t.Error("the seal PIN reached settings, which is the one thing this section forbids")
	}
	if d.ServiceRegistration == nil || d.ServiceRegistration.Address == nil ||
		*d.ServiceRegistration.Address != "127.0.0.1:8500" {
		t.Errorf("service_registration = %+v", d.ServiceRegistration)
	}

	// The seal's indirection is published as a form, and `pin` was in the seal
	// block, not in secret_keys' path form.
	if r := refs(srv.SecretRefs); r["seal.pin"] != "file:/etc/vault/seal-pin" {
		t.Errorf("seal.pin ref = %q, want file:/etc/vault/seal-pin (refs: %v)", r["seal.pin"], r)
	}
	// The go-discover string carries `secret_access_key=` in clear: the key is
	// named, the value never published.
	if r := refs(srv.SecretRefs); r["storage.retry_join.auto_join.secret_access_key"] != "literal" {
		t.Errorf("auto_join secret ref = %q", r["storage.retry_join.auto_join.secret_access_key"])
	}
	if strings.Contains(enginetest.JSON(t, out), "wJalrXUtnFEMI") {
		t.Error("the go-discover credential is in the published payload")
	}
	if strings.Contains(enginetest.JSON(t, out), "s3cr3t") {
		t.Error("the method's secret_id is in the published payload")
	}

	// The store is a shape, never a parse.
	dd := srv.DataDir
	if dd == nil || !dd.Present {
		t.Fatalf("data_dir = %+v", dd)
	}
	if dd.VaultDBBytes == nil || *dd.VaultDBBytes != 4 {
		t.Errorf("vault_db_bytes = %v", dd.VaultDBBytes)
	}
	if dd.RaftDBBytes == nil || *dd.RaftDBBytes != 4 {
		t.Errorf("raft_db_bytes = %v", dd.RaftDBBytes)
	}
	if dd.NodeIDEffective == nil || *dd.NodeIDEffective != "6f1c2b34-1111-2222-3333-444455556666" {
		t.Errorf("node_id_effective = %v", dd.NodeIDEffective)
	}
	if dd.Entries != nil {
		t.Errorf("entries = %v, want null for a raft store", dd.Entries)
	}

	// The agent half: where the token lands, and whether TLS is verified.
	a := out.Agent
	ad := a.Declared
	if ad == nil || ad.Vault.TLSSkipVerify == nil || !*ad.Vault.TLSSkipVerify {
		t.Errorf("tls_skip_verify = %+v", ad)
	}
	if ad.Vault.RetryNumRetries == nil || *ad.Vault.RetryNumRetries != 5 {
		t.Errorf("retry num_retries = %v", ad.Vault.RetryNumRetries)
	}
	if a.AutoAuth == nil || len(a.AutoAuth.Methods) != 1 || len(a.AutoAuth.Sinks) != 1 {
		t.Fatalf("auto_auth = %+v", a.AutoAuth)
	}
	if got := a.AutoAuth.Methods[0].ConfigKeys; strings.Join(got, ",") != "role,secret_id,type" {
		t.Errorf("method config_keys = %v, want the names only", got)
	}
	if sink := a.AutoAuth.Sinks[0]; sink.Path == nil || *sink.Path != "/tmp/file-foo" ||
		sink.Mode == nil || *sink.Mode != "0600" || sink.WrapTTL == nil || *sink.WrapTTL != "5m" {
		t.Errorf("sink = %+v", sink)
	}
	if len(a.Templates) != 2 {
		t.Fatalf("templates = %d, want 2", len(a.Templates))
	}
	var inline *templateDecl
	for i := range a.Templates {
		if a.Templates[i].Inline {
			inline = &a.Templates[i]
		}
	}
	if inline == nil {
		t.Fatal("the inline template was not detected")
	}
	if inline.ContentsBytes == nil || *inline.ContentsBytes == 0 {
		t.Errorf("contents_bytes = %v, want the size", inline.ContentsBytes)
	}
	if a.Exec == nil || a.Exec.Program == nil || *a.Exec.Program != "/usr/local/bin/app" ||
		a.Exec.ArgsCount == nil || *a.Exec.ArgsCount != 2 {
		t.Errorf("exec = %+v", a.Exec)
	}
	if a.Cache == nil || a.Cache.UseAutoAuthToken == nil || *a.Cache.UseAutoAuthToken != "force" {
		t.Errorf("cache = %+v", a.Cache)
	}
	if got := strings.Join(a.Unmapped, ","); got != "telemetry.statsd_address" {
		t.Errorf("agent unmapped = %s", got)
	}
	if r := refs(a.SecretRefs); r["auto_auth.method.config.secret_id"] != "literal" {
		t.Errorf("method secret ref = %q", r["auto_auth.method.config.secret_id"])
	}
}

// TestJSONDockerConfig: the official image runs `-config=/vault/config`, and Vault
// writes VAULT_LOCAL_CONFIG to local.json. The JSON form nests a block's type
// instead of labelling it, and both spellings are one declaration.
func TestJSONDockerConfig(t *testing.T) {
	res, out := run(t, map[string]string{
		"/vault/config/local.json": `{
  "ui": true,
  "storage": {"raft": {"path": "/vault/file", "node_id": "n1"}},
  "listener": [{"tcp": {"address": "0.0.0.0:8200", "tls_disable": "true"}}]
}`,
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if out.Server == nil {
		t.Fatal("server is nil: the JSON nesting was not normalised")
	}
	if out.Server.Format != "json" {
		t.Errorf("format = %q, want json", out.Server.Format)
	}
	d := out.Server.Declared
	if d.Storage == nil || d.Storage.Type == nil || *d.Storage.Type != "raft" {
		t.Fatalf("storage = %+v", d.Storage)
	}
	if d.Storage.Path == nil || *d.Storage.Path != "/vault/file" {
		t.Errorf("storage.path = %v", d.Storage.Path)
	}
	if len(d.Listeners) != 1 || d.Listeners[0].TLSDisabled == nil || !*d.Listeners[0].TLSDisabled {
		t.Errorf("listeners = %+v", d.Listeners)
	}
	// /vault/file exists in the fixture as a directory? It does not, so the store
	// is published as a path that is not there — never invented.
	if dd := out.Server.DataDir; dd == nil || dd.Present {
		t.Errorf("data_dir = %+v, want a path with present=false", dd)
	}
}

// TestDuplicateSingleton: Vault refuses to start with two storage stanzas, so the
// block is not published and the disagreement is a conflict with both paths.
func TestDuplicateSingleton(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/a.hcl": "storage \"raft\" {\n  path = \"/a\"\n}\n",
		"/etc/vault.d/b.hcl": "storage \"raft\" {\n  path = \"/b\"\n}\n",
	})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("error = %v, want incomplete_data", res.Error)
	}
	if out.Server == nil || out.Server.Declared == nil {
		t.Fatal("server is nil")
	}
	if out.Server.Declared.Storage != nil {
		t.Error("a contradictory storage was published: picking a file would describe a daemon that cannot start")
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].Key != "storage" {
		t.Fatalf("conflicts = %+v", out.Conflicts)
	}
	if got := strings.Join(out.Conflicts[0].Paths, ","); got != "/etc/vault.d/a.hcl,/etc/vault.d/b.hcl" {
		t.Errorf("conflict paths = %s", got)
	}
}

// TestScalarDisagreement: a scalar declared twice with two values is the same
// finding, and the field is null: Vault documents no order that would pick one.
func TestScalarDisagreement(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/a.hcl": "ui = true\ndisable_mlock = true\n",
		"/etc/vault.d/b.hcl": "ui = false\n",
	})
	if res.Status != engine.StatusPartial || out.Server == nil {
		t.Fatalf("status = %s", res.Status)
	}
	if out.Server.Declared.UI != nil {
		t.Errorf("ui = %v, want null on a disagreement", out.Server.Declared.UI)
	}
	if out.Server.Declared.DisableMlock == nil || !*out.Server.Declared.DisableMlock {
		t.Errorf("disable_mlock = %v, want the uncontested value", out.Server.Declared.DisableMlock)
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].Key != "ui" {
		t.Errorf("conflicts = %+v", out.Conflicts)
	}
	// Agreeing twice is one declaration, not a conflict.
	if _, out := run(t, map[string]string{
		"/etc/vault.d/a.hcl": "ui = true\n",
		"/etc/vault.d/b.hcl": "ui = true\n",
	}); len(out.Conflicts) != 0 {
		t.Errorf("conflicts = %+v, want none when the files agree", out.Conflicts)
	}
}

// TestTwoListenersAreOneServer: two listeners are the documented way to listen on
// two interfaces, and they must not read as a disagreement about one address.
func TestTwoListenersAreOneServer(t *testing.T) {
	res, out := run(t, map[string]string{
		// Each file carries a server marker as well as its listener: a file with
		// only shared stanzas cannot name its daemon (§6.29), and this test is
		// about the two listeners, not about classification.
		"/etc/vault.d/a.hcl": "ui = true\nlistener \"tcp\" {\n  address = \"127.0.0.1:8200\"\n}\n",
		"/etc/vault.d/b.hcl": "cluster_name = \"prod\"\nlistener \"tcp\" {\n  address = \":8200\"\n}\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: two listeners are not a conflict", res.Status, res.Error)
	}
	if len(out.Conflicts) != 0 {
		t.Errorf("conflicts = %+v, want none", out.Conflicts)
	}
	if len(out.Server.Declared.Listeners) != 2 {
		t.Errorf("listeners = %d, want 2", len(out.Server.Declared.Listeners))
	}
}

// TestTwoServersCollide pins the singleton assumption: a host running two Vault
// servers is not representable, and the collision is published as a conflict
// rather than averaged into one plausible-looking server.
func TestTwoServersCollide(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/a.hcl": "storage \"raft\" {\n  path = \"/a\"\n}\nlistener \"tcp\" {\n  address = \":8200\"\n}\n",
		"/etc/vault.d/b.hcl": "storage \"raft\" {\n  path = \"/b\"\n}\nlistener \"tcp\" {\n  address = \":8500\"\n}\n",
	})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s, error = %v", res.Status, res.Error)
	}
	if out.Server == nil {
		t.Fatal("server is nil")
	}
	if out.Server.Declared.Storage != nil {
		t.Error("one storage was picked out of two: that is the average the shape refuses")
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].Key != "storage" {
		t.Fatalf("conflicts = %+v", out.Conflicts)
	}
	// The listeners are not contested: they accumulate, which is why the two
	// servers are visible at all rather than silently merged.
	if len(out.Server.Declared.Listeners) != 2 {
		t.Errorf("listeners = %d, want both", len(out.Server.Declared.Listeners))
	}
	if got := strings.Join(out.Server.ConfigPaths, ","); got != "/etc/vault.d/a.hcl,/etc/vault.d/b.hcl" {
		t.Errorf("config_paths = %s", got)
	}
}

// TestMixedFile: a file carrying both daemons' stanzas is a finding, and no half
// declaration is published from it.
func TestMixedFile(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/x.hcl": "storage \"raft\" {\n  path = \"/data\"\n}\nauto_auth {\n  method \"aws\" {}\n}\n",
	})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if out.Server != nil || out.Agent != nil {
		t.Errorf("server = %v, agent = %v, want neither", out.Server, out.Agent)
	}
	found := false
	for _, row := range out.Sources {
		if row.Path == "/etc/vault.d/x.hcl" && row.Outcome == outcomeRead && row.Detail == kindMixed {
			found = true
		}
	}
	if !found {
		t.Errorf("sources = %+v, want the mixed file named", out.Sources)
	}
}

// TestUnknownFile: only shared stanzas means the owner cannot be named, and
// guessing from the path is what this collector refuses.
func TestUnknownFile(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/x.hcl": "pid_file = \"/run/x.pid\"\n",
	})
	if res.Status != engine.StatusPartial || out.Server != nil || out.Agent != nil {
		t.Fatalf("status = %s, server = %v, agent = %v", res.Status, out.Server, out.Agent)
	}
}

// TestRefusedTree is the non-root case: a refused file is named, and the result
// says so instead of reading as "no Vault here".
func TestRefusedTree(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/etc/vault.d/vault.hcl": raftServer})
	denied := filepath.Join(dir, "etc", "vault.d")
	if err := os.Chmod(denied, 0o000); err != nil {
		t.Skipf("cannot deny a directory here: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(denied, 0o755) })

	res := enginetest.Run(t, enginetest.Lookup(t, "vault"), dir, enginetest.Options{})
	if res.Status == engine.StatusSkipped {
		t.Skip("root reads a 0000 directory: the refusal cannot be simulated here")
	}
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s, error = %v", res.Status, res.Error)
	}
}

// TestUnparsable: a construct outside the reader's subset publishes nothing from
// the file, and the line is named.
func TestUnparsable(t *testing.T) {
	res, out := run(t, map[string]string{
		"/etc/vault.d/broken.hcl": "ui = upper(\"yes\")\n",
	})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s, error = %v", res.Status, res.Error)
	}
	if out.Server != nil {
		t.Error("half a file was published as a declaration")
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "broken.hcl") {
		t.Errorf("notes = %+v, want the file named", res.Notes)
	}
}

// TestAbsent: nothing on this host is `skipped`, not an empty answer.
func TestAbsent(t *testing.T) {
	res, _ := run(t, map[string]string{"/etc/os-release": "ID=debian\n"})
	if res.Status != engine.StatusSkipped || res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("status = %s, error = %v", res.Status, res.Error)
	}
}

// TestEvidenceWithoutDeclaration: an installed binary with the declaration in
// argv is `ok` with a note, and never "not installed".
func TestEvidenceWithoutDeclaration(t *testing.T) {
	res, out := run(t, map[string]string{"/usr/bin/vault": "binary"})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Evidence) != 1 || out.Evidence[0].Kind != "binary" {
		t.Errorf("evidence = %+v", out.Evidence)
	}
	if len(res.Notes) == 0 {
		t.Error("no note: the argv limit must be said, not implied")
	}
}

// TestBooleanSpelling: Vault types `tls_disable` as a string and `ui` as a bool,
// and a host writes both. A third spelling is refused with a note, never coerced.
func TestBooleanSpelling(t *testing.T) {
	_, out := run(t, map[string]string{
		"/etc/vault.d/v.hcl": "ui = true\nlistener \"tcp\" {\n  address = \":8200\"\n  tls_disable = \"true\"\n}\n",
	})
	if out.Server == nil || len(out.Server.Declared.Listeners) != 1 {
		t.Fatalf("listeners = %+v", out.Server)
	}
	if v := out.Server.Declared.Listeners[0].TLSDisabled; v == nil || !*v {
		t.Errorf("string spelling of tls_disable = %v, want true", v)
	}

	res, out := run(t, map[string]string{
		"/etc/vault.d/v.hcl": "ui = true\nlistener \"tcp\" {\n  tls_disable = \"yes\"\n}\n",
	})
	if out.Server.Declared.Listeners[0].TLSDisabled != nil {
		t.Error("a manufactured boolean was published")
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "tls_disable") {
		t.Errorf("notes = %+v, want the spelling named", res.Notes)
	}
}

// TestSecretForms: the three indirections are three findings, and a literal is
// the one that matters.
func TestSecretForms(t *testing.T) {
	_, out := run(t, map[string]string{
		"/etc/vault.d/v.hcl": `storage "raft" {
  path = "/data"
  token = "string://s.verysecret"
}
seal "transit" {
  address        = "https://vault:8200"
  token          = "env://VAULT_TRANSIT_TOKEN"
  pin            = "file:///etc/vault/pin"
  tls_client_key = "-----BEGIN PRIVATE KEY-----"
}`,
	})
	if out.Server == nil {
		t.Fatal("server is nil")
	}
	r := refs(out.Server.SecretRefs)
	if r["seal.token"] != "env:VAULT_TRANSIT_TOKEN" {
		t.Errorf("seal.token = %q", r["seal.token"])
	}
	if r["seal.pin"] != "file:/etc/vault/pin" {
		t.Errorf("seal.pin = %q", r["seal.pin"])
	}
	if r["storage.token"] != "literal" {
		t.Errorf("storage.token = %q, want a literal with no reference", r["storage.token"])
	}
	if strings.Contains(enginetest.JSON(t, out), "verysecret") {
		t.Error("a `string://` secret reached the payload")
	}
	if strings.Contains(enginetest.JSON(t, out), "BEGIN PRIVATE KEY") {
		t.Error("an inline seal key reached the payload")
	}
	// A seal parameter this build neither publishes nor names as a secret is
	// named as unmodelled: silence there would be the wrong kind of quiet.
	if got := strings.Join(out.Server.Unmapped, ","); !strings.Contains(got, "seal.tls_client_key") {
		t.Errorf("unmapped = %q, want seal.tls_client_key named", got)
	}
}

// TestFileBackend: the `file` backend's store is counted, not parsed, and a
// remote backend publishes no data_dir at all — "this host holds no state" is
// the answer.
func TestFileBackend(t *testing.T) {
	_, out := run(t, map[string]string{
		"/etc/vault.d/v.hcl": "storage \"file\" {\n  path = \"/vault/file\"\n}\n",
		"/vault/file/core/a": "a",
		"/vault/file/core/b": "b",
	})
	if out.Server == nil || out.Server.DataDir == nil {
		t.Fatalf("data_dir = %+v", out.Server)
	}
	dd := out.Server.DataDir
	if !dd.Present || dd.Entries == nil || *dd.Entries != 1 {
		t.Errorf("entries = %v, want 1 top-level entry (core/)", dd.Entries)
	}

	_, out = run(t, map[string]string{
		"/etc/vault.d/v.hcl": "storage \"consul\" {\n  address = \"127.0.0.1:8500\"\n}\n",
	})
	if out.Server == nil || out.Server.DataDir != nil {
		t.Errorf("data_dir = %+v, want nil for a remote backend", out.Server)
	}
	if got := strings.Join(out.Server.Unmapped, ","); got != "storage.address" {
		t.Errorf("unmapped = %s, want the backend's parameter named", got)
	}
}

// TestUnsealedStoreIsNotAnEmptyOne: a declared path that is not there is
// present=false with every count null.
func TestMissingStore(t *testing.T) {
	_, out := run(t, map[string]string{
		"/etc/vault.d/v.hcl": "storage \"raft\" {\n  path = \"/opt/vault/data\"\n}\n",
	})
	dd := out.Server.DataDir
	if dd == nil || dd.Present {
		t.Fatalf("data_dir = %+v", dd)
	}
	if dd.VaultDBBytes != nil || dd.RaftDBBytes != nil || dd.NodeIDEffective != nil {
		t.Errorf("counts on an absent store = %+v", dd)
	}
}

// TestEmptyNodeID: Vault writes node-id when it assigns a GUID. An empty file is
// a presence, not an absence, and the effective id is simply not there yet.
func TestEmptyNodeID(t *testing.T) {
	_, out := run(t, map[string]string{
		"/etc/vault.d/v.hcl": "storage \"raft\" {\n  path = \"/data\"\n}\n",
		"/data/vault.db":     "x",
		"/data/node-id":      "",
	})
	dd := out.Server.DataDir
	if dd == nil || !dd.Present {
		t.Fatalf("data_dir = %+v", dd)
	}
	if !dd.NodeIDPresent {
		t.Error("node_id_present = false for a node-id file that exists")
	}
	if dd.NodeIDEffective != nil {
		t.Errorf("node_id_effective = %v, want null for an empty file", dd.NodeIDEffective)
	}
}

// TestBudget: a file cut by our own cap is not parsed, and the cap is named as
// ours (AGENTS rule 8) — a declaration cut in half can lose a listener or a seal.
func TestBudget(t *testing.T) {
	big := "ui = true\n# " + strings.Repeat("x", 70*1024) + "\n"
	res, out := run(t, map[string]string{"/etc/vault.d/vault.hcl": big})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeBudget {
		t.Fatalf("status = %s, error = %v", res.Status, res.Error)
	}
	if out.Server != nil {
		t.Error("a truncated file was parsed")
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "cap") {
		t.Errorf("notes = %+v, want our cap named", res.Notes)
	}
}

// TestExtensions: Vault loads `.hcl` and `.json` from a directory and nothing
// else, so a file outside the list is not part of the configuration and is not
// published as a source either.
func TestExtensions(t *testing.T) {
	_, out := run(t, map[string]string{
		"/etc/vault.d/vault.hcl": "ui = true\n",
		"/etc/vault.d/notes.txt": "this is not a configuration file\n",
	})
	for _, row := range out.Sources {
		if strings.HasSuffix(row.Path, ".txt") {
			t.Errorf("sources = %+v, want the .txt file left out", out.Sources)
		}
	}
	if out.Server == nil {
		t.Fatal("the .hcl file was not read")
	}
}

// TestModelledKeysIdentifyTheirDaemon pins an invariant that is invisible
// otherwise: every scalar this build publishes must also be a marker that names
// the daemon when it is the only thing a file declares. `cluster_name` shipped
// published-but-not-classifying for exactly as long as it took this test to be
// written, which is why it is written.
func TestModelledKeysIdentifyTheirDaemon(t *testing.T) {
	shared := map[string]bool{
		"pid_file": true, "log_level": true, "log_format": true, "log_file": true,
	}
	check := func(name string, modelled map[string]bool, own, other map[string]bool) {
		for key := range modelled {
			root, _, _ := strings.Cut(key, ".")
			if shared[root] || blockUnits[root] {
				continue
			}
			if !own[root] {
				t.Errorf("%s: %q is published but does not identify the daemon", name, root)
			}
			if other[root] {
				t.Errorf("%s: %q identifies both daemons, so it cannot identify either", name, root)
			}
			if strings.Contains(key, ".") {
				t.Errorf("%s: %q is nested under a block unit and should not be a file-wide scalar", name, key)
			}
		}
	}
	check("server", serverModelled, serverStanzas, agentStanzas)
	check("agent", agentModelled, agentStanzas, serverStanzas)
}
