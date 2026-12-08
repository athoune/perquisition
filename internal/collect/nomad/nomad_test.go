package nomad

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func collect(t *testing.T, dir string) (*engine.Result, data) {
	t.Helper()
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if res.Status == engine.StatusSkipped {
		return res, data{}
	}
	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T, want nomad.data", res.Data)
	}
	return res, out
}

// fixtureRoot is the committed fixture tree (testdata/roots/nomad/<case>/),
// reachable as a root directly: collectors read through fsx, so a checked-in
// directory is a host (SPECS.md §11).
const fixtureRoot = "../../../testdata/roots/nomad/"

// TestPackagedHost is the fixture the live run of 2.1.1 produced the shape of: a
// packaged install (one node, both modes), a later file that tries to turn the
// server off, an empty EnvironmentFile, and the data directory the daemon really
// creates — including the keyring, which lives under `server/` and not under
// `data_dir` (the first version of this collector got that wrong, and only a real
// host said so).
func TestPackagedHost(t *testing.T) {
	res, out := collect(t, fixtureRoot+"package")
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%+v), want ok", res.Status, res.Error)
	}
	a := out.Agent
	if a.Role != roleBoth {
		t.Errorf("role = %q, want both (the package enables both modes)", a.Role)
	}
	want := []string{"/etc/nomad.d/nomad.hcl", "/etc/nomad.d/zz-server-off.hcl"}
	if strings.Join(a.ConfigPaths, ",") != strings.Join(want, ",") {
		t.Errorf("config_paths = %v, want %v", a.ConfigPaths, want)
	}
	if len(out.Ignored) != 1 {
		t.Fatalf("ignored = %+v", out.Ignored)
	}
	ig := out.Ignored[0]
	if ig.Path != "/etc/nomad.d/zz-server-off.hcl" || ig.Key != "server.enabled" ||
		ig.Reason != reasonEmpty || ig.Value == nil || *ig.Value != "false" {
		t.Errorf("ignored = %+v", ig)
	}
	if len(out.Conflicts) != 0 {
		t.Errorf("conflicts = %+v, want none: the daemon discards the later false", out.Conflicts)
	}

	dd := a.DataDir
	if dd == nil {
		t.Fatal("data_dir is nil")
	}
	if !dd.Keystore.Present || dd.Keystore.Path != "/opt/nomad/data/server/keystore" {
		t.Errorf("keystore = %+v, want the axis under server/", dd.Keystore)
	}
	if !dd.Alloc.Present || dd.Alloc.Entries == nil || *dd.Alloc.Entries != 1 {
		t.Errorf("alloc = %+v, want present with one entry", dd.Alloc)
	}
	if a.Environment.Outcome != outcomeRead || len(a.Environment.Names) != 0 {
		t.Errorf("environment = %+v, want an empty file that was read", a.Environment)
	}
}

// TestDeniedAllocListing: a directory that exists and refuses its listing is
// `present: true, entries: null` — a false there would blame the host for a limit
// of ours (rule 8). The live run found the first version publishing `present:
// false` for a 0711 allocation directory.
func TestDeniedAllocListing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0111 directory: the refusal cannot be simulated here")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/nomad.hcl":                    "data_dir = \"/opt/nomad/data\"\nclient {\n  enabled = true\n}\n",
		"/opt/nomad/data/alloc/aaaa-1111/alloc/tmp": "x",
	})
	alloc := filepath.Join(dir, "opt/nomad/data/alloc")
	if err := os.Chmod(alloc, 0o111); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(alloc, 0o755) })

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%+v, want partial/permission_denied", res.Status, res.Error)
	}
	a := out.Agent.DataDir
	if a == nil || !a.Alloc.Present {
		t.Fatalf("alloc = %+v, want present: the directory exists", a.Alloc)
	}
	if a.Alloc.Entries != nil {
		t.Errorf("entries = %d, want null: the listing was refused", *a.Alloc.Entries)
	}
}

// TestServerAndClient is the documented shape end to end: two files where the
// later one wins a scalar, an empty value the daemon discards, a plugin with a
// privileged switch, a host volume, an audit-free host with telemetry named, the
// packaged environment file, and a data directory that says this agent keeps
// server state and has run allocations.
func TestServerAndClient(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-base.hcl": `
data_dir   = "/var/lib/nomad"
datacenter = "dc1"
bind_addr  = "0.0.0.0"
ports { http = 4646 }
tls {
  http                   = true
  rpc                    = true
  ca_file                = "/etc/nomad.d/ca.crt"
  cert_file              = "/etc/nomad.d/nomad.crt"
  key_file               = "/etc/nomad.d/nomad.key"
  verify_server_hostname = true
}
server {
  enabled          = true
  bootstrap_expect = 3
  encrypt          = "gossip-key-material"
}
acl {
  enabled           = true
  token_ttl         = "30s"
  replication_token = "replication-token-material"
}
telemetry { prometheus_metrics = true }
plugin "docker" {
  config {
    auth {
      config = "/etc/docker-auth.json"
    }
    allow_privileged = true
  }
}
`,
		"/etc/nomad.d/20-client.hcl": `
server {
  enabled          = false   # discarded: a plain bool's empty value
  bootstrap_expect = 5
}
client {
  enabled    = true
  servers    = ["10.0.0.1:4647"]
  node_class = "prod"
  meta { team = "core" }
  options { "driver.allowlist" = "docker,exec" }
  host_volume "certs" {
    path      = "/etc/ssl/certs"
    read_only = true
  }
}
`,
		"/etc/nomad.d/nomad.env":                    "# the unit's EnvironmentFile\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
		"/etc/nomad.d/nomad.key":                    "key-material",
		"/var/lib/nomad/server/raft/raft.db":        "raft",
		"/var/lib/nomad/server/serf/local.snapshot": "serf",
		"/var/lib/nomad/alloc/aaaa-1111/alloc/tmp":  "alloc",
	})

	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%+v), want ok", res.Status, res.Error)
	}
	a := out.Agent
	if a == nil || a.Declared == nil {
		t.Fatal("agent.declared is nil")
	}
	if a.Outcome != outcomeRead {
		t.Errorf("outcome = %q, want read", a.Outcome)
	}
	if a.Role != roleBoth {
		t.Errorf("role = %q, want both", a.Role)
	}
	want := []string{"/etc/nomad.d/10-base.hcl", "/etc/nomad.d/20-client.hcl"}
	if strings.Join(a.ConfigPaths, ",") != strings.Join(want, ",") {
		t.Errorf("config_paths = %v, want %v (read order)", a.ConfigPaths, want)
	}

	d := a.Declared
	if d.Datacenter == nil || *d.Datacenter != "dc1" {
		t.Errorf("datacenter = %v", d.Datacenter)
	}
	if d.Server.Enabled == nil || !*d.Server.Enabled {
		t.Errorf("server.enabled = %v, want true (a later false is discarded)", d.Server.Enabled)
	}
	if d.Server.BootstrapExpect == nil || *d.Server.BootstrapExpect != 5 {
		t.Errorf("bootstrap_expect = %v, want 5", d.Server.BootstrapExpect)
	}
	if d.Client.Enabled == nil || !*d.Client.Enabled {
		t.Errorf("client.enabled = %v", d.Client.Enabled)
	}
	if strings.Join(d.Client.Servers, ",") != "10.0.0.1:4647" {
		t.Errorf("client.servers = %v", d.Client.Servers)
	}
	if d.Client.NodeClass == nil || *d.Client.NodeClass != "prod" {
		t.Errorf("node_class = %v", d.Client.NodeClass)
	}
	if strings.Join(d.Client.MetaKeys, ",") != "team" {
		t.Errorf("meta_keys = %v", d.Client.MetaKeys)
	}
	if strings.Join(d.Client.DriverAllowlist, ",") != "docker,exec" {
		t.Errorf("driver_allowlist = %v", d.Client.DriverAllowlist)
	}
	if len(d.Client.HostVolumes) != 1 {
		t.Fatalf("host_volumes = %+v", d.Client.HostVolumes)
	}
	vol := d.Client.HostVolumes[0]
	if vol.Name != "certs" || vol.Path == nil || *vol.Path != "/etc/ssl/certs" ||
		vol.ReadOnly == nil || !*vol.ReadOnly || vol.SourcePath != "/etc/nomad.d/20-client.hcl" {
		t.Errorf("host_volume = %+v", vol)
	}
	if d.Ports.HTTP == nil || *d.Ports.HTTP != 4646 {
		t.Errorf("ports.http = %v", d.Ports.HTTP)
	}
	if d.TLS.KeyPresent == nil || !*d.TLS.KeyPresent {
		t.Errorf("tls.key_present = %v, want true", d.TLS.KeyPresent)
	}
	if d.ACL.Enabled == nil || !*d.ACL.Enabled {
		t.Errorf("acl.enabled = %v", d.ACL.Enabled)
	}

	if len(d.Plugins) != 1 {
		t.Fatalf("plugins = %+v", d.Plugins)
	}
	p := d.Plugins[0]
	if p.Name != "docker" || p.AllowPrivileged == nil || !*p.AllowPrivileged {
		t.Errorf("plugin = %+v", p)
	}
	if strings.Join(p.ConfigKeys, ",") != "allow_privileged,auth" {
		t.Errorf("config_keys = %v", p.ConfigKeys)
	}

	// The two secrets are named, never published.
	if strings.Join(a.Secrets, ",") != "acl.replication_token,server.encrypt" {
		t.Errorf("secrets = %v", a.Secrets)
	}
	if strings.Contains(strings.Join(a.Secrets, " "), "material") {
		t.Error("a secret value was published")
	}

	// The discarded line is the finding.
	if len(out.Ignored) != 1 {
		t.Fatalf("ignored = %+v", out.Ignored)
	}
	ig := out.Ignored[0]
	if ig.Key != "server.enabled" || ig.Reason != reasonEmpty || ig.Value == nil || *ig.Value != "false" ||
		ig.Path != "/etc/nomad.d/20-client.hcl" {
		t.Errorf("ignored = %+v", ig)
	}

	// A scalar both files set, and disagree about.
	if len(out.Conflicts) != 1 {
		t.Fatalf("conflicts = %+v", out.Conflicts)
	}
	c := out.Conflicts[0]
	if c.Key != "server.bootstrap_expect" || c.WinnerPath != "/etc/nomad.d/20-client.hcl" || len(c.Values) != 2 {
		t.Errorf("conflict = %+v", c)
	}

	if strings.Join(a.Unmapped, ",") != "telemetry.prometheus_metrics" {
		t.Errorf("unmapped = %v", a.Unmapped)
	}
	if a.Environment.Outcome != outcomeRead || strings.Join(a.Environment.Names, ",") != "AWS_ACCESS_KEY_ID" {
		t.Errorf("environment = %+v", a.Environment)
	}

	dd := a.DataDir
	if dd == nil {
		t.Fatal("data_dir is nil")
	}
	if !dd.Present || !dd.Server.RaftDirPresent || !dd.Server.RaftDBPresent || !dd.Server.SerfDirPresent {
		t.Errorf("data_dir.server = %+v", dd.Server)
	}
	if !dd.Alloc.Present || dd.Alloc.Entries == nil || *dd.Alloc.Entries != 1 || dd.Alloc.Truncated {
		t.Errorf("data_dir.alloc = %+v", dd.Alloc)
	}
}

// TestBlockRowsAreSorted: a named block is one row per declaration, ordered by
// (name, source_path), so the directory listing is not the audit's order — and
// a block that never wrote a name sorts before one that did.
func TestBlockRowsAreSorted(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-a.hcl": "plugin \"zzz\" {\n  config {\n    enabled = true\n  }\n}\nvault {\n  name    = \"b\"\n  enabled = true\n}\n",
		"/etc/nomad.d/20-b.hcl": "plugin \"aaa\" {\n  config {\n    enabled = true\n  }\n}\nvault {\n  enabled = false\n}\n",
	})
	_, out := collect(t, dir)
	d := out.Agent.Declared
	if len(d.Plugins) != 2 || d.Plugins[0].Name != "aaa" || d.Plugins[1].Name != "zzz" {
		t.Fatalf("plugins = %+v, want aaa then zzz", d.Plugins)
	}
	if len(d.Vault) != 2 || d.Vault[0].Name != nil || d.Vault[1].Name == nil || *d.Vault[1].Name != "b" {
		t.Fatalf("vault = %+v, want the nameless block first", d.Vault)
	}
}

// TestPointerFieldOverrides is the mirror image of the discarded bool: a pointer
// field takes a later `false`, so the two files do conflict and the second wins.
func TestPointerFieldOverrides(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-base.hcl": "disable_update_check = true\n",
		"/etc/nomad.d/20-hard.hcl": "disable_update_check = false\n",
	})
	_, out := collect(t, dir)
	d := out.Agent.Declared
	if d.DisableUpdateCheck == nil || *d.DisableUpdateCheck {
		t.Fatalf("disable_update_check = %v, want false (a pointer takes it)", d.DisableUpdateCheck)
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].Key != "disable_update_check" {
		t.Fatalf("conflicts = %+v", out.Conflicts)
	}
	if out.Conflicts[0].WinnerPath != "/etc/nomad.d/20-hard.hcl" {
		t.Errorf("winner = %q", out.Conflicts[0].WinnerPath)
	}
	if len(out.Ignored) != 0 {
		t.Errorf("ignored = %+v, want none: a pointer's false took effect", out.Ignored)
	}
}

// TestReplacedList: server_join's lists are replaced by the next non-empty one,
// not appended, and the file that lost is named.
func TestReplacedList(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-join.hcl": "server {\n  enabled = true\n  server_join {\n    retry_join = [\"a\"]\n  }\n}\n",
		"/etc/nomad.d/20-join.hcl": "server {\n  server_join {\n    retry_join = [\"b\"]\n  }\n}\n",
	})
	_, out := collect(t, dir)
	d := out.Agent.Declared
	if strings.Join(d.Server.ServerJoin.RetryJoin, ",") != "b" {
		t.Errorf("retry_join = %v, want [b] (replaced, not appended)", d.Server.ServerJoin.RetryJoin)
	}
	if len(out.Ignored) != 1 || out.Ignored[0].Reason != reasonReplaced ||
		out.Ignored[0].Key != "server.server_join.retry_join" || out.Ignored[0].Value != nil {
		t.Errorf("ignored = %+v", out.Ignored)
	}
	if out.Ignored[0].Path != "/etc/nomad.d/10-join.hcl" {
		t.Errorf("ignored path = %q, want the file whose list was replaced", out.Ignored[0].Path)
	}
}

// TestAppendedList: client.servers is appended by the daemon, so two files are a
// union and never a conflict.
func TestAppendedList(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-a.hcl": "client {\n  enabled = true\n  servers = [\"b:4647\"]\n}\n",
		"/etc/nomad.d/20-b.hcl": "client {\n  servers = [\"a:4647\"]\n}\n",
	})
	_, out := collect(t, dir)
	got := strings.Join(out.Agent.Declared.Client.Servers, ",")
	if got != "a:4647,b:4647" {
		t.Errorf("client.servers = %q, want the sorted union", got)
	}
	if len(out.Conflicts) != 0 {
		t.Errorf("conflicts = %+v, want none: the daemon appends", out.Conflicts)
	}
}

// TestJSONAgent: the same keys through the JSON form, and the role derived from
// it. Labels do not exist there, which is why the reader keeps them apart.
func TestJSONAgent(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/agent.json": `{"datacenter":"dc2","server":{"enabled":true,"bootstrap_expect":1}}`,
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%+v)", res.Status, res.Error)
	}
	if out.Agent.Role != roleServer {
		t.Errorf("role = %q, want server", out.Agent.Role)
	}
	if out.Agent.Declared.Datacenter == nil || *out.Agent.Declared.Datacenter != "dc2" {
		t.Errorf("datacenter = %v", out.Agent.Declared.Datacenter)
	}
}

// TestUnparsableFile: a construct outside the subset is a named refusal, and
// nothing from that file is published — the declaration the readable files do
// carry is still published, and `sources[]` names the file that was cut.
func TestUnparsableFile(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-base.hcl": "datacenter = \"dc1\"\n",
		"/etc/nomad.d/20-bad.hcl":  "region = upper(\"x\")\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s/%+v, want partial/parse_error", res.Status, res.Error)
	}
	if out.Agent.Declared == nil {
		t.Fatal("the readable file produced no declaration")
	}
	if got := out.Agent.Declared.Datacenter; got == nil || *got != "dc1" {
		t.Errorf("datacenter = %v, want the readable file's value", got)
	}
	if out.Agent.Declared.Region != nil {
		t.Errorf("region = %v, want null: it came from the refused file", out.Agent.Declared.Region)
	}
	found := false
	for _, s := range out.Sources {
		if s.Path == "/etc/nomad.d/20-bad.hcl" && s.Outcome == outcomeUnparsable {
			found = true
		}
	}
	if !found {
		t.Errorf("sources = %+v, want the refused file named", out.Sources)
	}
}

// TestBlockWithoutLabel: `plugin { … }` is a file Nomad's decoder rejects, and
// the whole file is refused rather than published with an empty name.
func TestBlockWithoutLabel(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/10-base.hcl": "plugin {\n  config {\n    enabled = true\n  }\n}\n",
	})
	res, _ := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s/%+v, want partial/parse_error", res.Status, res.Error)
	}
}

// TestEmptyHost: a host with no Nomad is skipped, not answered with four absent
// rows.
func TestEmptyHost(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("error = %+v, want not_found", res.Error)
	}
}

// TestBinaryWithoutConfiguration: installed, configured elsewhere, `ok` with a
// note — never "no Nomad".
func TestBinaryWithoutConfiguration(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/usr/bin/nomad": "binary",
		"/var/lib/nomad/alloc/aaaa-1111/alloc/tmp": "alloc",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%+v), want ok", res.Status, res.Error)
	}
	if out.Agent.Outcome != outcomeAbsent {
		t.Errorf("outcome = %q, want absent", out.Agent.Outcome)
	}
	if out.Agent.Role != roleUnknown {
		t.Errorf("role = %q, want unknown", out.Agent.Role)
	}
	if len(out.Evidence) != 2 {
		t.Errorf("evidence = %+v, want the binary and the data directory", out.Evidence)
	}
	if !hasNote(res, "installed and no configuration file declares it") {
		t.Errorf("notes = %v, want the argv note", res.Notes)
	}
}

// TestDeniedDirectory: a 0600 file is a refusal, not an absence, and the evidence
// survives it.
func TestDeniedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 directory: the refusal cannot be simulated here")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/nomad.hcl": "server {\n  enabled = true\n}\n",
		"/usr/bin/nomad":         "binary",
	})
	denied := filepath.Join(dir, "etc/nomad.d")
	if err := os.Chmod(denied, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(denied, 0o755) })

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%+v, want partial/permission_denied", res.Status, res.Error)
	}
	if len(out.Evidence) == 0 {
		t.Error("a refused tree lost the evidence that Nomad is installed")
	}
}

// TestEnvironmentValuesAreNeverPublished: the file is where an operator puts
// AWS_*, so the audit is searched for the value, not for the name.
func TestEnvironmentValuesAreNeverPublished(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/nomad.hcl": "server {\n  enabled = true\n}\n",
		"/etc/nomad.d/nomad.env": "AWS_SECRET_ACCESS_KEY=SECRETVALUE\n VAULT_TOKEN=TOKENVALUE\n",
	})
	res, out := collect(t, dir)
	if strings.Join(out.Agent.Environment.Names, ",") != "AWS_SECRET_ACCESS_KEY,VAULT_TOKEN" {
		t.Errorf("names = %v", out.Agent.Environment.Names)
	}
	raw, err := json.Marshal(res.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, secret := range []string{"SECRETVALUE", "TOKENVALUE"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the audit carries %q", secret)
		}
	}
}

// TestUnparsableEnvironment: a file that is not NAME=value assignments is a row,
// and not a partial: the declaration is complete without it.
func TestUnparsableEnvironment(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nomad.d/nomad.hcl": "server {\n  enabled = true\n}\n",
		"/etc/nomad.d/nomad.env": "not an assignment\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%+v), want ok", res.Status, res.Error)
	}
	if out.Agent.Environment.Outcome != outcomeUnparsable {
		t.Errorf("environment.outcome = %q, want unparsable", out.Agent.Environment.Outcome)
	}
}

func hasNote(res *engine.Result, want string) bool {
	for _, note := range res.Notes {
		if strings.Contains(note.Message, want) {
			return true
		}
	}
	return false
}
