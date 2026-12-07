package consul

import (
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
		t.Fatalf("data is %T, want consul.data", res.Data)
	}
	return res, out
}

// TestAgentAndRegistrations is the documented shape end to end: two agent files
// where the later one wins, one service file with two checks, and the data
// directory that says this agent keeps server state.
func TestAgentAndRegistrations(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/10-common.hcl": `
datacenter = "dc1"
node_name  = "web-01"
server     = false
retry_join = ["10.0.0.1", "10.0.0.2"]
ports {
  http = 8500
  dns  = 8600
}
data_dir = "/opt/consul"
encrypt  = "gossip-key-material"
acl {
  enabled = true
  tokens {
    agent = "agent-token-material"
  }
}
telemetry {
  prometheus_retention_time = "24h"
}
`,
		"/etc/consul.d/20-server.hcl": `
server           = true
bootstrap_expect = 3
`,
		"/etc/consul.d/web.hcl": `
service {
  name    = "web"
  id      = "web-1"
  address = "10.0.0.5"
  port    = 8080
  tags    = ["v1", "http"]
  meta    = { team = "core" }
  check {
    name     = "web health"
    http     = "http://user:pass@127.0.0.1:8080/health"
    header   = { Authorization = ["Bearer tok"] }
    interval = "10s"
    timeout  = "3s"
  }
  check {
    name   = "restart web"
    script = "/usr/local/bin/check-web --deep"
  }
}
`,
		"/opt/consul/raft/raft.db":    "raft",
		"/opt/consul/acl-tokens.json": "{}",
	})

	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if out.Agent == nil {
		t.Fatal("agent is nil")
	}
	if got := strings.Join(out.Agent.ConfigPaths, ","); got !=
		"/etc/consul.d/10-common.hcl,/etc/consul.d/20-server.hcl,/etc/consul.d/web.hcl" {
		t.Errorf("config_paths = %q, want lexical read order", got)
	}
	if out.Agent.Role != roleServer {
		t.Errorf("role = %q, want server (server = true in the later file)", out.Agent.Role)
	}
	d := out.Agent.Declared
	if d == nil {
		t.Fatal("declared is nil")
	}
	if d.Datacenter == nil || *d.Datacenter != "dc1" {
		t.Errorf("datacenter = %v", d.Datacenter)
	}
	if d.BootstrapExpect == nil || *d.BootstrapExpect != 3 {
		t.Errorf("bootstrap_expect = %v", d.BootstrapExpect)
	}
	if got := strings.Join(d.RetryJoin, ","); got != "10.0.0.1,10.0.0.2" {
		t.Errorf("retry_join = %q", got)
	}
	if d.Ports.HTTP == nil || *d.Ports.HTTP != 8500 {
		t.Errorf("ports.http = %v", d.Ports.HTTP)
	}
	if d.Ports.HTTPS != nil {
		t.Errorf("ports.https = %v, want null when the file is silent", d.Ports.HTTPS)
	}
	if got := strings.Join(d.ACL.TokensDeclared, ","); got != "agent" {
		t.Errorf("tokens_declared = %q, want the slot name only", got)
	}
	if got := strings.Join(out.Agent.Secrets, ","); got != "acl.tokens.agent,encrypt" {
		t.Errorf("secrets = %q, want both names and no value", got)
	}
	// A modelled key's *value* is never published for a secret, and the audit is
	// archived: the whole payload must not carry it.
	body := enginetest.JSON(t, out)
	for _, leak := range []string{"gossip-key-material", "agent-token-material", "Bearer tok", "user:pass"} {
		if strings.Contains(body, leak) {
			t.Errorf("the payload publishes %q", leak)
		}
	}
	// The disagreement between the two agent files is the finding.
	if len(out.Conflicts) != 1 || out.Conflicts[0].Key != "server" {
		t.Fatalf("conflicts = %+v, want one about `server`", out.Conflicts)
	}
	c := out.Conflicts[0]
	if len(c.Values) != 2 || c.Values[1].Path != "/etc/consul.d/20-server.hcl" {
		t.Errorf("conflict values = %+v, want both files in read order", c.Values)
	}
	if c.Winner == nil || *c.Winner != "/etc/consul.d/20-server.hcl" {
		t.Errorf("winner = %v, want the later file", c.Winner)
	}
	// telemetry is unmodelled: its path is named, its value is not ours.
	if got := strings.Join(out.Agent.Unmapped, ","); got != "telemetry.prometheus_retention_time" {
		t.Errorf("unmapped = %q", got)
	}
	if out.Agent.DataDir == nil || !out.Agent.DataDir.RaftDBPresent || !out.Agent.DataDir.PersistedACLTokens {
		t.Errorf("data_dir = %+v, want raft state and the persisted token store named", out.Agent.DataDir)
	}

	if len(out.Services) != 1 {
		t.Fatalf("services = %+v, want one", out.Services)
	}
	svc := out.Services[0]
	if svc.Name == nil || *svc.Name != "web" || svc.Port == nil || *svc.Port != 8080 {
		t.Errorf("service = %+v", svc)
	}
	if got := strings.Join(svc.Tags, ","); got != "http,v1" {
		t.Errorf("tags = %q, want sorted", got)
	}
	if got := strings.Join(svc.MetaKeys, ","); got != "team" {
		t.Errorf("meta_keys = %q, want the name only", got)
	}
	if len(svc.Checks) != 2 {
		t.Fatalf("checks = %+v, want two", svc.Checks)
	}
	// Sorted by name: "restart web" before "web health".
	script := svc.Checks[0]
	if script.Kind != "script" || script.Program == nil || *script.Program != "/usr/local/bin/check-web" {
		t.Errorf("script check = %+v", script)
	}
	if script.ArgsCount == nil || *script.ArgsCount != 1 {
		t.Errorf("args_count = %v, want 1: the count, never the argv", script.ArgsCount)
	}
	health := svc.Checks[1]
	if health.Kind != "http" || health.Target == nil || *health.Target != "http://127.0.0.1:8080/health" {
		t.Errorf("http check = %+v, want the userinfo gone", health)
	}
	if got := strings.Join(health.HeaderKeys, ","); got != "Authorization" {
		t.Errorf("header_keys = %q, want the name only", got)
	}
	if health.ServiceName == nil || *health.ServiceName != "web" {
		t.Errorf("service_name = %v", health.ServiceName)
	}
}

// TestJSONConfigFile: the same declarations through JSON, including the
// `services` list and a node-level check.
func TestJSONConfigFile(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.json": `{
  "datacenter": "dc2",
  "server": false,
  "services": [
    {"name": "db", "port": 5432, "checks": [{"name": "pg", "tcp": "127.0.0.1:5432", "interval": "10s"}]}
  ],
  "checks": [{"name": "disk", "args": ["/usr/local/bin/df-check", "--warn", "90"]}]
}`,
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if len(out.Services) != 1 || out.Services[0].Name == nil || *out.Services[0].Name != "db" {
		t.Fatalf("services = %+v", out.Services)
	}
	if len(out.Services[0].Checks) != 1 || out.Services[0].Checks[0].Kind != "tcp" {
		t.Errorf("checks = %+v", out.Services[0].Checks)
	}
	if len(out.Checks) != 1 || out.Checks[0].Kind != "script" {
		t.Fatalf("node-level checks = %+v, want one script check", out.Checks)
	}
	if out.Checks[0].Program == nil || *out.Checks[0].Program != "/usr/local/bin/df-check" {
		t.Errorf("program = %v", out.Checks[0].Program)
	}
	if out.Checks[0].ServiceName != nil {
		t.Error("a node-level check carries a service name")
	}
}

// TestTwoSourcesHaveNoWinner: two ladder entries contributing means the order is
// argv, so a disagreement has no winner — the null, not a guess.
func TestTwoSourcesHaveNoWinner(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/10-common.hcl": "server = false\n",
		"/etc/consul.json":            `{"server": true}`,
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].Winner != nil {
		t.Fatalf("conflicts = %+v, want one with a null winner", out.Conflicts)
	}
	if out.Agent.Declared.Server != nil {
		t.Errorf("server = %v, want null: publishing one of the two would be a guess", out.Agent.Declared.Server)
	}
}

// TestUnparsableFile: an HCL file outside the subset publishes nothing from
// itself, and the agent keeps the outcome that says so.
func TestUnparsableFile(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/broken.hcl": "server = upper(\"yes\")\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	if out.Agent.Declared != nil {
		t.Error("an unparsable file produced a declaration")
	}
	if out.Agent.Outcome != outcomeUnparsable {
		t.Errorf("agent outcome = %q, want unparsable", out.Agent.Outcome)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "broken.hcl") {
		t.Errorf("notes = %+v, want the file named", res.Notes)
	}
}

// TestTruncatedFileIsNotParsed: a file cut by our cap is not parsed, and the cap
// is named as ours (rule 8).
func TestTruncatedFileIsNotParsed(t *testing.T) {
	var b strings.Builder
	for b.Len() < 70<<10 {
		b.WriteString("# padding so the readable part is a comment\n")
	}
	b.WriteString("server = true\n")
	dir := enginetest.Tree(t, map[string]string{"/etc/consul.d/big.hcl": b.String()})

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("status = %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if out.Agent.Declared != nil {
		t.Error("a truncated file produced a declaration")
	}
	if !strings.Contains(res.Error.Message, "cap") {
		t.Errorf("message %q does not name our cap", res.Error.Message)
	}
}

// TestEvidenceOnly: consul installed, no configuration anywhere this build
// looks. The declaration is -config-dir, which is argv: our limit, stated.
func TestEvidenceOnly(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/usr/bin/consul": "binary"})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok with a note", res.Status, res.Error)
	}
	if out.Agent == nil || out.Agent.Outcome != outcomeAbsent {
		t.Fatalf("agent = %+v, want the absent outcome", out.Agent)
	}
	if len(out.Evidence) != 1 {
		t.Fatalf("evidence = %+v, want the binary", out.Evidence)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "-config-dir") {
		t.Fatalf("notes = %+v, want one naming the argv we do not read", res.Notes)
	}
}

// TestEmptyHost: nothing, and the four ladder entries are still published as
// consulted — "nothing here" and "I did not look" stay two findings.
func TestEmptyHost(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("error = %+v, want not_found", res.Error)
	}
}

// TestDeniedDirectory: a 0750 consul:consul tree read by another uid. Root can
// read anything, so the case is skipped where the refusal cannot be simulated.
func TestDeniedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 directory: the refusal cannot be simulated here")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/consul.hcl": "server = true\n",
		"/usr/bin/consul":          "binary",
	})
	deniedDir := filepath.Join(dir, "etc/consul.d")
	if err := os.Chmod(deniedDir, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(deniedDir, 0o755) })

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if len(out.Evidence) == 0 {
		t.Error("a refused tree lost the evidence that Consul is installed")
	}
	found := false
	for _, s := range out.Sources {
		if s.Path == "/etc/consul.d" && s.Outcome == outcomeDenied {
			found = true
		}
	}
	if !found {
		t.Errorf("sources = %+v, want the directory as denied", out.Sources)
	}
}

// TestServiceWithoutName: the agent is the validator, not this collector. A
// block it would reject is published as it stands, with a null name.
func TestServiceWithoutName(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/svc.hcl": "service {\n  port = 9000\n}\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if len(out.Services) != 1 || out.Services[0].Name != nil {
		t.Fatalf("services = %+v, want one with name null", out.Services)
	}
}

// TestBadTypeIsRefused: consul refuses a boolean key given a string, and so does
// this build: a boolean manufactured from "yes" is the kind of guess a reader
// would act on.
func TestBadTypeIsRefused(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/bad.hcl": "server = \"not-a-bool\"\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	if out.Agent.Declared != nil {
		t.Error("a bad value still produced a declaration")
	}
}

// TestListsAreArrays: a consumer must never special-case a null where an array
// is promised.
func TestListsAreArrays(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/consul.d/agent.hcl": "datacenter = \"dc1\"\n",
	})
	_, out := collect(t, dir)
	if out.Services == nil || out.Checks == nil || out.Conflicts == nil ||
		out.Sources == nil || out.Evidence == nil {
		t.Error("a top-level list is nil")
	}
	d := out.Agent.Declared
	if d.RetryJoin == nil || d.RetryJoinWAN == nil || d.ACL.TokensDeclared == nil {
		t.Errorf("declared lists = %+v, want empty arrays", d)
	}
	if out.Agent.Unmapped == nil || out.Agent.Secrets == nil {
		t.Error("agent lists are nil")
	}
}
