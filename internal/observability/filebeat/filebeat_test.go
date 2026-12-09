package filebeat_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	model "github.com/athoune/perquisition/internal/observability"

	// The parser registers itself from its init(); the collector is what turns
	// its rows into the payload, so the tests run through it.
	_ "github.com/athoune/perquisition/internal/collect/observability"
)

// whole is the payload of one audit of a fixture tree.
type whole struct {
	status engine.Status
	code   engine.Code
	data   model.Data
	raw    string
}

func audit(t *testing.T, files map[string]string) whole {
	t.Helper()
	dir := enginetest.Tree(t, files)
	res := enginetest.Run(t, enginetest.Lookup(t, "observability"), dir, enginetest.Options{})
	raw, err := json.Marshal(res.Data)
	if err != nil {
		t.Fatalf("marshal data: %v", err)
	}
	var data model.Data
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("unmarshal data: %v", err)
	}
	var code engine.Code
	if res.Error != nil {
		code = res.Error.Code
	}
	return whole{status: res.Status, code: code, data: data, raw: string(raw)}
}

func inputsByID(t *testing.T, d model.Data) map[string]model.Input {
	t.Helper()
	out := make(map[string]model.Input, len(d.Inputs))
	for _, in := range d.Inputs {
		out[in.ID] = in
	}
	return out
}

// happyTree is one small host: a filestream over a glob, a legacy log input on
// a literal path, one Logstash destination with credentials in clear, and a
// module file with one fileset switched on and one off — the packaged state.
func happyTree() map[string]string {
	return map[string]string{
		"/var/log/app/a.log":         "a\n",
		"/var/log/plain/literal.log": "b\n",
		"/var/log/nginx/error.log":   "e\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: filestream
    id: app
    enabled: true
    paths:
      - /var/log/app/*.log
    tags: [edge, app]
  - type: log
    paths:
      - /var/log/plain/literal.log
    processors:
      - drop_event:
          when:
            equals:
              message: "ignore this"
filebeat.config.modules:
  path: ${path.config}/modules.d/*.yml
output.logstash:
  hosts: ["logstash.example.com:5044"]
  username: shipper
  password: "hunter2-clear-text"
  ssl.enabled: true
`,
		"/etc/filebeat/modules.d/nginx.yml": `- module: nginx
  access:
    enabled: false
  error:
    enabled: true
    var.paths: ["/var/log/nginx/error.log"]
`,
	}
}

func TestGrammarReadsInputsOutputsModules(t *testing.T) {
	got := audit(t, happyTree())
	if got.status != engine.StatusOK {
		t.Fatalf("status = %q (%s), want ok", got.status, got.code)
	}
	if len(got.data.Agents) != 1 {
		t.Fatalf("agents = %+v, want the one filebeat instance", got.data.Agents)
	}
	agent := got.data.Agents[0]
	if agent.ID != "filebeat:system" || agent.Engine != model.EngineFilebeat {
		t.Fatalf("agent = %+v", agent)
	}
	if agent.ManagedBy != model.ManagedLocal {
		t.Fatalf("managed_by = %q, want local: no management block means the file is the configuration", agent.ManagedBy)
	}
	if agent.InForce != nil {
		t.Fatalf("in_force = %v, want null: --path.config lives in ExecStart, which §6.1 refuses", *agent.InForce)
	}
	// config_paths names the entry point and the module file that was read.
	wantPaths := []string{"etc/filebeat/filebeat.yml", "etc/filebeat/modules.d/nginx.yml"}
	if strings.Join(agent.ConfigPaths, ",") != strings.Join(wantPaths, ",") {
		t.Fatalf("config_paths = %v, want %v", agent.ConfigPaths, wantPaths)
	}

	in := inputsByID(t, got.data)
	app, ok := in["filebeat:system:input:app"]
	if !ok {
		t.Fatalf("inputs = %v; want the filestream input", keys(in))
	}
	if app.Kind != model.InputGlob {
		t.Fatalf("app kind = %q, want glob", app.Kind)
	}
	if app.Path == nil || *app.Path != "/var/log/app/*.log" {
		t.Fatalf("app path = %v, want the pattern verbatim", app.Path)
	}
	if app.Matches == nil || app.Matches.Count == nil || *app.Matches.Count != 1 {
		t.Fatalf("app matches = %+v, want one match", app.Matches)
	}
	if app.Matches.Paths[0] != "var/log/app/a.log" {
		t.Fatalf("app matches.paths = %v, want the root-relative match", app.Matches.Paths)
	}
	if app.Enabled == nil || !*app.Enabled {
		t.Fatalf("app enabled = %v, want true", app.Enabled)
	}
	if len(app.Tags) != 2 || app.Tags[0] != "app" || app.Tags[1] != "edge" {
		t.Fatalf("app tags = %v, want the declaration's labels sorted", app.Tags)
	}

	// The legacy log input has no `id` in the file, so the allocator numbers it,
	// and its literal path answers `exists` with a Stat.
	var logInput *model.Input
	for i := range got.data.Inputs {
		if got.data.Inputs[i].ID == "filebeat:system:input:input-1" {
			logInput = &got.data.Inputs[i]
		}
	}
	if logInput == nil {
		t.Fatalf("inputs = %v; want the unnamed log input numbered", keys(in))
	}
	if logInput.Kind != model.InputFile {
		t.Fatalf("log kind = %q, want file", logInput.Kind)
	}
	if logInput.Exists == nil || !*logInput.Exists {
		t.Fatalf("log exists = %v, want true for a literal path that is there", logInput.Exists)
	}
	if logInput.Enabled != nil {
		t.Fatalf("log enabled = %v, want null: the file does not say", *logInput.Enabled)
	}

	// One module file, two filesets: the disabled one is a row, not a silence.
	access, ok := in["filebeat:system:input:nginx-access"]
	if !ok {
		t.Fatalf("inputs = %v; a fileset shipped enabled: false is still a declaration", keys(in))
	}
	if access.Enabled == nil || *access.Enabled {
		t.Fatalf("nginx-access enabled = %v, want false", access.Enabled)
	}
	if access.Kind != model.InputUnknown {
		t.Fatalf("nginx-access kind = %q, want unknown: its paths live in the manifest", access.Kind)
	}
	erro, ok := in["filebeat:system:input:nginx-error"]
	if !ok {
		t.Fatalf("inputs = %v; want the enabled fileset", keys(in))
	}
	if erro.Enabled == nil || !*erro.Enabled {
		t.Fatalf("nginx-error enabled = %v, want true", erro.Enabled)
	}
	if erro.Path == nil || *erro.Path != "/var/log/nginx/error.log" {
		t.Fatalf("nginx-error path = %v", erro.Path)
	}
	if erro.Exists == nil || !*erro.Exists {
		t.Fatalf("nginx-error exists = %v, want true", erro.Exists)
	}

	// Every input routes to the one declared output, through the input's own
	// processor chain.
	wantOut := "filebeat:system:output:logstash"
	for _, row := range got.data.Inputs {
		if len(row.Route) != 1 {
			t.Fatalf("%s route = %+v, want one edge", row.ID, row.Route)
		}
		r := row.Route[0]
		if r.Outcome != model.RouteResolved || len(r.To) != 1 || r.To[0] != wantOut {
			t.Fatalf("%s route = %+v, want resolved to %s", row.ID, r, wantOut)
		}
	}
	if len(app.Route[0].Filters) != 0 {
		t.Fatalf("app route filters = %v, want none: its processors list is empty", app.Route[0].Filters)
	}
	if len(logInput.Route[0].Filters) != 1 {
		t.Fatalf("log route filters = %v, want the drop_event id", logInput.Route[0].Filters)
	}
	if len(got.data.Filters) != 1 || got.data.Filters[0].Kind != "drop_event" {
		t.Fatalf("filters = %+v, want one drop_event row by name", got.data.Filters)
	}

	// One output: off this host, so no address reaches the payload.
	if len(got.data.Outputs) != 1 {
		t.Fatalf("outputs = %+v", got.data.Outputs)
	}
	out := got.data.Outputs[0]
	if out.ID != wantOut || out.Kind != model.OutputNetwork {
		t.Fatalf("output = %+v", out)
	}
	if out.Target != nil {
		t.Fatalf("target = %q; a remote destination must not be published", *out.Target)
	}
	if out.TargetScope != model.ScopeOffHost {
		t.Fatalf("target_scope = %q, want offhost", out.TargetScope)
	}
	if out.Protocol == nil || *out.Protocol != "logstash" {
		t.Fatalf("protocol = %v, want logstash", out.Protocol)
	}
	if out.Auth.Kind != model.RefLiteral {
		t.Fatalf("auth = %+v, want literal: the password is written in clear at origin", out.Auth)
	}
	if out.Auth.Present == nil || !*out.Auth.Present {
		t.Fatalf("auth present = %v, want true", out.Auth.Present)
	}
	if out.Auth.Ref != nil {
		t.Fatalf("auth ref = %q; a literal carries no reference", *out.Auth.Ref)
	}
	if out.TLS == nil || !*out.TLS {
		t.Fatalf("tls = %v, want true from ssl.enabled", out.TLS)
	}
}

func TestSecretNeverReachesThePayload(t *testing.T) {
	got := audit(t, happyTree())
	for _, secret := range []string{"hunter2-clear-text", "logstash.example.com"} {
		if strings.Contains(got.raw, secret) {
			t.Fatalf("payload contains %q: an agent's configuration is the densest secret store on a host (§6.30)", secret)
		}
	}
}

func TestFileOutputIsLocal(t *testing.T) {
	got := audit(t, map[string]string{
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: journald
    id: journal
output.file:
  path: /var/log/filebeat
  filename: filebeat
`,
	})
	if got.status != engine.StatusOK {
		t.Fatalf("status = %q (%s), want ok", got.status, got.code)
	}
	if len(got.data.Outputs) != 1 {
		t.Fatalf("outputs = %+v", got.data.Outputs)
	}
	out := got.data.Outputs[0]
	if out.Kind != model.OutputFile {
		t.Fatalf("kind = %q, want file", out.Kind)
	}
	if out.Target == nil || *out.Target != "var/log/filebeat" {
		t.Fatalf("target = %v, want the root-relative path", out.Target)
	}
	if out.TargetScope != model.ScopeLocal {
		t.Fatalf("target_scope = %q, want local", out.TargetScope)
	}

	// A journald input names the journal, never a path: the store is init's and
	// systemd's.
	if len(got.data.Inputs) != 1 || got.data.Inputs[0].Kind != model.InputJournal {
		t.Fatalf("inputs = %+v, want one journal row", got.data.Inputs)
	}
	if got.data.Inputs[0].Path != nil {
		t.Fatalf("journal path = %v, want null", got.data.Inputs[0].Path)
	}
}

func TestEnvReferenceIsPublishedAsAFormOnly(t *testing.T) {
	got := audit(t, map[string]string{
		"/etc/filebeat/filebeat.yml": `output.elasticsearch:
  hosts: ["https://es.internal:9200"]
  password: ${ES_PASSWORD}
  protocol: https
`,
	})
	out := got.data.Outputs[0]
	if out.Auth.Kind != model.RefEnv || out.Auth.Ref == nil || *out.Auth.Ref != "ES_PASSWORD" {
		t.Fatalf("auth = %+v, want env plus the variable name", out.Auth)
	}
	if out.TLS == nil || !*out.TLS {
		t.Fatalf("tls = %v, want true from protocol: https", out.TLS)
	}
	if strings.Contains(got.raw, "es.internal") {
		t.Fatal("payload names a remote collector")
	}
}

// A socket input is a bind on this host, and its kind is the proof it was not
// published as the agent's own control surface.
func TestSocketInputIsABind(t *testing.T) {
	got := audit(t, map[string]string{
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: syslog
    id: syslog
    protocol.udp:
      host: "0.0.0.0:514"
    protocol.tcp:
      host: "127.0.0.1:1514"
output.console: {}
`,
	})
	in := inputsByID(t, got.data)
	udp, ok := in["filebeat:system:input:syslog"]
	if !ok {
		t.Fatalf("inputs = %v; want the udp listener", keys(in))
	}
	if udp.Kind != model.InputSocket || udp.Socket == nil {
		t.Fatalf("input = %+v, want a socket bind", udp)
	}
	if udp.Socket.Proto != "udp" || udp.Socket.Address != "0.0.0.0" || udp.Socket.Port == nil || *udp.Socket.Port != 514 {
		t.Fatalf("socket = %+v, want udp 0.0.0.0:514", udp.Socket)
	}
	// The second protocol is its own row: the model's socket is one bind.
	tcp, ok := in["filebeat:system:input:syslog#2"]
	if !ok {
		t.Fatalf("inputs = %v; the tcp listener is a declaration of its own", keys(in))
	}
	if tcp.Socket == nil || tcp.Socket.Proto != "tcp" || *tcp.Socket.Port != 1514 {
		t.Fatalf("tcp socket = %+v", tcp.Socket)
	}
	// A console sink reaches the journal, not a path and not nobody.
	out := got.data.Outputs[0]
	if out.Kind != model.OutputUnknown || out.TargetScope != model.ScopeNone {
		t.Fatalf("console output = %+v, want unknown/none", out)
	}
}

// A unix-domain bind has neither scheme: model.go's Bind.Proto is the declared
// scheme word, and publishing `udp` for a unix socket would describe a socket
// the host does not have.
func TestUnixSocketBindKeepsItsOwnScheme(t *testing.T) {
	got := audit(t, map[string]string{
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: udp
    id: local
    host: unix:///run/filebeat.sock
output.console: {}
`,
	})
	in := inputsByID(t, got.data)
	row, ok := in["filebeat:system:input:local"]
	if !ok {
		t.Fatalf("inputs = %v", keys(in))
	}
	if row.Socket == nil || row.Socket.Socket == nil || *row.Socket.Socket != "unix:/run/filebeat.sock" {
		t.Fatalf("socket = %+v", row.Socket)
	}
	if row.Socket.Proto != "unix" {
		t.Fatalf("proto = %q, want unix", row.Socket.Proto)
	}
	if row.Socket.Port != nil || row.Socket.Address != "" {
		t.Fatalf("socket = %+v, want no port and no address", row.Socket)
	}
}

// A truncated read publishes nothing: the half that parsed is not the file.
func TestTruncatedEntryPointPublishesNothing(t *testing.T) {
	padding := strings.Repeat("# a comment line that pads the file past the read cap\n", 1500)
	got := audit(t, map[string]string{
		"/var/log/app/a.log": "a\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: log
    paths: ["/var/log/app/a.log"]
output.logstash:
  hosts: ["logstash.internal:5044"]
` + padding,
	})
	if got.status != engine.StatusPartial {
		t.Fatalf("status = %q, want partial", got.status)
	}
	if got.code != engine.CodeBudget {
		// The truncation is a cap of ours, so §6.30 names it: partial with
		// budget_exceeded, the cap in sources[].detail, and the file unparsable.
		t.Fatalf("code = %q, want budget_exceeded", got.code)
	}
	if len(got.data.Agents) != 1 {
		t.Fatalf("agents = %+v", got.data.Agents)
	}
	if got.data.Agents[0].Outcome != model.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable", got.data.Agents[0].Outcome)
	}
	if len(got.data.Inputs) != 0 || len(got.data.Outputs) != 0 {
		t.Fatalf("inputs=%d outputs=%d; a truncated file publishes nothing", len(got.data.Inputs), len(got.data.Outputs))
	}
	var detail string
	for _, s := range got.data.Sources {
		if s.Path == "etc/filebeat/filebeat.yml" {
			detail = s.Outcome + " " + s.Detail
		}
	}
	if !strings.Contains(detail, "max_config_bytes") {
		t.Fatalf("source detail = %q; the cap that stopped us must be named (AGENTS.md rule 8)", detail)
	}
}

// A sink this build does not model is published as an unknown row, and the
// input rows the file declares are still published: refusing the file would
// report a host with no inputs at all (§6.18's absence-of-evidence rule). The
// gap forces `partial`.
func TestUnmodeledSinkIsPublishedWithoutDroppingInputs(t *testing.T) {
	got := audit(t, map[string]string{
		"/var/log/app/a.log": "a\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: filestream
    id: app
    paths: ["/var/log/app/*.log"]
output.redis:
  hosts: ["redis.internal:6379"]
`,
	})
	if len(got.data.Inputs) != 1 {
		t.Fatalf("inputs = %+v; the readable declaration must not be dropped because its sink is unmodeled", got.data.Inputs)
	}
	in := got.data.Inputs[0]
	if in.Kind != model.InputGlob || in.Matches == nil || in.Matches.Count == nil || *in.Matches.Count != 1 {
		t.Fatalf("input = %+v, want the glob and its expansion", in)
	}
	if len(got.data.Outputs) != 1 {
		t.Fatalf("outputs = %+v; an unmodeled sink is still a declaration", got.data.Outputs)
	}
	out := got.data.Outputs[0]
	if out.Kind != model.OutputUnknown || out.TargetScope != model.ScopeUnknown {
		t.Fatalf("output = %+v, want unknown/unknown", out)
	}
	if out.Protocol == nil || *out.Protocol != "redis" {
		t.Fatalf("protocol = %v, want the sink's own word", out.Protocol)
	}
	if out.Target != nil {
		t.Fatalf("target = %q; an unclassified destination is never published", *out.Target)
	}
	// The edge to the declared sink is resolved: the file names it, even if we
	// cannot classify it.
	if len(in.Route) != 1 || in.Route[0].Outcome != model.RouteResolved || in.Route[0].To[0] != out.ID {
		t.Fatalf("route = %+v, want resolved to the declared sink", in.Route)
	}
	if got.status != engine.StatusPartial {
		t.Fatalf("status = %q, want partial", got.status)
	}
	if got.code != engine.CodeIncomplete {
		t.Fatalf("code = %q, want incomplete_data", got.code)
	}
	var detail string
	for _, s := range got.data.Sources {
		if s.Path == "etc/filebeat/filebeat.yml" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "output.redis") {
		t.Fatalf("source detail = %q; the gap must be readable in data", detail)
	}
}

// Same rule on the input side: an unmodeled type is a row of kind unknown
// carrying the declaration's own type word, and the modeled input beside it is
// published untouched.
func TestUnmodeledInputTypeIsPublishedAsUnknown(t *testing.T) {
	got := audit(t, map[string]string{
		"/var/log/app/a.log": "a\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: aws-s3
    id: bucket
    queue_url: https://sqs.example/queue
  - type: filestream
    id: app
    paths: ["/var/log/app/*.log"]
output.console: {}
`,
	})
	in := inputsByID(t, got.data)
	bucket, ok := in["filebeat:system:input:bucket"]
	if !ok {
		t.Fatalf("inputs = %v; an unmodeled type is still a declaration", keys(in))
	}
	if bucket.Kind != model.InputUnknown {
		t.Fatalf("kind = %q, want unknown", bucket.Kind)
	}
	if bucket.Format == nil || *bucket.Format != "aws-s3" {
		t.Fatalf("format = %v, want the declaration's own type word", bucket.Format)
	}
	if bucket.Path != nil {
		t.Fatalf("path = %v; a cloud source names no path this collector can see", *bucket.Path)
	}
	if _, ok := in["filebeat:system:input:app"]; !ok {
		t.Fatalf("inputs = %v; the modeled input must survive its neighbour", keys(in))
	}
	if got.status != engine.StatusPartial {
		t.Fatalf("status = %q, want partial", got.status)
	}
}

// A shape the grammar cannot carry still refuses the whole file: half an input
// list published as a whole one is the silence §6.30 bans.
func TestShapeFailureRefusesTheWholeFile(t *testing.T) {
	got := audit(t, map[string]string{
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: log
    paths: /var/log/app.log
output.console: {}
`,
	})
	if len(got.data.Inputs) != 0 || len(got.data.Outputs) != 0 {
		t.Fatalf("inputs=%d outputs=%d; a refused file publishes nothing", len(got.data.Inputs), len(got.data.Outputs))
	}
	var detail string
	for _, s := range got.data.Sources {
		if s.Path == "etc/filebeat/filebeat.yml" {
			detail = s.Outcome + " " + s.Detail
		}
	}
	if !strings.Contains(detail, "unparsable") || !strings.Contains(detail, "paths") {
		t.Fatalf("source = %q, want unparsable naming the shape and its line", detail)
	}
}

// A file with an output but no declared destination says so: the agent's default
// is not a fact about this host, so the edge is unresolved, never dropped.
func TestNoOutputLeavesTheEdgeUnresolved(t *testing.T) {
	got := audit(t, map[string]string{
		"/var/log/app/a.log": "a\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: log
    paths: ["/var/log/app/a.log"]
`,
	})
	if len(got.data.Inputs) != 1 {
		t.Fatalf("inputs = %+v", got.data.Inputs)
	}
	r := got.data.Inputs[0].Route[0]
	if r.Outcome != model.RouteUnresolved || len(r.To) != 0 {
		t.Fatalf("route = %+v, want unresolved with no target", r)
	}
}

// A fleet-managed agent and an autodiscover provider are two facts the file
// states and the rows must carry: the first on the agent, the second as a named
// gap on the file (the static half is still published).
func TestFleetManagementAndAutodiscoverAreNamed(t *testing.T) {
	got := audit(t, map[string]string{
		"/var/log/app/a.log": "a\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: filestream
    id: app
    paths: ["/var/log/app/*.log"]
filebeat.autodiscover:
  providers:
    - type: docker
management.enabled: true
output.elasticsearch:
  hosts: ["https://es.internal:9200"]
`,
	})
	if got.status != engine.StatusPartial {
		t.Fatalf("status = %q, want partial: the file carries a construct this build does not read", got.status)
	}
	if got.data.Agents[0].ManagedBy != model.ManagedFleet {
		t.Fatalf("managed_by = %q, want fleet", got.data.Agents[0].ManagedBy)
	}
	if len(got.data.Inputs) != 1 {
		t.Fatalf("inputs = %+v, want the static half still published", got.data.Inputs)
	}
	var detail string
	for _, s := range got.data.Sources {
		if s.Path == "etc/filebeat/filebeat.yml" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "autodiscover") {
		t.Fatalf("source detail = %q; the gap must be readable in data, not only in the message", detail)
	}
}

// A module may also be declared inline in filebeat.yml, which the `modules`
// command cannot manage but Filebeat still loads: dropping it would hide a
// declaration the file makes.
func TestInlineModulesArePublished(t *testing.T) {
	got := audit(t, map[string]string{
		"/var/log/nginx/error.log": "e\n",
		"/etc/filebeat/filebeat.yml": `filebeat.inputs:
  - type: log
    paths: ["/var/log/app.log"]
filebeat.modules:
  - module: nginx
    access:
    error:
      var.paths: ["/var/log/nginx/error.log"]
output.console: {}
`,
	})
	in := inputsByID(t, got.data)
	erro, ok := in["filebeat:system:input:nginx-error"]
	if !ok {
		t.Fatalf("inputs = %v; want the inline module's fileset", keys(in))
	}
	if erro.Path == nil || *erro.Path != "/var/log/nginx/error.log" {
		t.Fatalf("path = %v", erro.Path)
	}
	if erro.Origin.Path != "etc/filebeat/filebeat.yml" {
		t.Fatalf("origin = %+v, want the entry point: the declaration is in that file", erro.Origin)
	}
	if _, ok := in["filebeat:system:input:nginx-access"]; !ok {
		t.Fatalf("inputs = %v; a fileset declared with no settings is still a declaration", keys(in))
	}
}

// A host whose packages ship modules.d and no entry point is still a host with
// declarations: the module rows are published, and the note says nothing loads
// them. This is also the shape that has no `Main`, which an audit must not
// panic on.
func TestModulesWithoutEntryPointArePublished(t *testing.T) {
	got := audit(t, map[string]string{
		"/etc/filebeat/modules.d/system.yml": `- module: system
  syslog:
    enabled: false
  auth:
    enabled: false
`,
	})
	in := inputsByID(t, got.data)
	for _, id := range []string{"filebeat:system:input:system-syslog", "filebeat:system:input:system-auth"} {
		row, ok := in[id]
		if !ok {
			t.Fatalf("inputs = %v; want %s", keys(in), id)
		}
		if row.Enabled == nil || *row.Enabled {
			t.Fatalf("%s enabled = %v, want false", id, row.Enabled)
		}
	}
	var detail string
	for _, s := range got.data.Sources {
		if s.Path == "etc/filebeat/modules.d" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "no module loader is declared") {
		t.Fatalf("modules.d detail = %q; a row nobody loads must say so", detail)
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
