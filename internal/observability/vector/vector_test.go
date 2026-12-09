package vector

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/observability"
)

// testBudget is the keywords.yaml ladder with smaller caps, so a test that needs
// to hit one lowers a single field and leaves the rest realistic.
func testBudget() observability.Budget {
	return observability.Budget{
		MaxConfigFiles:  8,
		MaxConfigBytes:  4096,
		MaxIncludeDepth: 4,
		MaxDeclarations: 64,
		MaxGlobEntries:  8,
		MaxGlobFiles:    64,
		MaxGlobDepth:    4,
		MaxStatPaths:    8,
	}
}

// parse runs the real collector fold over a fixture tree with only this parser
// registered, so sorting, path relativisation and route normalisation are the
// ones the collector applies — not a second implementation written here.
func parse(t *testing.T, files map[string]string, budget observability.Budget) observability.Outcome {
	t.Helper()
	dir := enginetest.Tree(t, files)
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("fsx.Open: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	cfg := config.Observability{Vector: config.Ladder{
		// The ladder keywords.yaml carries, verbatim: the packaged spellings
		// plus the directory Vector enumerates.
		Main:     []string{"/etc/vector/vector.toml", "/etc/vector/vector.yaml"},
		Dirs:     []string{"/etc/vector"},
		Evidence: []string{"/usr/bin/vector"},
	}}
	env := observability.NewEnv(root, cfg, budget)
	return observability.Run(env, []observability.Parser{&parser{}})
}

func payload(t *testing.T, out observability.Outcome) string {
	t.Helper()
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal data: %v", err)
	}
	return string(raw)
}

func inputByID(t *testing.T, d observability.Data, id string) observability.Input {
	t.Helper()
	for _, in := range d.Inputs {
		if in.ID == id {
			return in
		}
	}
	t.Fatalf("input %q was not published; got %+v", id, d.Inputs)
	return observability.Input{}
}

func outputByID(t *testing.T, d observability.Data, id string) observability.Output {
	t.Helper()
	for _, o := range d.Outputs {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("output %q was not published; got %+v", id, d.Outputs)
	return observability.Output{}
}

// corpus is the realistic Vector configuration the happy path asserts on: a
// journald source, a file source with a glob and a literal path, a remap
// transform between them and an authenticated loki sink, plus the API.
const corpus = `
data_dir = "/var/lib/vector"

[sources.journald]
type = "journald"
include_units = ["nginx.service"]

[sources.app]
type = "file"
include = ["/var/log/app/*.log", "/var/log/nginx/access.log"]
exclude = ["/var/log/app/*.gz"]
decoding.codec = "json"

[transforms.redact]
type = "remap"
inputs = ["app", "sources.journald"]
source = '''
.secret = "dropped"
'''

[sinks.loki]
type = "loki"
inputs = ["redact"]
endpoint = "https://loki.example.com:3100"
encoding.codec = "json"
auth.strategy = "basic"
auth.user = "loki"
auth.password = "${LOKI_PASSWORD}"
tls.enabled = true

[api]
enabled = true
address = "127.0.0.1:8686"
`

func TestHappyPath(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.toml":   corpus,
		"/var/log/app/a.log":        "a",
		"/var/log/app/b.log":        "b",
		"/var/log/nginx/access.log": "f",
		"/var/log/app/c.log.gz":     "gz",
	}, testBudget())

	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v, want one vector instance", out.Data.Agents)
	}
	agent := out.Data.Agents[0]
	if agent.ID != "vector:system" || agent.Engine != observability.EngineVector {
		t.Fatalf("agent = %+v", agent)
	}
	if agent.Outcome != observability.OutcomeRead {
		t.Fatalf("outcome = %q, want read (issues: %+v)", agent.Outcome, out.Data.Sources)
	}
	if agent.ManagedBy != observability.ManagedLocal {
		t.Fatalf("managed_by = %q, want local", agent.ManagedBy)
	}
	// --config lives in ExecStart, which §6.1 refuses to read: null, never a guess.
	if agent.InForce != nil {
		t.Fatalf("in_force = %v, want null", *agent.InForce)
	}
	if agent.Counts != (observability.Counts{Inputs: 3, Filters: 1, Outputs: 1}) {
		t.Fatalf("counts = %+v", agent.Counts)
	}
	if len(agent.ConfigPaths) != 1 || agent.ConfigPaths[0] != "etc/vector/vector.toml" {
		t.Fatalf("config_paths = %v, want the one file, root-relative", agent.ConfigPaths)
	}

	// The API endpoint is published because the file writes its address.
	if len(agent.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v, want the api", agent.Endpoints)
	}
	api := agent.Endpoints[0]
	if api.Kind != observability.EndpointAPI || api.Address != "127.0.0.1" || api.Port == nil || *api.Port != 8686 {
		t.Fatalf("api endpoint = %+v", api)
	}
	if api.Raw != `api.address = "127.0.0.1:8686"` {
		t.Fatalf("api raw = %q", api.Raw)
	}

	// The glob include is expanded, bounded, and the gz exclusion is not applied
	// by us (the model cannot carry it) — the include side is what is published.
	glob := inputByID(t, out.Data, "vector:system:input:app")
	if glob.Kind != observability.InputGlob {
		t.Fatalf("glob input kind = %q", glob.Kind)
	}
	if glob.Path == nil || *glob.Path != "/var/log/app/*.log" {
		t.Fatalf("glob path = %v, want the declaration verbatim", glob.Path)
	}
	if glob.Matches == nil || glob.Matches.Count == nil || *glob.Matches.Count != 2 {
		t.Fatalf("matches = %+v, want the two .log files", glob.Matches)
	}
	if glob.Matches.Outcome != observability.OutcomeRead || glob.Matches.Truncated {
		t.Fatalf("matches = %+v", glob.Matches)
	}
	for _, p := range glob.Matches.Paths {
		if strings.HasPrefix(p, "/") {
			t.Fatalf("matches path %q is not root-relative", p)
		}
	}
	if glob.Format == nil || *glob.Format != "json" {
		t.Fatalf("format = %v, want the declared codec", glob.Format)
	}
	// `enabled` is null: Vector has no per-component disable.
	if glob.Enabled != nil {
		t.Fatalf("enabled = %v, want null", *glob.Enabled)
	}

	// The literal include entry is a file input with a Stat, never a read.
	literal := inputByID(t, out.Data, "vector:system:input:app#2")
	if literal.Kind != observability.InputFile {
		t.Fatalf("literal input kind = %q", literal.Kind)
	}
	if literal.Path == nil || *literal.Path != "/var/log/nginx/access.log" {
		t.Fatalf("literal path = %v", literal.Path)
	}
	if literal.Exists == nil || !*literal.Exists {
		t.Fatalf("exists = %v, want true", literal.Exists)
	}
	if literal.Matches != nil {
		t.Fatalf("matches = %+v, want null for a file input", literal.Matches)
	}

	// The journal is a row with no path: the store is systemd's, not a file.
	journal := inputByID(t, out.Data, "vector:system:input:journald")
	if journal.Kind != observability.InputJournal || journal.Path != nil {
		t.Fatalf("journal input = %+v", journal)
	}

	// The transform is a name and a kind, never its body.
	if len(out.Data.Filters) != 1 {
		t.Fatalf("filters = %+v", out.Data.Filters)
	}
	filter := out.Data.Filters[0]
	if filter.ID != "vector:system:filter:redact" || filter.Kind != "remap" || filter.Name == nil || *filter.Name != "redact" {
		t.Fatalf("filter = %+v", filter)
	}

	// The loki sink is off-host: no address reaches the JSON, and the material is
	// a form and a reference.
	loki := outputByID(t, out.Data, "vector:system:output:loki")
	if loki.Kind != observability.OutputNetwork {
		t.Fatalf("output kind = %q", loki.Kind)
	}
	if loki.Target != nil {
		t.Fatalf("target = %q, want null off this host", *loki.Target)
	}
	if loki.TargetScope != observability.ScopeOffHost {
		t.Fatalf("target_scope = %q, want offhost", loki.TargetScope)
	}
	if loki.Protocol == nil || *loki.Protocol != "loki" {
		t.Fatalf("protocol = %v, want the engine's own word", loki.Protocol)
	}
	if loki.Auth.Kind != observability.RefEnv || loki.Auth.Ref == nil || *loki.Auth.Ref != "LOKI_PASSWORD" {
		t.Fatalf("auth = %+v, want env:LOKI_PASSWORD", loki.Auth)
	}
	if loki.Auth.Present == nil || !*loki.Auth.Present {
		t.Fatalf("auth.present = %v, want true", loki.Auth.Present)
	}
	if loki.TLS == nil || !*loki.TLS {
		t.Fatalf("tls = %v, want true", loki.TLS)
	}

	// Every source reaches the sink through the transform, in chain order.
	want := "vector:system:output:loki"
	for _, in := range out.Data.Inputs {
		if len(in.Route) != 1 {
			t.Fatalf("%s routes = %+v, want one", in.ID, in.Route)
		}
		r := in.Route[0]
		if r.Outcome != observability.RouteResolved || len(r.To) != 1 || r.To[0] != want {
			t.Fatalf("%s route = %+v, want resolved to %s", in.ID, r, want)
		}
		if len(r.Filters) != 1 || r.Filters[0] != "vector:system:filter:redact" {
			t.Fatalf("%s filters = %v, want the remap chain", in.ID, r.Filters)
		}
	}

	// The remote endpoint is a fact about a third party: not a byte of it is in
	// the payload.
	if raw := payload(t, out); strings.Contains(raw, "loki.example.com") {
		t.Fatalf("payload names the remote endpoint: %s", raw)
	}
	// The transform's source is code and is never quoted.
	if raw := payload(t, out); strings.Contains(raw, "dropped") {
		t.Fatalf("payload carries the transform body: %s", raw)
	}
	// An include exclusion cannot be published by this model, and the file says
	// so on its own row rather than silently narrowing the row.
	if !noteOn(out.Data, "etc/vector/vector.toml", "exclude") {
		t.Fatalf("sources = %+v, want the exclude limitation named", out.Data.Sources)
	}
}

func noteOn(d observability.Data, path, fragment string) bool {
	for _, s := range d.Sources {
		if s.Path == path && strings.Contains(s.Detail, fragment) {
			return true
		}
	}
	return false
}

// TestLocalFileSinkIsTheOneLocalDestination: a file sink writes inside this tree,
// so its target is published root-relative; that is the whole point of
// target_scope.
func TestLocalFileSinkIsTheOneLocalDestination(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.yaml": `
sources:
  app:
    type: file
    include:
      - /var/log/app/*.log
sinks:
  archive:
    type: file
    inputs: [app]
    path: /var/log/archive/vector-%Y-%m-%d.log
    encoding:
      codec: json
  local_console:
    type: console
    inputs: [app]
`,
		"/var/log/app/a.log": "a",
	}, testBudget())

	archive := outputByID(t, out.Data, "vector:system:output:archive")
	if archive.Kind != observability.OutputFile {
		t.Fatalf("kind = %q, want file", archive.Kind)
	}
	if archive.Target == nil || *archive.Target != "/var/log/archive/vector-%Y-%m-%d.log" {
		t.Fatalf("target = %v, want the declared path", archive.Target)
	}
	if archive.TargetScope != observability.ScopeLocal {
		t.Fatalf("target_scope = %q, want local", archive.TargetScope)
	}
	if archive.Protocol != nil {
		t.Fatalf("protocol = %v, want null for a local file", archive.Protocol)
	}
	// A `%Y` in a file sink path is Vector's own timestamp template, not a
	// `{{ }}` template: it still names a local directory.
	if out.Data.Agents[0].Outcome != observability.OutcomeRead {
		t.Fatalf("outcome = %q", out.Data.Agents[0].Outcome)
	}

	// stdout is not a destination this grammar can name and not the network
	// either: `unknown`/`none` with the sink's own word in `protocol`.
	console := outputByID(t, out.Data, "vector:system:output:local_console")
	if console.Kind != observability.OutputUnknown || console.TargetScope != observability.ScopeNone || console.Target != nil {
		t.Fatalf("console output = %+v", console)
	}
	if console.Protocol == nil || *console.Protocol != "console" {
		t.Fatalf("console protocol = %v, want the engine's own word", console.Protocol)
	}
}

// TestUnsupportedConstructPublishesNothing: a top-level section this build
// cannot place makes the whole file unparsable. Half a Vector file is a pipeline
// that does not exist.
func TestUnsupportedConstructPublishesNothing(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.toml": `
data_dir = "/var/lib/vector"

[weird_section]
enabled = true

[sources.app]
type = "file"
include = ["/var/log/app/*.log"]

[sinks.out]
type = "blackhole"
inputs = ["app"]
`,
	}, testBudget())

	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v", out.Data.Agents)
	}
	if got := out.Data.Agents[0].Outcome; got != observability.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable", got)
	}
	if len(out.Data.Inputs)+len(out.Data.Filters)+len(out.Data.Outputs) != 0 {
		t.Fatalf("data = %+v, want no row from an unparsable file", out.Data)
	}
	var detail string
	for _, s := range out.Data.Sources {
		if s.Path == "etc/vector/vector.toml" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "weird_section") || !strings.Contains(detail, "line 4") {
		t.Fatalf("detail = %q, want the construct and its line", detail)
	}
}

// TestTruncatedFileNamesOurCap: a read cut by max_config_bytes is our limit, and
// it is published as such — never as a host with fewer components.
func TestTruncatedFileNamesOurCap(t *testing.T) {
	budget := testBudget()
	budget.MaxConfigBytes = 64
	out := parse(t, map[string]string{
		"/etc/vector/vector.toml": `
[sources.app]
type = "file"
include = ["/var/log/app/*.log"]

[sinks.out]
type = "blackhole"
inputs = ["app"]
`,
	}, budget)

	if got := out.Data.Agents[0].Outcome; got != observability.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable", got)
	}
	if len(out.Data.Inputs)+len(out.Data.Outputs) != 0 {
		t.Fatalf("data = %+v, want no row from a truncated file", out.Data)
	}
	if !noteOn(out.Data, "etc/vector/vector.toml", "max_config_bytes=64") {
		t.Fatalf("sources = %+v, want the cap named", out.Data.Sources)
	}
	if !out.Budget {
		t.Fatal("Budget = false; a cut read is our cap and must be reported")
	}
}

// TestInlineSecretNeverReachesThePayload is the rule these files exist for: the
// material is a form and a reference, and a clear-text password stays in the file
// at `origin`.
func TestInlineSecretNeverReachesThePayload(t *testing.T) {
	const secret = "s3cr3t-inline-value"
	out := parse(t, map[string]string{
		"/etc/vector/vector.yaml": `
sources:
  app:
    type: demo_logs
    format: json
sinks:
  http:
    type: http
    inputs: [app]
    uri: https://collector.example.net/events
    auth:
      strategy: basic
      user: shipper
      password: ` + secret + `
    request:
      headers:
        Authorization: "Bearer also-a-secret-token"
`,
	}, testBudget())

	http := outputByID(t, out.Data, "vector:system:output:http")
	if http.Auth.Kind != observability.RefLiteral {
		t.Fatalf("auth kind = %q, want literal (the finding: material in clear)", http.Auth.Kind)
	}
	if http.Auth.Ref != nil {
		t.Fatalf("auth ref = %q, want null for a literal", *http.Auth.Ref)
	}
	if http.Auth.Present == nil || !*http.Auth.Present {
		t.Fatalf("auth.present = %v, want true", http.Auth.Present)
	}
	raw := payload(t, out)
	for _, forbidden := range []string{secret, "also-a-secret-token", "collector.example.net"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("the payload carries %q: %s", forbidden, raw)
		}
	}
}

// TestSocketInputAndScrapeEndpoint covers the three surfaces the endpoint/input
// split exists for: a bind we accept telemetry on, a scrape surface we expose,
// and an API whose address the file never wrote (which publishes nothing).
func TestSocketInputAndScrapeEndpoint(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.toml": `
[api]
enabled = true

[sources.syslog]
type = "syslog"
mode = "tcp"
address = "0.0.0.0:514"

[sinks.prom]
type = "prometheus_exporter"
inputs = ["syslog"]
address = "127.0.0.1:9598"
`,
	}, testBudget())

	syslog := inputByID(t, out.Data, "vector:system:input:syslog")
	if syslog.Kind != observability.InputSocket {
		t.Fatalf("kind = %q, want socket", syslog.Kind)
	}
	if syslog.Socket == nil || syslog.Socket.Proto != "tcp" || syslog.Socket.Address != "0.0.0.0" ||
		syslog.Socket.Port == nil || *syslog.Socket.Port != 514 {
		t.Fatalf("socket = %+v", syslog.Socket)
	}

	agent := out.Data.Agents[0]
	// One endpoint: the prometheus exporter. The API declared no address, and
	// Vector's 8686 default is not a fact about this host.
	if len(agent.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v, want only the declared scrape endpoint", agent.Endpoints)
	}
	ep := agent.Endpoints[0]
	if ep.Kind != observability.EndpointMetrics || ep.Address != "127.0.0.1" || ep.Port == nil || *ep.Port != 9598 {
		t.Fatalf("endpoint = %+v", ep)
	}

	prom := outputByID(t, out.Data, "vector:system:output:prom")
	if prom.Kind != observability.OutputNetwork || prom.TargetScope != observability.ScopeNone || prom.Target != nil {
		t.Fatalf("output = %+v, want network with no destination", prom)
	}
	if len(syslog.Route) != 1 || len(syslog.Route[0].To) != 1 || syslog.Route[0].To[0] != prom.ID {
		t.Fatalf("route = %+v", syslog.Route)
	}
}

// TestNamespacedAndPortedInputsResolve locks the three spellings Vector accepts
// for an `inputs` entry: the bare id, the namespaced id and an output port.
func TestNamespacedAndPortedInputsResolve(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.toml": `
[sources.dd]
type = "datadog_agent"
address = "0.0.0.0:8282"

[transforms.parse]
type = "remap"
inputs = ["dd.logs"]

[sinks.out]
type = "blackhole"
inputs = ["transforms.parse"]
`,
	}, testBudget())

	dd := inputByID(t, out.Data, "vector:system:input:dd")
	if dd.Kind != observability.InputSocket || dd.Socket == nil || dd.Socket.Port == nil || *dd.Socket.Port != 8282 {
		t.Fatalf("input = %+v", dd)
	}
	if len(dd.Route) != 1 || dd.Route[0].Outcome != observability.RouteResolved {
		t.Fatalf("route = %+v, want the ported edge followed", dd.Route)
	}
	if len(dd.Route[0].To) != 1 || dd.Route[0].To[0] != "vector:system:output:out" {
		t.Fatalf("route to = %v", dd.Route[0].To)
	}
	if len(dd.Route[0].Filters) != 1 || dd.Route[0].Filters[0] != "vector:system:filter:parse" {
		t.Fatalf("filters = %v", dd.Route[0].Filters)
	}
	if got := out.Data.Agents[0].Outcome; got != observability.OutcomeRead {
		t.Fatalf("outcome = %q, want read", got)
	}

	// A blackhole is a real declaration: telemetry that reaches nobody.
	sink := outputByID(t, out.Data, "vector:system:output:out")
	if sink.Kind != observability.OutputDiscard || sink.TargetScope != observability.ScopeNone || sink.Target != nil {
		t.Fatalf("blackhole output = %+v", sink)
	}
}

// TestUnconsumedSourceIsDroppedNotSilent: a source nothing forwards is one
// `dropped` route, because an empty array reads as "we did not look".
func TestUnconsumedSourceIsDroppedNotSilent(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.toml": `
[sources.app]
type = "file"
include = ["/var/log/app/a.log"]

[sinks.out]
type = "blackhole"
inputs = ["other"]
`,
		"/var/log/app/a.log": "a",
	}, testBudget())

	app := inputByID(t, out.Data, "vector:system:input:app")
	if len(app.Route) != 1 || app.Route[0].Outcome != observability.RouteDropped || len(app.Route[0].To) != 0 {
		t.Fatalf("route = %+v, want one dropped route", app.Route)
	}
	// The sink names an input the file does not declare: a broken pipeline is a
	// finding, not a reason to publish nothing.
	if got := out.Data.Agents[0].Outcome; got != observability.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable naming the dangling input", got)
	}
	if len(out.Data.Outputs) != 1 {
		t.Fatalf("outputs = %+v, want the intact declaration", out.Data.Outputs)
	}
}

// TestJournalUnitsAreTags is the fix for a real host: `include_units` used to
// reach the audit only as a count in a `sources[]` detail, so the one fact worth
// reading — which service's journal — was lost. The `unit:` prefix is the
// spelling all three journal-capable engines use.
func TestJournalUnitsAreTags(t *testing.T) {
	out := parse(t, map[string]string{
		"/etc/vector/vector.yaml": `
sources:
  caddy_journal:
    type: journald
    include_units: [caddy.service, ssh.service]
    exclude_units: [cron.service]
  everything:
    type: journald
sinks:
  keep:
    type: clickhouse
    inputs: [caddy_journal, everything]
    endpoint: http://clickhouse.internal:8123
`,
	}, testBudget())

	var filtered, all *observability.Input
	for i := range out.Data.Inputs {
		switch out.Data.Inputs[i].ID {
		case "vector:system:input:caddy_journal":
			filtered = &out.Data.Inputs[i]
		case "vector:system:input:everything":
			all = &out.Data.Inputs[i]
		}
	}
	if filtered == nil || all == nil {
		t.Fatalf("inputs = %+v", out.Data.Inputs)
	}
	if got := strings.Join(filtered.Tags, ","); got != "unit:caddy.service,unit:ssh.service" {
		t.Fatalf("tags = %q, want the included units named", got)
	}
	if len(all.Tags) != 0 {
		t.Fatalf("unfiltered journal tags = %+v, want none", all.Tags)
	}
	// The exclusion is a fact this model has no field for; it must still be
	// visible somewhere, and it is not a tag (an excluded unit is not read).
	var detail string
	for _, s := range out.Data.Sources {
		if s.Path == "etc/vector/vector.yaml" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "excludes 1 unit") {
		t.Fatalf("source detail = %q, want the exclusion named", detail)
	}
}
