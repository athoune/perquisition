package telegraf

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/observability"
)

// testBudget is the keywords.yaml shape, small enough that a test can lower one
// cap without hiding the others.
func testBudget() observability.Budget {
	return observability.Budget{
		MaxConfigFiles:  8,
		MaxConfigBytes:  4096,
		MaxIncludeDepth: 4,
		MaxDeclarations: 64,
		MaxGlobEntries:  8,
		MaxGlobFiles:    64,
		MaxGlobDepth:    4,
		MaxStatPaths:    32,
	}
}

// runCollector drives the engine the way internal/collect/observability does:
// Discover, Parse, then assembly, so the test asserts the payload a host would
// actually publish.
func runCollector(t *testing.T, files map[string]string, budget observability.Budget) observability.Data {
	t.Helper()
	dir := enginetest.Tree(t, files)
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("fsx.Open: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	cfg := config.Observability{Telegraf: config.Ladder{
		Main:     []string{"/etc/telegraf/telegraf.conf"},
		Dirs:     []string{"/etc/telegraf/telegraf.d"},
		Evidence: []string{"/usr/bin/telegraf"},
	}}
	env := observability.NewEnv(root, cfg, budget)
	out := observability.Run(env, []observability.Parser{&parser{}})
	if out.Data.Agents == nil {
		t.Fatal("Agents is nil: every array must be present")
	}
	return out.Data
}

func inputByID(t *testing.T, d observability.Data, id string) observability.Input {
	t.Helper()
	for _, in := range d.Inputs {
		if in.ID == id {
			return in
		}
	}
	t.Fatalf("no input %q in %v", id, inputIDs(d))
	return observability.Input{}
}

func outputByID(t *testing.T, d observability.Data, id string) observability.Output {
	t.Helper()
	for _, o := range d.Outputs {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("no output %q in %v", id, outputIDs(d))
	return observability.Output{}
}

func inputIDs(d observability.Data) []string {
	var ids []string
	for _, in := range d.Inputs {
		ids = append(ids, in.ID)
	}
	return ids
}

func outputIDs(d observability.Data) []string {
	var ids []string
	for _, o := range d.Outputs {
		ids = append(ids, o.ID)
	}
	return ids
}

func sourceRow(d observability.Data, path string) (observability.Source, bool) {
	for _, s := range d.Sources {
		if s.Path == path {
			return s, true
		}
	}
	return observability.Source{}, false
}

func payload(t *testing.T, d observability.Data) string {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}

// TestHappyPath is the reference case: one glob input, one gatherer with no
// path, one remote output with credentials, and a metrics endpoint.
func TestHappyPath(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[agent]
  interval = "10s"
  hostname = "web1"

[[inputs.tail]]
  files = ["/var/log/app/*.log"]
  data_format = "json"

[[inputs.cpu]]
  percpu = true

[[outputs.influxdb]]
  urls = ["http://influx.example:8086"]
  username = "telegraf"
  password = "s3cr3t-token"

[[outputs.prometheus_client]]
  listen = ":9273"
`,
		"/var/log/app/a.log": "a",
		"/var/log/app/b.log": "b",
	}, testBudget())

	if len(d.Agents) != 1 {
		t.Fatalf("agents = %+v, want one instance", d.Agents)
	}
	a := d.Agents[0]
	if a.ID != "telegraf:system" || a.Engine != observability.EngineTelegraf {
		t.Fatalf("agent = %+v", a)
	}
	if a.Layout != nil {
		t.Errorf("layout = %q, want null: Debian, RPM and upstream use the same paths", *a.Layout)
	}
	if a.InForce != nil {
		t.Errorf("in_force = %v, want null: the activation path is in ExecStart", *a.InForce)
	}
	if a.ManagedBy != observability.ManagedLocal {
		t.Errorf("managed_by = %q, want local", a.ManagedBy)
	}
	if len(a.ConfigPaths) != 1 || a.ConfigPaths[0] != "etc/telegraf/telegraf.conf" {
		t.Errorf("config_paths = %v", a.ConfigPaths)
	}
	if a.Counts.Inputs != 2 || a.Counts.Filters != 0 || a.Counts.Outputs != 1 {
		t.Errorf("counts = %+v, want 2 inputs, no filter, 1 output (prometheus_client is an endpoint)", a.Counts)
	}
	if a.Outcome != observability.OutcomeRead {
		t.Errorf("outcome = %q, want read", a.Outcome)
	}

	tail := inputByID(t, d, "telegraf:system:input:tail")
	if tail.Kind != observability.InputGlob {
		t.Errorf("tail kind = %q, want glob", tail.Kind)
	}
	if tail.Path == nil || *tail.Path != "/var/log/app/*.log" {
		t.Errorf("tail path = %v, want the declared pattern verbatim", tail.Path)
	}
	if tail.Exists != nil {
		t.Errorf("tail exists = %v, want null: a pattern is not a literal", *tail.Exists)
	}
	if tail.Matches == nil || tail.Matches.Count == nil || *tail.Matches.Count != 2 {
		t.Fatalf("tail matches = %+v, want the two fixture files", tail.Matches)
	}
	if got := strings.Join(tail.Matches.Paths, ","); got != "var/log/app/a.log,var/log/app/b.log" {
		t.Errorf("tail matches.paths = %q, want root-relative and sorted", got)
	}
	if tail.Format == nil || *tail.Format != "json" {
		t.Errorf("tail format = %v, want the declared data_format", tail.Format)
	}
	if tail.Tags == nil {
		t.Error("tail tags is nil: every array must be present")
	}
	if tail.Enabled != nil {
		t.Errorf("tail enabled = %v, want null: telegraf has no enabled key", *tail.Enabled)
	}

	cpu := inputByID(t, d, "telegraf:system:input:cpu")
	if cpu.Kind != observability.InputUnknown {
		t.Errorf("cpu kind = %q, want unknown: the file names no path or socket", cpu.Kind)
	}
	if cpu.Path != nil {
		t.Errorf("cpu path = %v, want null", *cpu.Path)
	}

	out := outputByID(t, d, "telegraf:system:output:influxdb")
	if out.Kind != observability.OutputNetwork {
		t.Errorf("influxdb kind = %q, want network", out.Kind)
	}
	if out.Target != nil {
		t.Errorf("influxdb target = %q, want null: a remote address is never published", *out.Target)
	}
	if out.TargetScope != observability.ScopeOffHost {
		t.Errorf("influxdb target_scope = %q, want offhost", out.TargetScope)
	}
	if out.Protocol == nil || *out.Protocol != "influxdb" {
		t.Errorf("influxdb protocol = %v", out.Protocol)
	}
	if out.Auth.Kind != observability.RefLiteral {
		t.Errorf("influxdb auth.kind = %q, want literal: the password is in clear in the file", out.Auth.Kind)
	}
	if out.Auth.Ref != nil {
		t.Errorf("influxdb auth.ref = %v, want null for a literal", *out.Auth.Ref)
	}
	if out.Auth.Present == nil || !*out.Auth.Present {
		t.Errorf("influxdb auth.present = %v, want true", out.Auth.Present)
	}
	if out.TLS == nil || *out.TLS {
		t.Errorf("influxdb tls = %v, want false: the URL is http", out.TLS)
	}

	if len(a.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v, want the prometheus_client listen", a.Endpoints)
	}
	ep := a.Endpoints[0]
	if ep.Kind != observability.EndpointMetrics {
		t.Errorf("endpoint kind = %q, want metrics", ep.Kind)
	}
	if ep.Address != "*" || ep.Port == nil || *ep.Port != 9273 {
		t.Errorf("endpoint = %+v, want *:9273", ep)
	}
	if ep.TLS {
		t.Error("endpoint tls = true, want false: the file declares no certificate")
	}
	if ep.Raw != `listen = ":9273"` {
		t.Errorf("endpoint raw = %q", ep.Raw)
	}

	if len(tail.Route) != 1 {
		t.Fatalf("tail route = %+v, want one edge", tail.Route)
	}
	r := tail.Route[0]
	if r.Outcome != observability.RouteResolved {
		t.Errorf("route outcome = %q, want resolved", r.Outcome)
	}
	if len(r.To) != 1 || r.To[0] != "telegraf:system:output:influxdb" {
		t.Errorf("route to = %v, want the influxdb output", r.To)
	}

	// The remote host and the password are facts about a third party and about
	// the operator's secret store; neither reaches the payload.
	raw := payload(t, d)
	for _, forbidden := range []string{"s3cr3t-token", "influx.example"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("payload contains %q", forbidden)
		}
	}
}

// TestLocalFileOutputKeepsItsPath is the other half of the target rule: a path
// in this tree is published, root-relative.
func TestLocalFileOutputKeepsItsPath(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]

[[outputs.file]]
  files = ["/var/log/telegraf/metrics.out"]
`,
	}, testBudget())

	out := outputByID(t, d, "telegraf:system:output:file")
	if out.Kind != observability.OutputFile {
		t.Errorf("kind = %q, want file", out.Kind)
	}
	if out.Target == nil || *out.Target != "var/log/telegraf/metrics.out" {
		t.Errorf("target = %v, want the root-relative path", out.Target)
	}
	if out.TargetScope != observability.ScopeLocal {
		t.Errorf("target_scope = %q, want local", out.TargetScope)
	}
}

// TestDirectoryMergeKeepsDuplicateDeclarations is the merge rule: telegraf loads
// the entry point, then telegraf.d lexically, and arrays of tables accumulate.
// The second `[[inputs.cpu]]` is a second collector, not an overwrite.
func TestDirectoryMergeKeepsDuplicateDeclarations(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]

[[outputs.file]]
  files = ["/var/log/telegraf/main.out"]
`,
		"/etc/telegraf/telegraf.d/10-cpu.conf": `
[[inputs.cpu]]
  percpu = true

[[outputs.file]]
  files = ["/var/log/telegraf/d.out"]
`,
	}, testBudget())

	a := d.Agents[0]
	wantPaths := "etc/telegraf/telegraf.conf,etc/telegraf/telegraf.d/10-cpu.conf"
	if got := strings.Join(a.ConfigPaths, ","); got != wantPaths {
		t.Errorf("config_paths = %q, want %q", got, wantPaths)
	}

	if len(d.Inputs) != 2 {
		t.Fatalf("inputs = %v, want two cpu declarations", inputIDs(d))
	}
	first := inputByID(t, d, "telegraf:system:input:cpu")
	second := inputByID(t, d, "telegraf:system:input:cpu#2")
	if first.Origin.Path != "etc/telegraf/telegraf.conf" {
		t.Errorf("first origin = %q", first.Origin.Path)
	}
	if second.Origin.Path != "etc/telegraf/telegraf.d/10-cpu.conf" {
		t.Errorf("second origin = %q, want the directory file", second.Origin.Path)
	}

	if len(d.Outputs) != 2 {
		t.Fatalf("outputs = %v, want one file sink per file", outputIDs(d))
	}
	var targets []string
	for _, o := range d.Outputs {
		if o.Target == nil {
			t.Fatalf("output %s has no target", o.ID)
		}
		targets = append(targets, *o.Target)
	}
	if got := strings.Join(targets, ","); got != "var/log/telegraf/main.out,var/log/telegraf/d.out" {
		t.Errorf("targets = %q", got)
	}

	// Every input feeds every output: Telegraf's pipeline is a global fan-out.
	if len(first.Route) != 1 || len(first.Route[0].To) != 2 {
		t.Errorf("route = %+v, want both file sinks", first.Route)
	}
}

// TestRefusedTomlConstructUnpublishesTheFile is §6.27's rule: a file outside the
// reader's subset is unparsable as a whole, with the line named.
func TestRefusedTomlConstructUnpublishesTheFile(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.file]]
  files = ["/var/log/app/x.log"]
  since = 2024-01-02

[[outputs.file]]
  files = ["/var/log/telegraf/out"]
`,
	}, testBudget())

	a := d.Agents[0]
	if a.Outcome != observability.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable", a.Outcome)
	}
	if len(d.Inputs)+len(d.Outputs)+len(d.Filters)+len(d.Agents[0].Endpoints) != 0 {
		t.Fatalf("published %v/%v from an unparsable file, want nothing", inputIDs(d), outputIDs(d))
	}
	src, ok := sourceRow(d, "etc/telegraf/telegraf.conf")
	if !ok {
		t.Fatal("no source row for the config file")
	}
	if src.Outcome != observability.OutcomeUnparsable {
		t.Errorf("source outcome = %q, want unparsable", src.Outcome)
	}
	if !strings.Contains(src.Detail, "date and time literal") || !strings.Contains(src.Detail, "line 4") {
		t.Errorf("source detail = %q, want the construct and its line", src.Detail)
	}
}

// TestTruncatedReadNamesOurCap is AGENTS.md rule 8: the tail we did not read is
// a budget of ours, and it is reported as such, not parsed as if complete.
func TestTruncatedReadNamesOurCap(t *testing.T) {
	budget := testBudget()
	budget.MaxConfigBytes = 128
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]

# a comment long enough that the file crosses the cap, so the read is cut
# in the middle of the document and the tail is never parsed at all
[[outputs.influxdb]]
  urls = ["http://influx.example:8086"]
  token = "a-token-that-would-be-published-if-the-tail-were-parsed"
`,
	}, budget)

	a := d.Agents[0]
	if a.Outcome != observability.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable", a.Outcome)
	}
	src, ok := sourceRow(d, "etc/telegraf/telegraf.conf")
	if !ok {
		t.Fatal("no source row for the config file")
	}
	if !strings.Contains(src.Detail, "max_config_bytes=128") {
		t.Errorf("detail = %q, want our cap named", src.Detail)
	}
	if strings.Contains(payload(t, d), "a-token-that-would-be-published") {
		t.Fatal("the truncated tail was parsed")
	}
}

// TestNoDefaultTheHostNeverWrote: a statsd input with no service_address binds
// the plugin's own :8125 and a prometheus_client with no listen serves :9273 —
// neither is in the file, so neither is in the payload.
func TestNoDefaultTheHostNeverWrote(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.statsd]]

[[outputs.prometheus_client]]
`,
	}, testBudget())

	in := inputByID(t, d, "telegraf:system:input:statsd")
	if in.Kind != observability.InputSocket {
		t.Errorf("kind = %q, want socket", in.Kind)
	}
	if in.Socket != nil {
		t.Errorf("socket = %+v, want null: the file declares no service_address", in.Socket)
	}
	if len(d.Agents[0].Endpoints) != 0 {
		t.Fatalf("endpoints = %+v, want none: the file declares no listen", d.Agents[0].Endpoints)
	}
	src, ok := sourceRow(d, "etc/telegraf/telegraf.conf")
	if !ok {
		t.Fatal("no source row")
	}
	if !strings.Contains(src.Detail, "service_address") || !strings.Contains(src.Detail, "listen") {
		t.Errorf("source detail = %q, want both withheld defaults explained", src.Detail)
	}
	if strings.Contains(payload(t, d), "8125") || strings.Contains(payload(t, d), "9273") {
		t.Fatal("a plugin default leaked into the payload")
	}
}

// TestCredentialForms: a form and a reference, never bytes.
func TestCredentialForms(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]

[[outputs.influxdb_v2]]
  urls = ["https://influx.example"]
  token = "${INFLUX_TOKEN}"

[[outputs.loki]]
  domain = "https://loki.example"
  token = "@{local_secrets:loki}"

[[outputs.kafka]]
  brokers = ["kafka.example:9092"]
  password = ""

[[outputs.nats]]
  servers = ["nats://localhost:4222"]
  nkey_seed = "/etc/telegraf/nkey.seed"

[[outputs.postgresql]]
  data_source_name = "postgres://telegraf:pa55word@db.example/telegraf"
`,
	}, testBudget())

	envAuth := outputByID(t, d, "telegraf:system:output:influxdb_v2")
	if envAuth.Auth.Kind != observability.RefEnv {
		t.Errorf("influxdb_v2 auth.kind = %q, want env", envAuth.Auth.Kind)
	}
	if envAuth.Auth.Ref == nil || *envAuth.Auth.Ref != "INFLUX_TOKEN" {
		t.Errorf("influxdb_v2 auth.ref = %v, want the variable name", envAuth.Auth.Ref)
	}
	if envAuth.Auth.Present == nil || !*envAuth.Auth.Present {
		t.Errorf("influxdb_v2 auth.present = %v, want true", envAuth.Auth.Present)
	}
	if envAuth.TLS == nil || !*envAuth.TLS {
		t.Errorf("influxdb_v2 tls = %v, want true: the URL is https", envAuth.TLS)
	}

	store := outputByID(t, d, "telegraf:system:output:loki")
	if store.Kind != observability.OutputNetwork || store.TargetScope != observability.ScopeOffHost {
		t.Errorf("loki = %q/%q, want network/offhost: the plugin spells its destination domain", store.Kind, store.TargetScope)
	}
	if store.Auth.Kind != observability.RefUnknown {
		t.Errorf("loki auth.kind = %q, want unknown: @{store:key} is a secret-store reference", store.Auth.Kind)
	}
	if store.Auth.Ref != nil {
		t.Errorf("loki auth.ref = %v, want null for an unknown reference", *store.Auth.Ref)
	}

	kafka := outputByID(t, d, "telegraf:system:output:kafka")
	if kafka.Auth.Kind != observability.RefUnset {
		t.Errorf("kafka auth.kind = %q, want unset", kafka.Auth.Kind)
	}
	if kafka.Auth.Present == nil || *kafka.Auth.Present {
		t.Errorf("kafka auth.present = %v, want false: the slot is declared empty", kafka.Auth.Present)
	}

	nats := outputByID(t, d, "telegraf:system:output:nats")
	if nats.Auth.Kind != observability.RefFile || nats.Auth.Ref == nil || *nats.Auth.Ref != "/etc/telegraf/nkey.seed" {
		t.Errorf("nats auth = %+v, want a file reference to the seed", nats.Auth)
	}

	// A DSN embeds the password: the row says the form is unknown and carries
	// neither the target nor the bytes.
	pg := outputByID(t, d, "telegraf:system:output:postgresql")
	if pg.Kind != observability.OutputUnknown || pg.Target != nil {
		t.Errorf("postgresql = %q/%v, want unknown and no target", pg.Kind, pg.Target)
	}
	if pg.Auth.Kind != observability.RefUnknown {
		t.Errorf("postgresql auth.kind = %q, want unknown", pg.Auth.Kind)
	}
	if strings.Contains(payload(t, d), "pa55word") {
		t.Fatal("the DSN was published")
	}
}

// TestExecCommandLineIsNotPublished: the argv is where the token is.
func TestExecCommandLineIsNotPublished(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.exec]]
  commands = ["/usr/local/bin/check.sh --token s3cr3t-argv"]
  data_format = "json"

[[outputs.file]]
  files = ["/var/log/telegraf/exec.out"]
`,
	}, testBudget())

	in := inputByID(t, d, "telegraf:system:input:exec")
	if in.Kind != observability.InputExec {
		t.Errorf("kind = %q, want exec", in.Kind)
	}
	if in.Path != nil {
		t.Errorf("path = %v, want null", *in.Path)
	}
	if in.Format == nil || *in.Format != "json" {
		t.Errorf("format = %v, want the codec, not the command", in.Format)
	}
	raw := payload(t, d)
	for _, forbidden := range []string{"s3cr3t-argv", "check.sh"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("payload contains %q", forbidden)
		}
	}
	src, _ := sourceRow(d, "etc/telegraf/telegraf.conf")
	if !strings.Contains(src.Detail, "argv") {
		t.Errorf("source detail = %q, want the note that the command line is withheld", src.Detail)
	}
}

// TestProcessorChainFollowsOrderNotFilePosition: Telegraf sorts processors by
// `order` with a stable sort over file position, and the chain is a sequence.
func TestProcessorChainFollowsOrderNotFilePosition(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]

[[processors.regex]]
  alias = "scrub"
  order = 20

[[processors.converter]]
  order = 10

[[outputs.file]]
  files = ["/var/log/telegraf/p.out"]
`,
	}, testBudget())

	if len(d.Filters) != 2 {
		t.Fatalf("filters = %+v, want two processors", d.Filters)
	}
	for _, f := range d.Filters {
		if f.Kind == "regex" && (f.Name == nil || *f.Name != "scrub") {
			t.Errorf("regex alias = %v, want scrub", f.Name)
		}
	}

	in := inputByID(t, d, "telegraf:system:input:cpu")
	if len(in.Route) != 1 {
		t.Fatalf("route = %+v", in.Route)
	}
	got := strings.Join(in.Route[0].Filters, ",")
	want := "telegraf:system:filter:converter,telegraf:system:filter:regex"
	if got != want {
		t.Errorf("filter chain = %q, want %q (order 10 before 20)", got, want)
	}
}

// TestInputWithNoOutputIsDropped: telegraf refuses to start without an output,
// so an input declared alone forwards nothing, and `dropped` says so.
func TestInputWithNoOutputIsDropped(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]
`,
	}, testBudget())

	in := inputByID(t, d, "telegraf:system:input:cpu")
	if len(in.Route) != 1 {
		t.Fatalf("route = %+v", in.Route)
	}
	if in.Route[0].Outcome != observability.RouteDropped {
		t.Errorf("route outcome = %q, want dropped", in.Route[0].Outcome)
	}
	if len(in.Route[0].To) != 0 {
		t.Errorf("route to = %v, want empty", in.Route[0].To)
	}
}

// TestFileSinkStdoutIsNotAPath: `files` accepts the word `stdout`, which is a
// console and not a path this host has.
func TestFileSinkStdoutIsNotAPath(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.cpu]]

[[outputs.file]]
  files = ["stdout", "/var/log/telegraf/metrics.out"]
`,
	}, testBudget())

	if len(d.Outputs) != 2 {
		t.Fatalf("outputs = %v, want one row per files entry", outputIDs(d))
	}
	var console, file *observability.Output
	for i := range d.Outputs {
		switch d.Outputs[i].ID {
		case "telegraf:system:output:file":
			console = &d.Outputs[i]
		case "telegraf:system:output:file#2":
			file = &d.Outputs[i]
		}
	}
	if console == nil || file == nil {
		t.Fatalf("outputs = %v", outputIDs(d))
	}
	if console.Target != nil || console.TargetScope != observability.ScopeNone {
		t.Errorf("stdout row = target %v scope %q, want no target and scope none", console.Target, console.TargetScope)
	}
	if file.Target == nil || *file.Target != "var/log/telegraf/metrics.out" {
		t.Errorf("file row target = %v", file.Target)
	}
}

// TestSocketInputsPublishTheirDeclaredBind: the address-family spellings are one
// proto, and a unix socket keeps its path.
func TestSocketInputsPublishTheirDeclaredBind(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.socket_listener]]
  service_address = "udp://:8094"

[[inputs.statsd]]
  service_address = "tcp4://127.0.0.1:8125"

[[inputs.syslog]]
  server = "unix:///run/telegraf/syslog.sock"

[[outputs.file]]
  files = ["/var/log/telegraf/s.out"]
`,
	}, testBudget())

	listener := inputByID(t, d, "telegraf:system:input:socket_listener")
	if listener.Socket == nil {
		t.Fatal("socket_listener: no bind published")
	}
	if listener.Socket.Proto != "udp" || listener.Socket.Address != "*" ||
		listener.Socket.Port == nil || *listener.Socket.Port != 8094 {
		t.Errorf("socket_listener bind = %+v, want udp *:8094", listener.Socket)
	}

	statsd := inputByID(t, d, "telegraf:system:input:statsd")
	if statsd.Socket == nil {
		t.Fatal("statsd: no bind published")
	}
	if statsd.Socket.Proto != "tcp" || statsd.Socket.Address != "127.0.0.1" ||
		statsd.Socket.Port == nil || *statsd.Socket.Port != 8125 {
		t.Errorf("statsd bind = %+v, want tcp 127.0.0.1:8125 (tcp4 is one proto)", statsd.Socket)
	}

	syslog := inputByID(t, d, "telegraf:system:input:syslog")
	if syslog.Socket == nil || syslog.Socket.Socket == nil {
		t.Fatal("syslog: no unix socket published")
	}
	if *syslog.Socket.Socket != "unix:/run/telegraf/syslog.sock" || syslog.Socket.Port != nil {
		t.Errorf("syslog bind = %+v, want the unix path and a null port", syslog.Socket)
	}
}

// TestTemplatedInputPathIsNotResolved is AGENTS.md rule 8: a path this build
// cannot resolve is published as written, with null facts, never as a host that
// reads nothing.
func TestTemplatedInputPathIsNotResolved(t *testing.T) {
	d := runCollector(t, map[string]string{
		"/etc/telegraf/telegraf.conf": `
[[inputs.tail]]
  files = ["${TELEGRAF_LOG_DIR}/*.log"]

[[outputs.file]]
  files = ["/var/log/telegraf/t.out"]
`,
	}, testBudget())

	in := inputByID(t, d, "telegraf:system:input:tail")
	if in.Path == nil || *in.Path != "${TELEGRAF_LOG_DIR}/*.log" {
		t.Errorf("path = %v, want the declaration verbatim", in.Path)
	}
	if in.Kind != observability.InputGlob {
		t.Errorf("kind = %q, want glob", in.Kind)
	}
	if in.Matches != nil {
		t.Errorf("matches = %+v, want null: the pattern cannot be expanded", in.Matches)
	}
	if in.Exists != nil {
		t.Errorf("exists = %v, want null", *in.Exists)
	}
	src, _ := sourceRow(d, "etc/telegraf/telegraf.conf")
	if !strings.Contains(src.Detail, "templated") {
		t.Errorf("source detail = %q, want the template named", src.Detail)
	}
}
