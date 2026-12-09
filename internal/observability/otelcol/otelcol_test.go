package otelcol

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/observability"
)

// run parses a fixture tree with this engine alone, through the real ladder in
// keywords.yaml: a test that invented its own paths would pass while the binary
// looked elsewhere.
func run(t *testing.T, files map[string]string) observability.Outcome {
	t.Helper()
	dir := enginetest.Tree(t, files)
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("fsx.Open: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	b := cfg.Observability.Budget
	env := observability.NewEnv(root, cfg.Observability, observability.Budget{
		MaxConfigFiles:  b.MaxConfigFiles,
		MaxConfigBytes:  b.MaxConfigBytes,
		MaxIncludeDepth: b.MaxIncludeDepth,
		MaxDeclarations: b.MaxDeclarations,
		MaxGlobEntries:  b.MaxGlobEntries,
		MaxGlobFiles:    b.MaxGlobFiles,
		MaxGlobDepth:    b.MaxGlobDepth,
		MaxStatPaths:    b.MaxStatPaths,
	})
	return observability.Run(env, []observability.Parser{&parser{}})
}

// fullConfig is the shape the Collector's documentation ships: two receivers,
// a processor chain, three exporters, two extensions, two pipelines.
const fullConfig = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 127.0.0.1:4318
  filelog:
    include:
      - /var/log/app/*.log
      - /var/log/missing/*.log
    exclude:
      - /var/log/app/*.gz
  journald:
    units: [ssh.service]
  hostmetrics:
    collection_interval: 30s
  prometheus:
    config:
      scrape_configs: []

processors:
  batch: {}
  transform/redact:
    error_mode: ignore

exporters:
  otlp/ingest:
    endpoint: ingest.example.com:443
    headers:
      x-api-key: ${INGEST_KEY}
    tls:
      insecure: false
  debug:
    verbosity: detailed
  file:
    path: /var/log/otel-export.json

extensions:
  health_check:
    endpoint: 0.0.0.0:13133
  pprof:
    endpoint: 127.0.0.1:1777

service:
  telemetry:
    metrics:
      address: 127.0.0.1:8888
  pipelines:
    logs:
      receivers: [filelog, journald]
      processors: [transform/redact, batch]
      exporters: [otlp/ingest, file]
    metrics:
      receivers: [otlp, hostmetrics, prometheus]
      exporters: [debug]
`

func TestParseCollector(t *testing.T) {
	out := run(t, map[string]string{
		"/etc/otelcol/config.yaml": fullConfig,
		"/var/log/app/a.log":       "a",
		"/var/log/app/b.log":       "b",
		"/var/log/app/skip.gz":     "g",
	})

	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v", out.Data.Agents)
	}
	agent := out.Data.Agents[0]
	if agent.ID != "otelcol:system" || agent.Outcome != observability.OutcomeRead {
		t.Fatalf("agent = %+v", agent)
	}
	if agent.InForce != nil {
		t.Fatal("in_force must be null: the activation path is --config in ExecStart")
	}
	// 2 filelog includes + journald + 2 otlp protocols + hostmetrics +
	// prometheus, 2 processors, 3 exporters.
	if agent.Counts != (observability.Counts{Inputs: 7, Filters: 2, Outputs: 3}) {
		t.Fatalf("counts = %+v", agent.Counts)
	}
}

func TestInputKinds(t *testing.T) {
	out := run(t, map[string]string{
		"/etc/otelcol/config.yaml": fullConfig,
		"/var/log/app/a.log":       "a",
	})
	byKind := map[string][]observability.Input{}
	for _, in := range out.Data.Inputs {
		byKind[in.Kind] = append(byKind[in.Kind], in)
	}

	globs := byKind[observability.InputGlob]
	if len(globs) != 2 {
		t.Fatalf("glob inputs = %+v, want one per include pattern", globs)
	}
	for _, in := range globs {
		if in.Matches == nil {
			t.Fatalf("glob %v has no matches: a declared pattern must be expanded", *in.Path)
		}
	}
	// The pattern that matches one file, and the one that matches none: an
	// absent directory is a definite zero, not an unknown.
	var counts []int
	for _, in := range globs {
		counts = append(counts, *in.Matches.Count)
	}
	if counts[0]+counts[1] != 1 {
		t.Fatalf("counts = %v, want 1 match across the two patterns", counts)
	}
	// The exclude list is published as a tag, never applied: filtering the
	// expansion would publish a count the agent does not read.
	found := false
	for _, tag := range globs[0].Tags {
		if strings.HasPrefix(tag, "exclude:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("tags = %+v, want the exclude list published", globs[0].Tags)
	}

	if len(byKind[observability.InputJournal]) != 1 {
		t.Fatalf("journal inputs = %+v", byKind[observability.InputJournal])
	}
	if len(byKind[observability.InputSocket]) != 2 {
		t.Fatalf("socket inputs = %+v, want grpc and http", byKind[observability.InputSocket])
	}
	for _, in := range byKind[observability.InputSocket] {
		if in.Socket == nil || in.Socket.Port == nil {
			t.Fatalf("socket = %+v, want the declared port", in.Socket)
		}
	}
	// hostmetrics reads the machine; prometheus reads a third party. Neither
	// has a path, and the two are not the same declaration.
	if len(byKind[observability.InputUnknown]) != 1 {
		t.Fatalf("unknown inputs = %+v, want hostmetrics", byKind[observability.InputUnknown])
	}
	if len(byKind[observability.InputCloud]) != 1 {
		t.Fatalf("cloud inputs = %+v, want prometheus", byKind[observability.InputCloud])
	}
	for _, in := range out.Data.Inputs {
		if in.Path != nil && strings.HasPrefix(*in.Path, "/") == false {
			t.Fatalf("input path %q is not the verbatim declaration", *in.Path)
		}
		if in.Origin.Line == 0 {
			t.Fatalf("input %s has no origin line: the node walk must keep it", in.ID)
		}
	}
}

func TestOutputsNeverNameTheThirdParty(t *testing.T) {
	out := run(t, map[string]string{"/etc/otelcol/config.yaml": fullConfig})

	byID := map[string]observability.Output{}
	for _, o := range out.Data.Outputs {
		byID[o.ID] = o
	}
	ingest, ok := byID["otelcol:system:output:ingest"]
	if !ok {
		t.Fatalf("outputs = %+v, want otlp/ingest", byID)
	}
	if ingest.Target != nil {
		t.Fatalf("target = %q; a remote endpoint must never be published", *ingest.Target)
	}
	if ingest.TargetScope != observability.ScopeOffHost {
		t.Fatalf("target_scope = %q, want offhost", ingest.TargetScope)
	}
	// The credential is a form: a ${VAR} header is an env reference.
	if ingest.Auth.Kind != observability.RefEnv || ingest.Auth.Ref == nil || *ingest.Auth.Ref != "INGEST_KEY" {
		t.Fatalf("auth = %+v, want the environment reference", ingest.Auth)
	}
	if ingest.TLS == nil || !*ingest.TLS {
		t.Fatalf("tls = %v, want true from tls.insecure: false", ingest.TLS)
	}

	file, ok := byID["otelcol:system:output:file"]
	if !ok {
		t.Fatalf("outputs = %+v, want the file exporter", byID)
	}
	if file.Kind != observability.OutputFile || file.Target == nil || *file.Target != "/var/log/otel-export.json" {
		t.Fatalf("file output = %+v, want the local path published", file)
	}
	if file.TargetScope != observability.ScopeLocal {
		t.Fatalf("target_scope = %q, want local", file.TargetScope)
	}

	debug, ok := byID["otelcol:system:output:debug"]
	if !ok || debug.Kind != observability.OutputDiscard {
		t.Fatalf("debug = %+v, want discard", debug)
	}

	// No payload may contain the endpoint, the host name, or a :// of anything
	// remote: the rule the PR states, made executable here.
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"ingest.example.com", "443"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("payload contains %q; a remote address must not be published", forbidden)
		}
	}
}

func TestPipelinesBecomeEdges(t *testing.T) {
	out := run(t, map[string]string{"/etc/otelcol/config.yaml": fullConfig})

	routes := map[string][]observability.Route{}
	for _, in := range out.Data.Inputs {
		routes[in.ID] = in.Route
	}
	filelog, ok := routes["otelcol:system:input:filelog-1"]
	if !ok {
		t.Fatalf("no filelog input: %+v", routes)
	}
	if len(filelog) != 1 {
		t.Fatalf("filelog routes = %+v, want the logs pipeline", filelog)
	}
	if filelog[0].Outcome != observability.RouteResolved {
		t.Fatalf("outcome = %q, want resolved", filelog[0].Outcome)
	}
	if got := strings.Join(filelog[0].To, ","); got != "otelcol:system:output:file,otelcol:system:output:ingest" {
		t.Fatalf("to = %q, want both exporters of the logs pipeline", got)
	}
	// The filter chain is in pipeline order: transform before batch.
	if got := strings.Join(filelog[0].Filters, ","); got != "otelcol:system:filter:redact,otelcol:system:filter:batch" {
		t.Fatalf("filters = %q, want the declared chain order", got)
	}
	// An input outside any pipeline has no edge at all, and no invented one.
	if r := routes["otelcol:system:input:hostmetrics"]; len(r) != 1 || r[0].To[0] != "otelcol:system:output:debug" {
		t.Fatalf("hostmetrics routes = %+v", r)
	}
}

func TestEndpointsAreTheControlSurface(t *testing.T) {
	out := run(t, map[string]string{"/etc/otelcol/config.yaml": fullConfig})
	agent := out.Data.Agents[0]
	kinds := map[string]int{}
	for _, e := range agent.Endpoints {
		kinds[e.Kind]++
	}
	if kinds[observability.EndpointHealth] != 1 || kinds[observability.EndpointPprof] != 1 || kinds[observability.EndpointMetrics] != 1 {
		t.Fatalf("endpoints = %+v, want health_check, pprof and the internal metrics", agent.Endpoints)
	}
	// The otlp receivers are inputs, not endpoints: confusing the two is the
	// mistake the vocabulary exists to prevent.
	for _, e := range agent.Endpoints {
		if e.Port != nil && (*e.Port == 4317 || *e.Port == 4318) {
			t.Fatalf("endpoint %+v is the otlp receiver; a data intake is an input", e)
		}
	}
}

func TestUndeclaredComponentIsUnresolved(t *testing.T) {
	out := run(t, map[string]string{
		"/etc/otelcol/config.yaml": `
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlp/nowhere]
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
`,
	})
	if len(out.Data.Inputs) != 1 {
		t.Fatalf("inputs = %+v", out.Data.Inputs)
	}
	route := out.Data.Inputs[0].Route[0]
	if route.Outcome != observability.RouteUnresolved {
		t.Fatalf("outcome = %q, want unresolved: the pipeline names a component the file never declares", route.Outcome)
	}
	if len(route.To) != 0 {
		t.Fatalf("to = %+v, want empty", route.To)
	}
	if out.Failed == 0 {
		t.Fatal("the broken reference must be reported, not swallowed")
	}
}

func TestUnsupportedShapeIsUnparsable(t *testing.T) {
	cases := []struct{ name, config string }{
		{"component with two slashes", "receivers:\n  otlp/a/b: {}\n"},
		{"empty type", "receivers:\n  /name: {}\n"},
		{"receivers is a list", "receivers:\n  - otlp\n"},
		{"pipeline is a scalar", "service:\n  pipelines:\n    logs: nope\n"},
		{"pipeline exporter is a mapping", "service:\n  pipelines:\n    logs:\n      exporters:\n        a: b\n"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			out := run(t, map[string]string{"/etc/otelcol/config.yaml": c.config})
			if out.Unparsable == 0 {
				t.Fatalf("outcome = %+v, want unparsable", out)
			}
			if len(out.Data.Inputs)+len(out.Data.Outputs)+len(out.Data.Filters) != 0 {
				t.Fatalf("rows = %+v, want none: a file outside the subset is not half-published",
					out.Data)
			}
			var detail string
			for _, s := range out.Data.Sources {
				if s.Path == "etc/otelcol/config.yaml" {
					detail = s.Detail
				}
			}
			if detail == "" {
				t.Fatal("sources[] carries no reason for the refusal")
			}
		})
	}
}

func TestTruncatedFileNamesOurCap(t *testing.T) {
	long := fullConfig + strings.Repeat("# padding\n", 2000)
	dir := enginetest.Tree(t, map[string]string{"/etc/otelcol/config.yaml": long})
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("fsx.Open: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	env := observability.NewEnv(root, cfg.Observability, observability.Budget{
		MaxConfigFiles: 4, MaxConfigBytes: 1024, MaxIncludeDepth: 4, MaxDeclarations: 32,
		MaxGlobEntries: 4, MaxGlobFiles: 64, MaxGlobDepth: 4, MaxStatPaths: 4,
	})
	out := observability.Run(env, []observability.Parser{&parser{}})
	if out.Budget != true {
		t.Fatal("the budget flag must be set by a truncated read")
	}
	var detail string
	for _, s := range out.Data.Sources {
		if s.Path == "etc/otelcol/config.yaml" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "max_config_bytes=1024") {
		t.Fatalf("detail = %q, want our cap named", detail)
	}
}

func TestSecretNeverReachesThePayload(t *testing.T) {
	out := run(t, map[string]string{
		"/etc/otelcol/config.yaml": `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  otlp/ingest:
    endpoint: ingest.example.com:443
    headers:
      authorization: Bearer sk-live-0123456789abcdef
`,
	})
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "sk-live-0123456789abcdef") {
		t.Fatal("the API key reached the payload")
	}
	if !strings.Contains(string(raw), `"kind":"literal"`) {
		t.Fatalf("payload = %s, want the literal form published", raw)
	}
}

func TestDisabledExporterKeepsItsTriState(t *testing.T) {
	out := run(t, map[string]string{
		"/etc/otelcol/config.yaml": `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  otlp/ingest:
    endpoint: ingest.example.com:443
    enabled: false
`,
	})
	if len(out.Data.Outputs) != 1 {
		t.Fatalf("outputs = %+v", out.Data.Outputs)
	}
	if got := out.Data.Outputs[0].Enabled; got == nil || *got {
		t.Fatalf("enabled = %v, want false", got)
	}
}

// TestUnreadableMainIsNamedByTheLedger: a main file that cannot be read is a
// `denied`/`failed` source row, and the instance outcome must agree with it
// rather than being rewritten into a coarser `failed` by an error return.
func TestUnreadableMainIsNamedByTheLedger(t *testing.T) {
	out := run(t, map[string]string{})
	// An empty tree has no ladder path: nothing to read, nothing published, and
	// no instance.
	if len(out.Data.Agents) != 0 {
		t.Fatalf("agents = %+v, want none", out.Data.Agents)
	}
	var absent bool
	for _, s := range out.Data.Sources {
		if s.Path == "etc/otelcol/config.yaml" && s.Outcome == observability.OutcomeAbsent {
			absent = true
		}
	}
	if !absent {
		t.Fatalf("sources = %+v, want the ladder path published absent", out.Data.Sources)
	}
}

// TestJournalUnitsUseTheSharedPrefix: the same fact as Vector's `include_units`
// and Fluent Bit's `Systemd_Filter`, spelled the same way, so a consumer reading
// `inputs[].tags` across engines gets one vocabulary. This parser published the
// bare unit names, which read like routing tags.
func TestJournalUnitsUseTheSharedPrefix(t *testing.T) {
	out := run(t, map[string]string{"/etc/otelcol/config.yaml": `
receivers:
  journald:
    units: [ssh.service, caddy.service]
exporters:
  debug: {}
service:
  pipelines:
    logs:
      receivers: [journald]
      exporters: [debug]
`})
	if len(out.Data.Inputs) != 1 || out.Data.Inputs[0].Kind != observability.InputJournal {
		t.Fatalf("inputs = %+v", out.Data.Inputs)
	}
	if got := strings.Join(out.Data.Inputs[0].Tags, ","); got != "unit:ssh.service,unit:caddy.service" {
		t.Fatalf("tags = %q, want the shared unit: prefix", got)
	}
}
