package datadog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/observability"
)

// budgetOf repeats the collector's defaulting, so a parser test runs without the
// collector package, and a test can tighten one cap. A zero cap is not
// "unlimited", it is a collector that reads nothing (§1.4).
func budgetOf(t *testing.T, tune func(*observability.Budget)) observability.Budget {
	t.Helper()
	ctx := enginetest.Context(t, "", enginetest.Options{Offline: true})
	c := ctx.Config.Observability.Budget
	b := observability.Budget{
		MaxConfigFiles:  c.MaxConfigFiles,
		MaxConfigBytes:  c.MaxConfigBytes,
		MaxIncludeDepth: c.MaxIncludeDepth,
		MaxDeclarations: c.MaxDeclarations,
		MaxGlobEntries:  c.MaxGlobEntries,
		MaxGlobFiles:    c.MaxGlobFiles,
		MaxGlobDepth:    c.MaxGlobDepth,
		MaxStatPaths:    c.MaxStatPaths,
	}
	if b.MaxConfigFiles <= 0 {
		b.MaxConfigFiles = 64
	}
	if b.MaxConfigBytes <= 0 {
		b.MaxConfigBytes = 64 << 10
	}
	if b.MaxDeclarations <= 0 {
		b.MaxDeclarations = 512
	}
	if b.MaxGlobEntries <= 0 {
		b.MaxGlobEntries = 64
	}
	if b.MaxGlobFiles < b.MaxGlobEntries {
		b.MaxGlobFiles = 16 * b.MaxGlobEntries
	}
	if b.MaxGlobDepth <= 0 {
		b.MaxGlobDepth = 8
	}
	if b.MaxStatPaths <= 0 {
		b.MaxStatPaths = 512
	}
	if tune != nil {
		tune(&b)
	}
	return b
}

func parseTree(t *testing.T, dir string, tune func(*observability.Budget)) observability.Outcome {
	t.Helper()
	ctx := enginetest.Context(t, dir, enginetest.Options{Offline: true})
	env := observability.NewEnv(ctx.Root, ctx.Config.Observability, budgetOf(t, tune))
	return observability.Run(env, []observability.Parser{&parser{}})
}

func parseFiles(t *testing.T, files map[string]string, tune func(*observability.Budget)) observability.Outcome {
	t.Helper()
	return parseTree(t, enginetest.Tree(t, files), tune)
}

// theAgent returns the single instance a fixture published.
func theAgent(t *testing.T, out observability.Outcome) observability.Agent {
	t.Helper()
	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v, want exactly one", out.Data.Agents)
	}
	return out.Data.Agents[0]
}

func inputByOrigin(t *testing.T, out observability.Outcome, suffix string) *observability.Input {
	t.Helper()
	var found *observability.Input
	for i := range out.Data.Inputs {
		if strings.HasSuffix(out.Data.Inputs[i].Origin.Path, suffix) {
			if found != nil {
				t.Fatalf("more than one input from %q: %+v", suffix, out.Data.Inputs)
			}
			found = &out.Data.Inputs[i]
		}
	}
	if found == nil {
		t.Fatalf("no input declared in %q; inputs = %+v", suffix, out.Data.Inputs)
	}
	return found
}

func outputByName(t *testing.T, out observability.Outcome, id string) *observability.Output {
	t.Helper()
	for i := range out.Data.Outputs {
		if out.Data.Outputs[i].ID == id {
			return &out.Data.Outputs[i]
		}
	}
	t.Fatalf("no output %q; outputs = %+v", id, out.Data.Outputs)
	return nil
}

func sourceByPath(out observability.Outcome, family, path string) *observability.Source {
	for i := range out.Data.Sources {
		if out.Data.Sources[i].Source == family && out.Data.Sources[i].Path == path {
			return &out.Data.Sources[i]
		}
	}
	return nil
}

// TestHappyPath is the declaration audit of a stock installation: one key, two
// ports, log collection on, and one check that ships a file beside an unloaded
// sample.
func TestHappyPath(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml": `api_key: "0123456789abcdef0123456789abcdef"
site: datadoghq.eu
cmd_port: 5001
dogstatsd_port: 8125
logs_enabled: true
logs_config:
  force_use_http: true
remote_configuration:
  enabled: false
`,
		"/etc/datadog-agent/conf.d/nginx.d/conf.yaml": `logs:
  - type: file
    path: /var/log/nginx/access.log
    service: nginx
    source: nginx
`,
		"/etc/datadog-agent/conf.d/nginx.d/conf.yaml.example": "# every option is commented out\n",
		"/var/log/nginx/access.log":                           "127.0.0.1 - - [01/Jan/2026] \"GET /\" 200\n",
	}, nil)

	if out.Unparsable+out.Denied+out.Failed+out.NotAttempted != 0 {
		t.Fatalf("outcome counts = %+v, want none", out)
	}
	agent := theAgent(t, out)
	if agent.ID != "datadog:system" || agent.Engine != observability.EngineDatadog {
		t.Fatalf("agent = %+v", agent)
	}
	if agent.Outcome != observability.OutcomeRead {
		t.Fatalf("outcome = %q, want read", agent.Outcome)
	}
	// The unit's ExecStart and its EnvironmentFile decide what is in force,
	// and §6.1 keeps both out of reach.
	if agent.InForce != nil {
		t.Fatalf("in_force = %v, want null", *agent.InForce)
	}
	if agent.ManagedBy != observability.ManagedLocal {
		t.Fatalf("managed_by = %q, want local (remote_configuration.enabled is false)", agent.ManagedBy)
	}
	wantPaths := []string{
		"etc/datadog-agent/conf.d/nginx.d/conf.yaml",
		"etc/datadog-agent/datadog.yaml",
	}
	if strings.Join(agent.ConfigPaths, ",") != strings.Join(wantPaths, ",") {
		t.Fatalf("config_paths = %v, want %v", agent.ConfigPaths, wantPaths)
	}

	// Endpoints: declared only, and the kinds say which is which.
	if len(agent.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v, want cmd_port and dogstatsd_port", agent.Endpoints)
	}
	for _, e := range agent.Endpoints {
		switch e.Kind {
		case observability.EndpointAPI:
			if e.Port == nil || *e.Port != 5001 || e.Raw != "cmd_port: 5001" {
				t.Fatalf("api endpoint = %+v", e)
			}
		case observability.EndpointStatsd:
			if e.Port == nil || *e.Port != 8125 || e.Raw != "dogstatsd_port: 8125" {
				t.Fatalf("statsd endpoint = %+v", e)
			}
		default:
			t.Fatalf("unexpected endpoint kind %q", e.Kind)
		}
		if e.Address != "*" {
			t.Fatalf("endpoint address = %q, want the wildcard the declaration means", e.Address)
		}
	}

	// Outputs: off this host, target null, and the key is a form only.
	if len(out.Data.Outputs) != 2 {
		t.Fatalf("outputs = %+v, want the metrics intake and the log intake", out.Data.Outputs)
	}
	intake := outputByName(t, out, "datadog:system:output:intake")
	if intake.Kind != observability.OutputNetwork || intake.TargetScope != observability.ScopeOffHost || intake.Target != nil {
		t.Fatalf("intake = %+v", intake)
	}
	if intake.Protocol == nil || *intake.Protocol != "datadog" {
		t.Fatalf("protocol = %v", intake.Protocol)
	}
	if intake.Auth.Kind != observability.RefLiteral || intake.Auth.Present == nil || !*intake.Auth.Present {
		t.Fatalf("auth = %+v, want a literal material present", intake.Auth)
	}
	if intake.Auth.Ref != nil {
		t.Fatalf("auth ref = %v, a literal reference carries no name", *intake.Auth.Ref)
	}

	logsOut := outputByName(t, out, "datadog:system:output:logs")
	if logsOut.TargetScope != observability.ScopeOffHost || logsOut.Target != nil {
		t.Fatalf("logs output = %+v", logsOut)
	}
	if logsOut.Enabled == nil || !*logsOut.Enabled {
		t.Fatalf("logs enabled = %v, want true (logs_enabled: true)", logsOut.Enabled)
	}
	if logsOut.TLS == nil || !*logsOut.TLS {
		t.Fatalf("logs tls = %v, want true (force_use_http)", logsOut.TLS)
	}

	// The log source: a file this host has, feeding the log intake.
	log := inputByOrigin(t, out, "conf.d/nginx.d/conf.yaml")
	if log.Kind != observability.InputFile {
		t.Fatalf("kind = %q", log.Kind)
	}
	if log.Path == nil || *log.Path != "/var/log/nginx/access.log" {
		t.Fatalf("path = %v", log.Path)
	}
	if log.Exists == nil || !*log.Exists {
		t.Fatalf("exists = %v, want true", log.Exists)
	}
	if log.Enabled == nil || !*log.Enabled {
		t.Fatalf("enabled = %v, want true", log.Enabled)
	}
	if len(log.Route) != 1 || log.Route[0].Outcome != observability.RouteResolved {
		t.Fatalf("route = %+v", log.Route)
	}
	if len(log.Route[0].To) != 1 || log.Route[0].To[0] != logsOut.ID {
		t.Fatalf("route to = %v, want the log intake", log.Route[0].To)
	}
	if log.Origin.Line == 0 {
		t.Fatalf("origin line = 0, want the line the entry opens on")
	}

	// The sample beside it: installed, and nothing loads it.
	example := inputByOrigin(t, out, "conf.d/nginx.d/conf.yaml.example")
	if example.Enabled == nil || *example.Enabled {
		t.Fatalf("example enabled = %v, want false", example.Enabled)
	}
	if example.Kind != observability.InputUnknown || example.Path != nil {
		t.Fatalf("example = %+v, want an unknown row with no path", example)
	}
	if len(example.Route) != 1 || example.Route[0].Outcome != observability.RouteDropped {
		t.Fatalf("example route = %+v, want dropped", example.Route)
	}

	// The ladder's own rows, present and absent.
	if s := sourceByPath(out, observability.SourceConfig, "etc/datadog-agent/datadog.yaml"); s == nil || s.Outcome != observability.OutcomeRead {
		t.Fatalf("datadog.yaml source = %+v", s)
	}
	for _, p := range []string{"etc/datadog-agent/environment", "etc/default/datadog-agent"} {
		if s := sourceByPath(out, observability.SourceEnvironment, p); s == nil || s.Outcome != observability.OutcomeAbsent {
			t.Fatalf("environment source %q = %+v", p, s)
		}
	}

	// The API key never reaches the payload.
	payload := enginetest.JSON(t, out.Data)
	if strings.Contains(payload, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("the API key is in the payload: %s", payload)
	}
}

// TestExampleOnlyCheckIsPublishedDisabled is the finding the engine exists for:
// an installed check nothing loads is a row, not a silence.
func TestExampleOnlyCheckIsPublishedDisabled(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml":                       "api_key: abc\n",
		"/etc/datadog-agent/conf.d/redisdb.d/conf.yaml.example": "instances:\n  - host: localhost\n",
	}, nil)

	if out.Unparsable != 0 || out.Failed != 0 {
		t.Fatalf("outcome = %+v, a disabled sample is not a gap", out)
	}
	if len(out.Data.Inputs) != 1 {
		t.Fatalf("inputs = %+v, want the sample's row alone", out.Data.Inputs)
	}
	in := out.Data.Inputs[0]
	if in.Enabled == nil || *in.Enabled {
		t.Fatalf("enabled = %v, want false", in.Enabled)
	}
	if !strings.HasSuffix(in.Origin.Path, "conf.d/redisdb.d/conf.yaml.example") {
		t.Fatalf("origin = %+v", in.Origin)
	}
}

// TestEnvironmentFileOverridesTheAPIKey: the unit's EnvironmentFile outranks the
// YAML, its variable names are published, and its values are not.
func TestEnvironmentFileOverridesTheAPIKey(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml": "api_key: written-in-datadog-yaml\nsite: datadoghq.eu\n",
		"/etc/default/datadog-agent": `# the operator's own file
export DD_API_KEY=from-the-environment-file
DD_SITE="datadoghq.eu"
`,
	}, nil)

	byKey := map[string]observability.Override{}
	for _, o := range out.Data.Overrides {
		byKey[o.Key] = o
	}
	api, ok := byKey["api_key"]
	if !ok {
		t.Fatalf("no override for api_key: %+v", out.Data.Overrides)
	}
	if api.From != "environment:etc/default/datadog-agent" {
		t.Fatalf("from = %q", api.From)
	}
	// The platform's assembly leaves this field empty; the row is useless
	// without it, so the parser stamps it (see publishOverrides).
	if api.Agent != "datadog:system" {
		t.Fatalf("override agent = %q, want the owning instance", api.Agent)
	}
	if api.Ignored == nil || *api.Ignored != "file:etc/datadog-agent/datadog.yaml" {
		t.Fatalf("ignored = %v", api.Ignored)
	}
	if api.Value.Kind != observability.RefEnv || api.Value.Ref == nil || *api.Value.Ref != "DD_API_KEY" {
		t.Fatalf("value = %+v", api.Value)
	}

	site, ok := byKey["site"]
	if !ok {
		t.Fatalf("no override for site: %+v", out.Data.Overrides)
	}
	if site.Value.Ref == nil || *site.Value.Ref != "DD_SITE" {
		t.Fatalf("site value = %+v", site.Value)
	}

	intake := outputByName(t, out, "datadog:system:output:intake")
	if intake.Auth.Kind != observability.RefEnv || intake.Auth.Ref == nil || *intake.Auth.Ref != "DD_API_KEY" {
		t.Fatalf("intake auth = %+v, want the environment reference", intake.Auth)
	}

	if s := sourceByPath(out, observability.SourceEnvironment, "etc/default/datadog-agent"); s == nil || s.Outcome != observability.OutcomeRead {
		t.Fatalf("environment source = %+v", s)
	} else {
		// The names are published; the values are not.
		for _, name := range []string{"DD_API_KEY", "DD_SITE"} {
			if !strings.Contains(s.Detail, name) {
				t.Fatalf("environment detail = %q, want the variable name %s", s.Detail, name)
			}
		}
		if strings.Contains(s.Detail, "from-the-environment-file") || strings.Contains(s.Detail, "datadoghq.eu") {
			t.Fatalf("environment detail carries a value: %q", s.Detail)
		}
	}

	payload := enginetest.JSON(t, out.Data)
	for _, secret := range []string{"from-the-environment-file", "written-in-datadog-yaml"} {
		if strings.Contains(payload, secret) {
			t.Fatalf("%q reached the payload: %s", secret, payload)
		}
	}
}

// TestTruncatedConfigNamesTheBudget: a read our own cap cut is our limit, and
// the detail says so instead of blaming the host (AGENTS.md rule 8).
func TestTruncatedConfigNamesTheBudget(t *testing.T) {
	// A quote opened before the cut, so the tail really is a parse failure and
	// not just a valid prefix.
	big := "api_key: \"" + strings.Repeat("x", 70_000)
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml": big,
	}, nil)

	agent := theAgent(t, out)
	if agent.Outcome != observability.OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable", agent.Outcome)
	}
	s := sourceByPath(out, observability.SourceConfig, "etc/datadog-agent/datadog.yaml")
	if s == nil || s.Outcome != observability.OutcomeUnparsable {
		t.Fatalf("source = %+v", s)
	}
	if !strings.Contains(s.Detail, "max_config_bytes") {
		t.Fatalf("detail = %q, want the cap named", s.Detail)
	}
	if len(out.Data.Outputs) != 0 || len(out.Data.Inputs) != 0 {
		t.Fatalf("data = %+v, a truncated file publishes nothing", out.Data)
	}
}

// TestSecretsStayOutOfThePayload: the config is the densest secret store on the
// host, and the audit publishes forms, never bytes.
func TestSecretsStayOutOfThePayload(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml": `api_key: "SECRET-API-KEY-0123456789"
apm_config:
  receiver_port: 8126
  apm_dd_url: https://proxy.internal.example:8443
logs_enabled: true
logs_config:
  processing_rules:
    - type: mask_sequences
      name: mask-credit-cards
      pattern: "SECRET-PATTERN-\\d+"
`,
		"/etc/datadog-agent/conf.d/mysql.d/conf.yaml": `instances:
  - host: SECRET-DB-HOST
    password: SECRET-DB-PASSWORD
    jmx_url: service:jmx:rmi://SECRET-JMX-HOST:9999
    tags:
      - db:prod
`,
	}, nil)

	agent := theAgent(t, out)
	if agent.Outcome != observability.OutcomeRead {
		t.Fatalf("outcome = %q", agent.Outcome)
	}

	// The filter is a name, and the name is all that is published.
	if len(out.Data.Filters) != 1 {
		t.Fatalf("filters = %+v", out.Data.Filters)
	}
	if out.Data.Filters[0].Kind != "mask_sequences" || out.Data.Filters[0].Name == nil || *out.Data.Filters[0].Name != "mask-credit-cards" {
		t.Fatalf("filter = %+v", out.Data.Filters[0])
	}

	// The poller is a `cloud` row: it names no path, and no address of it
	// reaches the payload.
	poller := inputByOrigin(t, out, "conf.d/mysql.d/conf.yaml")
	if poller.Kind != observability.InputCloud || poller.Path != nil {
		t.Fatalf("poller = %+v", poller)
	}
	if len(poller.Tags) != 1 || poller.Tags[0] != "db:prod" {
		t.Fatalf("tags = %v", poller.Tags)
	}

	payload := enginetest.JSON(t, out.Data)
	for _, secret := range []string{
		"SECRET-API-KEY-0123456789", "SECRET-PATTERN", "SECRET-DB-PASSWORD",
		"SECRET-DB-HOST", "SECRET-JMX-HOST", "proxy.internal.example",
	} {
		if strings.Contains(payload, secret) {
			t.Fatalf("%q reached the payload: %s", secret, payload)
		}
	}
}

// TestDefaultConfigRunsUnlessShadowed is the engine's own rule, and the one place
// SPECS.md §6.30's table is wrong: `.default` is loaded, and a *logs-only*
// regular configuration beside it does not shadow it.
func TestDefaultConfigRunsUnlessShadowed(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml": "api_key: abc\n",
		// Alone: the loader runs it.
		"/etc/datadog-agent/conf.d/alone.d/conf.yaml.default": "instances:\n  - host: 127.0.0.1\n",
		// Shadowed: the regular configuration carries instances.
		"/etc/datadog-agent/conf.d/shadowed.d/conf.yaml":         "instances:\n  - host: 127.0.0.1\n",
		"/etc/datadog-agent/conf.d/shadowed.d/conf.yaml.default": "instances:\n  - host: 127.0.0.1\n",
		// Logs only: it registers no check name, so the default still runs.
		"/etc/datadog-agent/conf.d/logsonly.d/conf.yaml":         "logs:\n  - type: file\n    path: /var/log/logsonly.log\n",
		"/etc/datadog-agent/conf.d/logsonly.d/conf.yaml.default": "instances:\n  - host: 127.0.0.1\n",
	}, nil)

	want := map[string]bool{
		"conf.d/alone.d/conf.yaml.default":    true,
		"conf.d/shadowed.d/conf.yaml.default": false,
		"conf.d/logsonly.d/conf.yaml.default": true,
	}
	seen := map[string]bool{}
	for _, in := range out.Data.Inputs {
		if !strings.HasSuffix(in.Origin.Path, ".default") {
			continue
		}
		for suffix, enabled := range want {
			if strings.HasSuffix(in.Origin.Path, suffix) {
				if in.Enabled == nil || *in.Enabled != enabled {
					t.Fatalf("%s enabled = %v, want %v", suffix, in.Enabled, enabled)
				}
				seen[suffix] = true
			}
		}
	}
	for suffix := range want {
		if !seen[suffix] {
			t.Fatalf("no row for %s; inputs = %+v", suffix, out.Data.Inputs)
		}
	}
}

// TestManagedBy follows the three answers: the file asks to be managed, it opts
// out, or it says nothing and the answer is not "local".
func TestManagedBy(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{
			name: "remote configuration on",
			cfg:  "api_key: abc\nremote_configuration:\n  enabled: true\n",
			want: observability.ManagedFleet,
		},
		{
			name: "remote updates on",
			cfg:  "api_key: abc\nremote_updates: true\n",
			want: observability.ManagedFleet,
		},
		{
			name: "explicitly local",
			cfg:  "api_key: abc\nremote_configuration:\n  enabled: false\n",
			want: observability.ManagedLocal,
		},
		{
			name: "silent",
			cfg:  "api_key: abc\n",
			want: observability.ManagedUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := parseFiles(t, map[string]string{"/etc/datadog-agent/datadog.yaml": tc.cfg}, nil)
			if got := theAgent(t, out).ManagedBy; got != tc.want {
				t.Fatalf("managed_by = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestWholeFileUnparsable: a construct the grammar cannot honour costs the whole
// file, never half a pipeline.
func TestWholeFileUnparsable(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{name: "multi document", cfg: "api_key: abc\n---\napi_key: def\n"},
		{name: "merge key", cfg: "defaults: &d\n  api_key: abc\n<<: *d\n"},
		{name: "port is not a number", cfg: "cmd_port: not-a-port\n"},
		{name: "a list where a mapping is required", cfg: "api_key: abc\nlogs_config:\n  processing_rules: {}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := parseFiles(t, map[string]string{"/etc/datadog-agent/datadog.yaml": tc.cfg}, nil)
			agent := theAgent(t, out)
			if agent.Outcome != observability.OutcomeUnparsable {
				t.Fatalf("outcome = %q, want unparsable", agent.Outcome)
			}
			if len(out.Data.Outputs)+len(agent.Endpoints) != 0 {
				t.Fatalf("data = %+v, an unparsable file publishes nothing", out.Data)
			}
		})
	}
}

// TestUnixSocketInstanceIsALocalSocket: the docker check reads a socket on this
// host, which is a bind and not a remote provider.
func TestUnixSocketInstanceIsALocalSocket(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml":              "api_key: abc\n",
		"/etc/datadog-agent/conf.d/docker.d/conf.yaml": "instances:\n  - url: unix:///var/run/docker.sock\n",
	}, nil)

	in := inputByOrigin(t, out, "conf.d/docker.d/conf.yaml")
	if in.Kind != observability.InputSocket {
		t.Fatalf("kind = %q, want socket", in.Kind)
	}
	if in.Socket == nil || in.Socket.Socket == nil || *in.Socket.Socket != "unix:/var/run/docker.sock" {
		t.Fatalf("socket = %+v", in.Socket)
	}
}

// TestInstanceWithoutEndpointStaysUnknown: an instance that names nothing it
// polls configures an internal collector, and "cloud" would be a wrong positive.
func TestInstanceWithoutEndpointStaysUnknown(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml":            "api_key: abc\n",
		"/etc/datadog-agent/conf.d/disk.d/conf.yaml": "instances:\n  - use_mount: false\n",
	}, nil)

	in := inputByOrigin(t, out, "conf.d/disk.d/conf.yaml")
	if in.Kind != observability.InputUnknown {
		t.Fatalf("kind = %q, want unknown", in.Kind)
	}
	if in.Path != nil || in.Socket != nil {
		t.Fatalf("input = %+v, want no path and no socket", in)
	}
}

// TestNoDeclaredPortMeansNoEndpoint: the agent's documented defaults are not
// facts about this host.
func TestNoDeclaredPortMeansNoEndpoint(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml": "api_key: abc\n",
	}, nil)
	if eps := theAgent(t, out).Endpoints; len(eps) != 0 {
		t.Fatalf("endpoints = %+v, want none: nothing declared a port", eps)
	}
}

// TestGlobLogSourceIsExpandedBounded: a glob declares a pattern, and the
// expansion is published with its own counts.
func TestGlobLogSourceIsExpandedBounded(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml":           "api_key: abc\nlogs_enabled: true\n",
		"/etc/datadog-agent/conf.d/app.d/conf.yaml": "logs:\n  - type: file\n    path: /var/log/app/*.log\n",
		"/var/log/app/a.log":                        "a\n",
		"/var/log/app/b.log":                        "b\n",
	}, nil)

	in := inputByOrigin(t, out, "conf.d/app.d/conf.yaml")
	if in.Kind != observability.InputGlob {
		t.Fatalf("kind = %q, want glob", in.Kind)
	}
	if in.Exists != nil {
		t.Fatalf("exists = %v, a glob is not a literal path", in.Exists)
	}
	if in.Matches == nil || in.Matches.Count == nil || *in.Matches.Count != 2 {
		t.Fatalf("matches = %+v", in.Matches)
	}
	if strings.Join(in.Matches.Paths, ",") != "var/log/app/a.log,var/log/app/b.log" {
		t.Fatalf("matches paths = %v", in.Matches.Paths)
	}
}

// TestLogSourceObeysTheGlobalSwitch: a declared log source is not shipping while
// `logs_enabled` is false, and the row says both things.
func TestLogSourceObeysTheGlobalSwitch(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml":           "api_key: abc\nlogs_enabled: false\n",
		"/etc/datadog-agent/conf.d/app.d/conf.yaml": "logs:\n  - type: file\n    path: /var/log/app.log\n",
		"/var/log/app.log":                          "x\n",
	}, nil)

	in := inputByOrigin(t, out, "conf.d/app.d/conf.yaml")
	if in.Enabled == nil || *in.Enabled {
		t.Fatalf("enabled = %v, want false: logs_enabled is off", in.Enabled)
	}
	if len(in.Route) != 1 || in.Route[0].Outcome != observability.RouteDropped || len(in.Route[0].To) != 0 {
		t.Fatalf("route = %+v, want dropped with no target", in.Route)
	}
}

// TestUndecidedLogSwitchIsUnresolved: when datadog.yaml never writes
// `logs_enabled`, the pipeline's documented default is not a value the host
// wrote, and the edge stays unresolved instead of claiming "dropped".
func TestUndecidedLogSwitchIsUnresolved(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/datadog-agent/datadog.yaml":           "api_key: abc\n",
		"/etc/datadog-agent/conf.d/app.d/conf.yaml": "logs:\n  - type: file\n    path: /var/log/app.log\n",
	}, nil)

	in := inputByOrigin(t, out, "conf.d/app.d/conf.yaml")
	if in.Enabled != nil {
		t.Fatalf("enabled = %v, want null: the file does not say", *in.Enabled)
	}
	if len(in.Route) != 1 || in.Route[0].Outcome != observability.RouteUnresolved {
		t.Fatalf("route = %+v, want unresolved", in.Route)
	}
}

// TestJSONShape keeps the payload marshalable with no null array, which is the
// conformance rule every collector shares.
func TestJSONShape(t *testing.T) {
	out := parseFiles(t, map[string]string{"/etc/datadog-agent/datadog.yaml": "api_key: abc\n"}, nil)
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{`"agents":[`, `"inputs":[]`, `"outputs":[`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("payload %s does not contain %s", raw, want)
		}
	}
}
