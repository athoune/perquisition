package fluentbit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/observability"
)

// run parses a fixture tree through the real ladder in keywords.yaml: a test
// that invented its own paths would pass while the binary looked elsewhere.
func runEngine(t *testing.T, files map[string]string) observability.Outcome {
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
		MaxConfigFiles: b.MaxConfigFiles, MaxConfigBytes: b.MaxConfigBytes,
		MaxIncludeDepth: b.MaxIncludeDepth, MaxDeclarations: b.MaxDeclarations,
		MaxGlobEntries: b.MaxGlobEntries, MaxGlobFiles: b.MaxGlobFiles,
		MaxGlobDepth: b.MaxGlobDepth, MaxStatPaths: b.MaxStatPaths,
	})
	return observability.Run(env, []observability.Parser{&parser{}})
}

// mainConf is the packaged configuration shape: the HTTP server on, a tail input
// with two paths, journald, a filter, and two outputs selected by tag.
const mainConf = `# /etc/fluent-bit/fluent-bit.conf
[SERVICE]
    Flush        5
    Daemon       off
    HTTP_Server  On
    HTTP_Listen  0.0.0.0
    HTTP_PORT    2020
    Parsers_File parsers.conf

[INPUT]
    Name   tail
    Path   /var/log/app/*.log
    Path   /var/log/other.log
    Tag    app.*
    Parser json

[INPUT]
    Name  systemd
    Tag   service.*
    Systemd_Filter _SYSTEMD_UNIT=sshd.service

[FILTER]
    Name   record_modifier
    Match  app.*
    Record host localhost

[OUTPUT]
    Name        es
    Match       app.*
    Host        192.168.2.3
    Port        9200
    HTTP_User   elastic
    HTTP_Passwd ${ESPASSWD}
    tls         On

[OUTPUT]
    Name  null
    Match service.*
`

func TestParseTailAndRoutes(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/etc/fluent-bit/fluent-bit.conf": mainConf,
		"/var/log/app/a.log":              "a",
		"/var/log/other.log":              "o",
	})
	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v", out.Data.Agents)
	}
	agent := out.Data.Agents[0]
	if agent.Outcome != observability.OutcomeRead {
		t.Fatalf("outcome = %q (%+v)", agent.Outcome, out.Data.Sources)
	}
	// Two tail paths + systemd.
	if agent.Counts != (observability.Counts{Inputs: 3, Filters: 1, Outputs: 2}) {
		t.Fatalf("counts = %+v", agent.Counts)
	}

	byID := map[string]observability.Input{}
	for _, in := range out.Data.Inputs {
		byID[in.ID] = in
	}
	glob, ok := byID["fluent-bit:system:input:tail-1"]
	if !ok {
		t.Fatalf("inputs = %+v", byID)
	}
	if glob.Kind != observability.InputGlob || glob.Matches == nil || *glob.Matches.Count != 1 {
		t.Fatalf("first tail = %+v, want the glob expanded to one file", glob)
	}
	if glob.Tags[0] != "app.*" {
		t.Fatalf("tags = %+v, want the declared tag verbatim", glob.Tags)
	}
	if glob.Format == nil || *glob.Format != "json" {
		t.Fatalf("format = %v, want the Parser", glob.Format)
	}
	// A literal path is a Stat, not an expansion.
	literal, ok := byID["fluent-bit:system:input:tail-2"]
	if !ok {
		t.Fatalf("inputs = %+v", byID)
	}
	if literal.Kind != observability.InputFile || literal.Exists == nil || !*literal.Exists {
		t.Fatalf("second tail = %+v, want an existing literal file", literal)
	}
	if literal.Matches != nil {
		t.Fatal("a literal path must not carry a glob expansion")
	}
	journal, ok := byID["fluent-bit:system:input:systemd"]
	if !ok || journal.Kind != observability.InputJournal {
		t.Fatalf("journal = %+v, want InputJournal", journal)
	}

	// The route is the tag join: app.* reaches the es output through the
	// record_modifier filter.
	if len(glob.Route) != 1 {
		t.Fatalf("routes = %+v", glob.Route)
	}
	r := glob.Route[0]
	if r.Outcome != observability.RouteResolved || len(r.To) != 1 || r.To[0] != "fluent-bit:system:output:es" {
		t.Fatalf("route = %+v, want the es output", r)
	}
	if len(r.Filters) != 1 || r.Filters[0] != "fluent-bit:system:filter:record_modifier" {
		t.Fatalf("filters = %+v, want the matched filter", r.Filters)
	}
	// service.* reaches only the null output, and no filter.
	if len(journal.Route) != 1 || journal.Route[0].To[0] != "fluent-bit:system:output:null" {
		t.Fatalf("journal route = %+v", journal.Route)
	}
	if len(journal.Route[0].Filters) != 0 {
		t.Fatalf("journal filters = %+v, want none: the filter matches app.* only", journal.Route[0].Filters)
	}
}

func TestEndpointOnlyWhenTheServerIsOn(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": mainConf})
	agent := out.Data.Agents[0]
	if len(agent.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v", agent.Endpoints)
	}
	ep := agent.Endpoints[0]
	if ep.Kind != observability.EndpointAPI || ep.Port == nil || *ep.Port != 2020 || ep.Address != "0.0.0.0" {
		t.Fatalf("endpoint = %+v", ep)
	}

	// HTTP_Server off: nothing is declared, so nothing is published.
	off := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": `
[SERVICE]
    HTTP_Server  Off
    HTTP_Listen  0.0.0.0
    HTTP_PORT    2020
[INPUT]
    Name cpu
    Tag  cpu
`})
	if got := off.Data.Agents[0].Endpoints; len(got) != 0 {
		t.Fatalf("endpoints = %+v with the server off, want none", got)
	}
}

func TestOutputKindsAndAuth(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": mainConf})
	byID := map[string]observability.Output{}
	for _, o := range out.Data.Outputs {
		byID[o.ID] = o
	}
	es := byID["fluent-bit:system:output:es"]
	if es.Kind != observability.OutputNetwork || es.Target != nil {
		t.Fatalf("es = %+v, want a network sink with no published address", es)
	}
	if es.TargetScope != observability.ScopeOffHost {
		t.Fatalf("target_scope = %q", es.TargetScope)
	}
	if es.Auth.Kind != observability.RefEnv || es.Auth.Ref == nil || *es.Auth.Ref != "ESPASSWD" {
		t.Fatalf("auth = %+v, want the ${VAR} reference", es.Auth)
	}
	if es.TLS == nil || !*es.TLS {
		t.Fatalf("tls = %v, want true", es.TLS)
	}
	null := byID["fluent-bit:system:output:null"]
	if null.Kind != observability.OutputDiscard || null.TargetScope != observability.ScopeNone {
		t.Fatalf("null = %+v, want discard", null)
	}

	// No remote address anywhere in the payload, while the local file sink's
	// path is published.
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"192.168.2.3", "9200"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("payload contains %q: a third party's address must not be published", forbidden)
		}
	}
}

func TestFileOutputIsLocal(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": `
[INPUT]
    Name  tail
    Path  /var/log/a.log
    Tag   a
[OUTPUT]
    Name  file
    Match *
    File  /var/log/fluent-bit.out
`})
	var target *string
	var scope string
	for _, o := range out.Data.Outputs {
		if o.Kind == observability.OutputFile {
			target, scope = o.Target, o.TargetScope
		}
	}
	if target == nil || *target != "/var/log/fluent-bit.out" {
		t.Fatalf("target = %v, want the local path", target)
	}
	if scope != observability.ScopeLocal {
		t.Fatalf("scope = %q, want local", scope)
	}
}

func TestIncludeIsFollowedAndRouted(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/etc/fluent-bit/fluent-bit.conf": `
[SERVICE]
    Flush 5
@INCLUDE conf.d/outputs.conf
[INPUT]
    Name  tail
    Path  /var/log/a.log
    Tag   app
`,
		"/etc/fluent-bit/conf.d/outputs.conf": `
[OUTPUT]
    Name  loki
    Match app
    Host  loki.internal
    Port  3100
`,
	})
	if len(out.Data.Inputs) != 1 || len(out.Data.Outputs) != 1 {
		t.Fatalf("inputs=%d outputs=%d, want the included output", len(out.Data.Inputs), len(out.Data.Outputs))
	}
	// The routing pass runs after every file: an input declared before the
	// @INCLUDE still reaches the output the include declares.
	r := out.Data.Inputs[0].Route[0]
	if r.Outcome != observability.RouteResolved || len(r.To) != 1 {
		t.Fatalf("route = %+v, want the included loki output", r)
	}
	// The include is a source row of its own.
	var found bool
	for _, s := range out.Data.Sources {
		if s.Path == "etc/fluent-bit/conf.d/outputs.conf" && s.Outcome == observability.OutcomeRead {
			found = true
		}
	}
	if !found {
		t.Fatalf("sources = %+v, want the included file read", out.Data.Sources)
	}
}

func TestIncludeCycleIsRefused(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/etc/fluent-bit/fluent-bit.conf": "@INCLUDE b.conf\n",
		"/etc/fluent-bit/b.conf":          "@INCLUDE fluent-bit.conf\n",
	})
	if out.Unparsable == 0 {
		t.Fatalf("outcome = %+v, want an unparsable cycle", out)
	}
}

func TestMatchRegexIsUnresolved(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": `
[INPUT]
    Name  tail
    Path  /var/log/a.log
    Tag   app
[OUTPUT]
    Name        es
    Match_Regex ^app$
    Host        ingester
`})
	r := out.Data.Inputs[0].Route[0]
	if r.Outcome != observability.RouteUnresolved {
		t.Fatalf("outcome = %q, want unresolved: Match_Regex is not evaluated", r.Outcome)
	}
}

func TestUntaggedInputIsUnresolved(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": `
[INPUT]
    Name  cpu
[OUTPUT]
    Name  es
    Match *
`})
	r := out.Data.Inputs[0].Route[0]
	if r.Outcome != observability.RouteUnresolved {
		t.Fatalf("outcome = %q, want unresolved for an input with no tag", r.Outcome)
	}
	// An unknown plugin is named, never silently read as a file.
	if out.Data.Inputs[0].Kind != observability.InputUnknown {
		t.Fatalf("kind = %q, want unknown for a plugin this build does not model", out.Data.Inputs[0].Kind)
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct{ name, config string }{
		{"declaration before any section", "Name tail\n"},
		{"unclosed header", "[INPUT\n    Name tail\n"},
		{"empty header", "[]\n    Name tail\n"},
		{"include without a target", "@INCLUDE\n"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": c.config})
			if out.Unparsable == 0 {
				t.Fatalf("outcome = %+v, want unparsable", out)
			}
			if len(out.Data.Inputs)+len(out.Data.Outputs) != 0 {
				t.Fatalf("rows = %+v, want none from an unparsable file", out.Data)
			}
		})
	}
}

func TestSecretNeverReachesThePayload(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": `
[INPUT]
    Name  tail
    Path  /var/log/a.log
    Tag   a
[OUTPUT]
    Name        es
    Match       *
    Host        ingester
    HTTP_User   elastic
    HTTP_Passwd s3cr3t-0123456789
`})
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "s3cr3t-0123456789") {
		t.Fatal("the password reached the payload")
	}
	if !strings.Contains(string(raw), `"kind":"literal"`) {
		t.Fatalf("payload = %s, want the literal form published", raw)
	}
}

// TestJournalUnitsAndParsersFileFromARealHost covers two defects the reference
// host's audit showed. `Parsers_File parsers.conf` was published as a bare
// `parsers.conf` — a path with no directory, which a reader cannot open — and
// `Systemd_Filter _SYSTEMD_UNIT=…` was dropped entirely, so the journal input
// named no unit at all.
func TestJournalUnitsAndParsersFileFromARealHost(t *testing.T) {
	out := runEngine(t, map[string]string{"/etc/fluent-bit/fluent-bit.conf": `
[SERVICE]
    Parsers_File parsers.conf
    HTTP_Server  Off
[INPUT]
    Name            systemd
    Tag             service.*
    Systemd_Filter  _SYSTEMD_UNIT=sshd.service
    Systemd_Filter  _SYSTEMD_UNIT=caddy.service
    Systemd_Filter  SyslogIdentifier=sudo
[INPUT]
    Name           systemd
    Tag            other.*
    Systemd_Filter UNIT=rsyslog.service
[OUTPUT]
    Name  stdout
    Match *
`})

	// A relative Parsers_File is resolved against the directory of the file that
	// named it: the ledger must name a path a human can open.
	var parsersRow *observability.Source
	for i := range out.Data.Sources {
		s := &out.Data.Sources[i]
		if strings.HasSuffix(s.Path, "parsers.conf") {
			parsersRow = s
		}
	}
	if parsersRow == nil {
		t.Fatalf("sources = %+v, want a parsers.conf row", out.Data.Sources)
	}
	if parsersRow.Path != "etc/fluent-bit/parsers.conf" {
		t.Fatalf("parsers path = %q, want it resolved against the config directory", parsersRow.Path)
	}

	byID := map[string]observability.Input{}
	for _, in := range out.Data.Inputs {
		byID[in.ID] = in
	}
	first, ok := byID["fluent-bit:system:input:systemd"]
	if !ok {
		t.Fatalf("inputs = %+v", out.Data.Inputs)
	}
	want := "service.*,unit:sshd.service,unit:caddy.service,systemd_filter:SyslogIdentifier=sudo"
	if got := strings.Join(first.Tags, ","); got != want {
		t.Fatalf("tags = %q, want %q", got, want)
	}
	// `UNIT=` is the deprecated spelling the daemon still accepts, and it names
	// the same fact.
	var second *observability.Input
	for i := range out.Data.Inputs {
		if in := &out.Data.Inputs[i]; in.ID == "fluent-bit:system:input:systemd#2" {
			second = in
		}
	}
	if second == nil || strings.Join(second.Tags, ",") != "other.*,unit:rsyslog.service" {
		t.Fatalf("second systemd input = %+v", second)
	}
}
