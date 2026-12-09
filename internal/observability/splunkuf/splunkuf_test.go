package splunkuf

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/observability"
)

// runEngine parses a fixture tree through the real ladder in keywords.yaml.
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

const inputsConf = `# operator-written, system/local
[monitor:///var/log/auth.log]
disabled = 0
index = os
sourcetype = syslog

[monitor:///var/log/nginx/*.log]
blacklist = \.gz$
index = web

[monitor:///var/log/legacy.log]
disabled = 1

[fschange:/etc/ssh]
disabled = 1

[splunktcp://:9997]
`

const outputsConf = `[tcpout]
defaultGroup = primary

[tcpout:primary]
server = idx1.example.com:9997, idx2.example.com:9997
useSSL = true
sslPassword = $7$encrypted-blob

[tcpout:backup]
server = idx3.example.com:9997
disabled = 1
`

func TestParseForwarder(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/opt/splunkforwarder/etc/system/local/inputs.conf":  inputsConf,
		"/opt/splunkforwarder/etc/system/local/outputs.conf": outputsConf,
		"/var/log/auth.log":    "a",
		"/var/log/nginx/a.log": "n",
	})
	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v", out.Data.Agents)
	}
	agent := out.Data.Agents[0]
	if agent.Outcome != observability.OutcomeRead {
		t.Fatalf("outcome = %q (%+v)", agent.Outcome, out.Data.Sources)
	}
	if agent.ManagedBy != observability.ManagedFleet {
		t.Fatalf("managed_by = %q: a forwarder reading etc/apps is deployment-managed", agent.ManagedBy)
	}
	if agent.InForce != nil {
		t.Fatal("in_force must be null: activation is the unit's arguments")
	}
	// 3 monitors + fschange + splunktcp; 2 tcpout groups.
	if agent.Counts != (observability.Counts{Inputs: 5, Outputs: 2}) {
		t.Fatalf("counts = %+v", agent.Counts)
	}

	byID := map[string]observability.Input{}
	for _, in := range out.Data.Inputs {
		byID[in.ID] = in
	}
	literal := byID["splunk-uf:system:input:monitor-auth.log"]
	if literal.Kind != observability.InputFile || literal.Exists == nil || !*literal.Exists {
		t.Fatalf("auth.log = %+v, want an existing literal path", literal)
	}
	if literal.Enabled == nil || !*literal.Enabled {
		t.Fatalf("enabled = %v, want true from disabled = 0", literal.Enabled)
	}
	if got := strings.Join(literal.Tags, ","); got != "index:os,sourcetype:syslog" {
		t.Fatalf("tags = %q", got)
	}

	// The id of a monitor is its base name, slugged; the path is the fact, so
	// the lookup goes through it rather than through a guessed id.
	var glob observability.Input
	for _, in := range out.Data.Inputs {
		if in.Path != nil && *in.Path == "/var/log/nginx/*.log" {
			glob = in
		}
	}
	if glob.ID == "" {
		t.Fatalf("inputs = %+v, want the nginx glob", out.Data.Inputs)
	}
	if glob.Kind != observability.InputGlob || glob.Matches == nil || *glob.Matches.Count != 1 {
		t.Fatalf("glob = %+v, want the pattern expanded", glob)
	}
	if glob.Enabled != nil {
		t.Fatalf("enabled = %v, want null: the stanza does not say", glob.Enabled)
	}
	if got := strings.Join(glob.Tags, ","); !strings.Contains(got, "blacklist:") {
		t.Fatalf("tags = %q, want the blacklist published", got)
	}

	// A disabled monitor is a declaration, not noise: published with the
	// tri-state, and it still names the path its owner meant to ship.
	disabled := byID["splunk-uf:system:input:monitor-legacy.log"]
	if disabled.Enabled == nil || *disabled.Enabled {
		t.Fatalf("disabled monitor = %+v, want enabled:false", disabled)
	}
	if disabled.Path == nil || *disabled.Path != "/var/log/legacy.log" {
		t.Fatalf("disabled monitor path = %v", disabled.Path)
	}

	// fschange watches a directory: no kind models it, and calling it a file
	// would be false.
	if in := byID["splunk-uf:system:input:fschange"]; in.Kind != observability.InputUnknown {
		t.Fatalf("fschange = %+v, want unknown", in)
	}
	// The receiving socket's port comes from the stanza's own name.
	sock := byID["splunk-uf:system:input:splunktcp"]
	if sock.Kind != observability.InputSocket || sock.Socket == nil || sock.Socket.Port == nil || *sock.Socket.Port != 9997 {
		t.Fatalf("socket = %+v, want :9997", sock)
	}
}

func TestOutputsAndRoutes(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/opt/splunkforwarder/etc/system/local/inputs.conf":  inputsConf,
		"/opt/splunkforwarder/etc/system/local/outputs.conf": outputsConf,
	})
	byID := map[string]observability.Output{}
	for _, o := range out.Data.Outputs {
		byID[o.ID] = o
	}
	primary, ok := byID["splunk-uf:system:output:primary"]
	if !ok {
		t.Fatalf("outputs = %+v, want the primary group", out.Data.Outputs)
	}
	if primary.Kind != observability.OutputNetwork || primary.Target != nil {
		t.Fatalf("primary = %+v, want a network sink with no published address", primary)
	}
	if primary.TargetScope != observability.ScopeOffHost {
		t.Fatalf("target_scope = %q", primary.TargetScope)
	}
	if primary.TLS == nil || !*primary.TLS {
		t.Fatalf("tls = %v, want true from useSSL", primary.TLS)
	}
	if primary.Auth.Kind != observability.RefLiteral || primary.Auth.Present == nil || !*primary.Auth.Present {
		t.Fatalf("auth = %+v, want the literal form", primary.Auth)
	}
	// The disabled group is published with its tri-state.
	backup := byID["splunk-uf:system:output:backup"]
	if backup.Enabled == nil || *backup.Enabled {
		t.Fatalf("backup = %+v, want enabled:false", backup)
	}

	// Splunk routes everything to every enabled output.
	for _, in := range out.Data.Inputs {
		if len(in.Route) != 1 {
			t.Fatalf("%s routes = %+v", in.ID, in.Route)
		}
		r := in.Route[0]
		if r.Outcome != observability.RouteResolved {
			t.Fatalf("%s outcome = %q, want resolved", in.ID, r.Outcome)
		}
		// Only the enabled group receives.
		if len(r.To) != 1 || r.To[0] != "splunk-uf:system:output:primary" {
			t.Fatalf("%s to = %+v, want the enabled group only", in.ID, r.To)
		}
	}

	// No indexer address, and no encryption blob, in the payload.
	raw, err := json.Marshal(out.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"idx1.example.com", "idx2.example.com", "$7$encrypted-blob"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("payload contains %q", forbidden)
		}
	}
}

func TestInputWithoutOutputIsDropped(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/opt/splunkforwarder/etc/system/local/inputs.conf": inputsConf,
	})
	for _, in := range out.Data.Inputs {
		if got := in.Route[0].Outcome; got != observability.RouteDropped {
			t.Fatalf("%s outcome = %q, want dropped: nothing forwards it", in.ID, got)
		}
	}
}

func TestAppDeclarationIsPublishedWithItsTriState(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/opt/splunkforwarder/etc/system/local/outputs.conf": outputsConf,
		"/opt/splunkforwarder/etc/apps/myapp/default/inputs.conf": `
[monitor:///var/log/shipped.log]
disabled = 1
`,
		"/opt/splunkforwarder/etc/apps/myapp/local/inputs.conf": `
[monitor:///var/log/pushed.log]
disabled = 0
`,
	})
	var shipped, pushed *observability.Input
	for i := range out.Data.Inputs {
		in := &out.Data.Inputs[i]
		if in.Path == nil {
			continue
		}
		switch *in.Path {
		case "/var/log/shipped.log":
			shipped = in
		case "/var/log/pushed.log":
			pushed = in
		}
	}
	if shipped == nil || pushed == nil {
		t.Fatalf("inputs = %+v, want both app tiers read", out.Data.Inputs)
	}
	if shipped.Enabled == nil || *shipped.Enabled {
		t.Fatalf("default tier = %+v, want enabled:false (the app ships it disabled)", shipped)
	}
	if pushed.Enabled == nil || !*pushed.Enabled {
		t.Fatalf("local tier = %+v, want enabled:true", pushed)
	}
}

func TestRelativeMonitorIsNotResolved(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/opt/splunkforwarder/etc/system/local/inputs.conf": `
[monitor://relative/path.log]
`,
	})
	in := out.Data.Inputs[0]
	if in.Path == nil || *in.Path != "relative/path.log" {
		t.Fatalf("path = %v, want the declaration verbatim", in.Path)
	}
	if in.Exists != nil {
		t.Fatalf("exists = %v, want null: the base is $SPLUNK_HOME, which is not ours", in.Exists)
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct{ name, config string }{
		{"line before a stanza", "index = os\n"},
		{"unclosed header", "[monitor:///var/log/a.log\n"},
		{"empty stanza", "[]\n"},
		{"line without equals", "[monitor:///var/log/a]\nindex os\n"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			out := runEngine(t, map[string]string{
				"/opt/splunkforwarder/etc/system/local/inputs.conf": c.config,
			})
			if out.Unparsable == 0 {
				t.Fatalf("outcome = %+v, want unparsable", out)
			}
			if len(out.Data.Inputs)+len(out.Data.Outputs) != 0 {
				t.Fatalf("rows = %+v, want none from an unparsable file", out.Data)
			}
		})
	}
}

func TestContinuationIsOneValue(t *testing.T) {
	out := runEngine(t, map[string]string{
		"/opt/splunkforwarder/etc/system/local/outputs.conf": `
[tcpout:primary]
server = a:9997, \
         b:9997
`,
	})
	if len(out.Data.Outputs) != 1 {
		t.Fatalf("outputs = %+v", out.Data.Outputs)
	}
	if out.Unparsable != 0 {
		t.Fatalf("unparsable = %d; a trailing backslash continues the value", out.Unparsable)
	}
}
