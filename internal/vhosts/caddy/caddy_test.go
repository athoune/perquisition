package caddy

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
)

const (
	autosavePath  = "/var/lib/caddy/.config/caddy/autosave.json"
	rootAutosave  = "/root/.config/caddy/autosave.json"
	caddyfilePath = "/etc/caddy/Caddyfile"
)

// budget is keywords.yaml's vhosts block, inlined so a parser test does not
// depend on the embedded values.
func budget() vhosts.Budget {
	return vhosts.Budget{
		MaxConfigFiles:  16,
		MaxConfigBytes:  65536,
		MaxIncludeDepth: 8,
		MaxDeclarations: 512,
		MaxGlobMatches:  64,
	}
}

// gap is one issue, read the way a test asserts on it: the sentence an operator
// would see. The live model carries no code per gap — the collector derives one
// from the outcome counts.
type gap struct {
	Outcome string
	Message string
}

// answer is what a test asserts on: the data the collector would publish for
// this engine, assembled the way the collector assembles it (the server row,
// the foreign key, root-relative paths), plus the issues and the budget flag.
type answer struct {
	Data   vhosts.Data
	Gaps   []gap
	Budget bool
}

// derefInt reads an optional port for the tests that assert one: -1 for null.
func derefInt(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// parse runs the parser over a fixture tree, Discover then Parse, as the
// collector does.
func parse(t *testing.T, files map[string]string) answer {
	t.Helper()
	dir := enginetest.Tree(t, files)
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	env := vhosts.NewEnv(ctx.Root, ctx.Config.Vhosts, budget())

	a := answer{}
	a.Data.Servers = []vhosts.Server{}
	a.Data.VirtualHosts = []vhosts.VirtualHost{}
	a.Data.Providers = []vhosts.Provider{}

	for _, inst := range (&parser{}).Discover(env) {
		scope := env.Scope(inst)
		if err := (&parser{}).Parse(scope, inst); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		inst.Outcome = scope.FinalOutcome()
		a.Budget = a.Budget || scope.BudgetHit() || inst.Budget

		id := inst.Engine + ":" + inst.Name
		paths := make([]string, 0, len(inst.ConfigPaths))
		for _, p := range inst.ConfigPaths {
			paths = append(paths, vhosts.RelativePath(p))
		}
		sort.Strings(paths)
		a.Data.Servers = append(a.Data.Servers, vhosts.Server{
			ID:           id,
			Engine:       inst.Engine,
			Instance:     inst.Name,
			ConfigPaths:  paths,
			Outcome:      inst.Outcome,
			Declarations: len(inst.Declarations),
		})
		for i := range inst.Declarations {
			inst.Declarations[i].Server = id
			a.Data.VirtualHosts = append(a.Data.VirtualHosts, inst.Declarations[i])
		}
		for _, is := range inst.Issues {
			a.Gaps = append(a.Gaps, gap{Outcome: is.Outcome, Message: is.Detail})
		}
	}
	a.Data.Sources = env.Sources()
	return a
}

func source(t *testing.T, a answer, path string) vhosts.Source {
	t.Helper()
	for _, s := range a.Data.Sources {
		if s.Path == path {
			return s
		}
	}
	t.Fatalf("no source row for %q; rows: %+v", path, a.Data.Sources)
	return vhosts.Source{}
}

func TestAutosaveAnswersWithEnabledTrue(t *testing.T) {
	a := parse(t, map[string]string{
		autosavePath: `{
  "apps": {
    "http": {
      "servers": {
        "srv0": {
          "listen": [":443"],
          "tls_connection_policies": [{}],
          "routes": [
            {"match": [{"host": ["app.example.com"]}],
             "handle": [{"handler": "reverse_proxy",
                         "upstreams": [{"dial": "127.0.0.1:3000"}]}]}
          ]
        }
      }
    },
    "tls": {"certificates": {"load_files": [
      {"certificate": "/etc/ssl/app.pem", "key": "/etc/ssl/app.key"}]}}
  }
}`,
	})

	if len(a.Gaps) != 0 {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
	if len(a.Data.Servers) != 1 {
		t.Fatalf("servers = %d, want 1", len(a.Data.Servers))
	}
	srv := a.Data.Servers[0]
	if srv.ID != "caddy:system" || srv.Engine != "caddy" || srv.Instance != "system" {
		t.Errorf("server identity = %+v", srv)
	}
	if srv.Outcome != vhosts.OutcomeRead {
		t.Errorf("outcome = %q", srv.Outcome)
	}
	if srv.Declarations != 1 {
		t.Errorf("declarations = %d, want 1", srv.Declarations)
	}
	if len(srv.ConfigPaths) != 1 || srv.ConfigPaths[0] != "var/lib/caddy/.config/caddy/autosave.json" {
		t.Errorf("config_paths = %v", srv.ConfigPaths)
	}
	if srv.Layout != nil {
		t.Errorf("layout = %v, want null for caddy", *srv.Layout)
	}

	if len(a.Data.VirtualHosts) != 1 {
		t.Fatalf("virtual_hosts = %d, want 1", len(a.Data.VirtualHosts))
	}
	v := a.Data.VirtualHosts[0]
	if v.Server != "caddy:system" || v.Kind != vhosts.KindServer || v.Layer != vhosts.LayerHTTP {
		t.Errorf("row = %+v", v)
	}
	if v.Enabled == nil || !*v.Enabled {
		t.Errorf("enabled = %v, want true from the autosaved configuration", v.Enabled)
	}
	if len(v.Names) != 1 || v.Names[0].Value != "app.example.com" || v.Names[0].Kind != vhosts.NameExact {
		t.Errorf("names = %+v", v.Names)
	}
	if len(v.Listen) != 1 {
		t.Fatalf("listen = %+v", v.Listen)
	}
	l := v.Listen[0]
	if l.Address != "*" || derefInt(l.Port) != 443 || l.Proto != "tcp" || !l.TLS || !l.Default {
		t.Errorf("listen = %+v", l)
	}
	if l.Raw != ":443" {
		t.Errorf("raw = %q", l.Raw)
	}
	if v.TLS == nil || v.TLS.Mode != vhosts.TLSModeTermination {
		t.Errorf("tls = %+v", v.TLS)
	}
	if v.TLS.Certificate == nil || *v.TLS.Certificate != "/etc/ssl/app.pem" {
		t.Errorf("tls.certificate = %v", v.TLS.Certificate)
	}
	if v.TLS != nil && v.TLS.KeyPresent != nil && *v.TLS.KeyPresent {
		t.Error("key_present = true, but /etc/ssl/app.key is not in the tree")
	}
	if v.TLS.ManagedBy != nil {
		t.Errorf("managed_by = %v, want null for a hand-loaded certificate", v.TLS.ManagedBy)
	}
	if len(v.Backends) != 1 || v.Backends[0].Target != "127.0.0.1:3000" ||
		v.Backends[0].TargetKind != vhosts.TargetStatic {
		t.Errorf("backends = %+v", v.Backends)
	}
	if v.Backends[0].Credentials {
		t.Error("credentials = true on a target with none")
	}

	// The ladder's second candidate keeps a row. Here it does not exist, so the
	// fact is `absent` — stronger than "not looked at", and the reason every
	// candidate is stat'ed in Discover rather than when the ladder gives up.
	second := source(t, a, "root/.config/caddy/autosave.json")
	if second.Outcome != vhosts.OutcomeAbsent {
		t.Errorf("second autosave = %q, want absent", second.Outcome)
	}
	if s := source(t, a, "etc/caddy/Caddyfile"); s.Outcome != vhosts.OutcomeAbsent {
		t.Errorf("Caddyfile = %q, want absent", s.Outcome)
	}
}

func TestAutosaveDynamicUpstreamAndNoTLS(t *testing.T) {
	a := parse(t, map[string]string{
		autosavePath: `{"apps":{"http":{"servers":{"srv0":{
  "listen":[":80"],
  "routes":[{"handle":[{"handler":"reverse_proxy"}]}]
}}}}}`,
	})
	if len(a.Data.VirtualHosts) != 1 {
		t.Fatalf("virtual_hosts = %d", len(a.Data.VirtualHosts))
	}
	v := a.Data.VirtualHosts[0]
	if v.TLS != nil {
		t.Errorf("tls = %+v, want null on a server with no connection policy", v.TLS)
	}
	if len(v.Listen) != 1 || v.Listen[0].TLS {
		t.Errorf("listen = %+v, want TLS false from the absence of a policy", v.Listen)
	}
	if len(v.Names) != 0 {
		t.Errorf("names = %+v, want [] for a catch-all route", v.Names)
	}
	if len(v.Backends) != 1 || v.Backends[0].TargetKind != vhosts.TargetDynamic {
		t.Errorf("backends = %+v, want one dynamic destination", v.Backends)
	}
}

func TestCaddyfileSiteBlock(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `app.example.com, www.example.com {
	@api path /api/*
	handle @api {
		reverse_proxy 127.0.0.1:3000
	}
	handle {
		root * /srv/www
		file_server
	}
	tls internal {
		protocols tls1.2 tls1.3
	}
}

:8080 {
	respond "plain"
}
`,
	})

	if len(a.Gaps) != 0 {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
	if len(a.Data.VirtualHosts) != 2 {
		t.Fatalf("virtual_hosts = %d, want 2", len(a.Data.VirtualHosts))
	}

	site := a.Data.VirtualHosts[0]
	if site.Kind != vhosts.KindSite || site.Order != 0 {
		t.Errorf("row = %+v", site)
	}
	if len(site.Names) != 2 || site.Names[0].Value != "app.example.com" ||
		site.Names[1].Value != "www.example.com" {
		t.Errorf("names = %+v", site.Names)
	}
	if site.Enabled != nil {
		t.Errorf("enabled = %v, want null: the Caddyfile is a declaration, not a load", *site.Enabled)
	}
	if site.Origin.Path != caddyfilePath || site.Origin.Line != 1 {
		t.Errorf("origin = %+v", site.Origin)
	}
	if len(site.Listen) != 1 || derefInt(site.Listen[0].Port) != 443 || !site.Listen[0].TLS ||
		site.Listen[0].Raw != "app.example.com" {
		t.Errorf("listen = %+v", site.Listen)
	}
	if site.TLS == nil || site.TLS.Mode != vhosts.TLSModeTermination {
		t.Errorf("tls.mode = %v", site.TLS.Mode)
	}
	if site.TLS.ManagedBy == nil || *site.TLS.ManagedBy != vhosts.ManagedInternal {
		t.Errorf("tls.managed_by = %v, want internal", site.TLS.ManagedBy)
	}
	if site.TLS.MinVersion == nil || *site.TLS.MinVersion != "TLSv1.2" {
		t.Errorf("tls.min_version = %v", site.TLS.MinVersion)
	}
	if len(site.Backends) != 1 {
		t.Fatalf("backends = %+v", site.Backends)
	}
	b := site.Backends[0]
	if b.Target != "127.0.0.1:3000" || b.TargetKind != vhosts.TargetStatic {
		t.Errorf("backend = %+v", b)
	}
	if len(b.Conditions) != 1 || b.Conditions[0] != "@api" {
		t.Errorf("backend conditions = %v, want the handle block's matcher", b.Conditions)
	}
	if site.Root == nil || *site.Root != "/srv/www" {
		t.Errorf("root = %v", site.Root)
	}
	var sawMatcher bool
	for _, r := range site.Rules {
		if r.Kind == "matcher" && r.Name != nil && *r.Name == "@api" && r.Verbatim == "@api path /api/*" {
			sawMatcher = true
		}
	}
	if !sawMatcher {
		t.Errorf("rules = %+v, want the @api definition published once", site.Rules)
	}

	plain := a.Data.VirtualHosts[1]
	if len(plain.Names) != 0 {
		t.Errorf("names = %+v, want [] for a bare port", plain.Names)
	}
	if len(plain.Listen) != 1 || derefInt(plain.Listen[0].Port) != 8080 || plain.Listen[0].TLS {
		t.Errorf("listen = %+v", plain.Listen)
	}
	if plain.TLS != nil {
		t.Errorf("tls = %+v, want null on a plain HTTP site", plain.TLS)
	}
	if plain.TLS != nil && plain.TLS.ManagedBy != nil {
		t.Errorf("managed_by = %v, want null where nothing terminates TLS", plain.TLS.ManagedBy)
	}
	if plain.Root != nil || len(plain.Backends) != 0 {
		t.Errorf("plain site = %+v, want no root and no destination", plain)
	}
}

func TestCaddyfileImportsSnippet(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `(proxy) {
	reverse_proxy 10.0.0.5:8080
}

app.example.com {
	import proxy
}
`,
	})
	if len(a.Gaps) != 0 {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
	if len(a.Data.VirtualHosts) != 1 {
		t.Fatalf("virtual_hosts = %d", len(a.Data.VirtualHosts))
	}
	v := a.Data.VirtualHosts[0]
	if len(v.Backends) != 1 || v.Backends[0].Target != "10.0.0.5:8080" {
		t.Errorf("backends = %+v", v.Backends)
	}
	if v.Backends[0].TargetKind != vhosts.TargetStatic {
		t.Errorf("target_kind = %q", v.Backends[0].TargetKind)
	}
}

func TestCaddyfileImportOfFile(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `import snippets/*.caddy
`,
		"/etc/caddy/snippets/app.caddy": `app.example.com {
	reverse_proxy 127.0.0.1:3000
}
`,
	})
	if len(a.Gaps) != 0 {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
	if len(a.Data.VirtualHosts) != 1 {
		t.Fatalf("virtual_hosts = %d, want 1 from the imported file", len(a.Data.VirtualHosts))
	}
	v := a.Data.VirtualHosts[0]
	if v.Origin.Path != "/etc/caddy/snippets/app.caddy" {
		t.Errorf("origin = %+v, want the imported file", v.Origin)
	}
	if len(a.Data.Servers) != 1 || len(a.Data.Servers[0].ConfigPaths) != 2 {
		t.Errorf("config_paths = %+v, want both files", a.Data.Servers)
	}
}

func TestImportCycleIsAGap(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `(loop) {
	import loop
}

app.example.com {
	import loop
}
`,
	})
	if len(a.Gaps) != 1 {
		t.Fatalf("gaps = %+v, want the cycle named", a.Gaps)
	}
	if !strings.Contains(a.Gaps[0].Message, "cycle") {
		t.Errorf("gap = %q", a.Gaps[0].Message)
	}
}

func TestImportWithArgumentsIsRefused(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `(proxy) {
	reverse_proxy {args[0]}
}

app.example.com {
	import proxy 127.0.0.1:3000
}
`,
	})
	if len(a.Gaps) != 1 {
		t.Fatalf("gaps = %+v, want the template expansion refused", a.Gaps)
	}
	if !strings.Contains(a.Gaps[0].Message, "template expansion") {
		t.Errorf("gap = %q", a.Gaps[0].Message)
	}
}

func TestTruncatedFileIsAGapThatNamesTheBudget(t *testing.T) {
	big := "app.example.com {\n" + strings.Repeat("\tencode gzip\n", 6000) + "}\n"
	a := parse(t, map[string]string{caddyfilePath: big})

	if len(a.Gaps) != 1 {
		t.Fatalf("gaps = %+v, want one", a.Gaps)
	}
	if !strings.Contains(a.Gaps[0].Message, "our budget") || !strings.Contains(a.Gaps[0].Message, "max_config_bytes") {
		t.Errorf("gap = %q, want the cap named as ours, not the host blamed", a.Gaps[0].Message)
	}
	src := source(t, a, "etc/caddy/Caddyfile")
	if src.Outcome != vhosts.OutcomeUnparsable {
		t.Errorf("outcome = %q, want unparsable", src.Outcome)
	}
	if !a.Budget {
		t.Error("the budget flag was not raised: the cut is ours to report")
	}
	// What could be read is still published — a Caddyfile prefix is a usable
	// document — and the instance says the rest is missing.
	if len(a.Data.Servers) != 1 || a.Data.Servers[0].Outcome != vhosts.OutcomeUnparsable {
		t.Errorf("servers = %+v, want one instance marked unparsable", a.Data.Servers)
	}
}

func TestMissingEverythingIsNotAGap(t *testing.T) {
	a := parse(t, map[string]string{})
	if len(a.Gaps) != 0 {
		t.Fatalf("gaps = %+v, want none: a host without caddy is an answer", a.Gaps)
	}
	if len(a.Data.Servers) != 0 || len(a.Data.VirtualHosts) != 0 {
		t.Errorf("servers = %+v, want none", a.Data.Servers)
	}
	if len(a.Data.Sources) != 3 {
		t.Fatalf("sources = %d, want one per ladder path", len(a.Data.Sources))
	}
	for _, s := range a.Data.Sources {
		if s.Outcome != vhosts.OutcomeAbsent {
			t.Errorf("source %v = %q, want absent", s.Path, s.Outcome)
		}
	}
}

func TestManualCertificateAndKeyStat(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `app.example.com {
	tls /etc/ssl/app.pem /etc/ssl/app.key
	reverse_proxy 127.0.0.1:3000
}
`,
		"/etc/ssl/app.key": "PRIVATE KEY",
	})
	if len(a.Gaps) != 0 {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
	v := a.Data.VirtualHosts[0]
	if v.TLS.Certificate == nil || *v.TLS.Certificate != "/etc/ssl/app.pem" {
		t.Errorf("certificate = %v", v.TLS.Certificate)
	}
	if v.TLS.KeyPresent == nil || !*v.TLS.KeyPresent {
		t.Error("key_present = false, but the key is in the tree")
	}
	if v.TLS.ManagedBy != nil {
		t.Errorf("managed_by = %v, want null: nobody renews a hand-loaded certificate", v.TLS.ManagedBy)
	}
}

func TestNothingOfTheKeyEverLeavesTheTree(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `app.example.com {
	tls /etc/ssl/app.pem /etc/ssl/app.key
}
`,
		"/etc/ssl/app.key": "SUPER-SECRET-KEY-MATERIAL",
	})
	blob, err := json.Marshal(a.Data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "SUPER-SECRET") {
		t.Fatal("the key's content was published; SPECS.md §6.22 allows the path, never the byte")
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	files := map[string]string{
		caddyfilePath: `a.example.com {
	reverse_proxy 127.0.0.1:3000
	reverse_proxy 127.0.0.1:3001
}

b.example.com {
	root * /srv/b
}
`,
	}
	first, err := json.Marshal(parse(t, files).Data)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(parse(t, files).Data)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("two runs disagree:\n%s\n%s", first, second)
	}
}

func TestCredentialsAreRedactedEverywhere(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `app.example.com {
	reverse_proxy http://deploy:hunter2@backend.internal:8080
}

socket.example.com {
	reverse_proxy unix//run/app.sock?token=hunter2
}
`,
	})
	if len(a.Gaps) != 0 {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
	blob, err := json.Marshal(a.Data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "hunter2") {
		t.Fatalf("a credential was published: %s", blob)
	}
	http := a.Data.VirtualHosts[0].Backends[0]
	if !http.Credentials {
		t.Error("credentials = false, but the target carried a user:pass")
	}
	if http.Target != "http://backend.internal:8080" {
		t.Errorf("target = %q, want the credential removed", http.Target)
	}
	if http.Verbatim != "reverse_proxy http://backend.internal:8080" {
		t.Errorf("verbatim = %q, want the credential removed", http.Verbatim)
	}
	socket := a.Data.VirtualHosts[1].Backends[0]
	if socket.Target != "unix//run/app.sock" {
		t.Errorf("target = %q, want the query string removed", socket.Target)
	}
}

func TestAutosaveRedactsACredentialInTheDial(t *testing.T) {
	a := parse(t, map[string]string{
		autosavePath: `{"apps":{"http":{"servers":{"srv0":{
  "listen":[":80"],
  "routes":[{"handle":[{"handler":"reverse_proxy",
    "upstreams":[{"dial":"user:hunter2@127.0.0.1:3000"}]}]}]
}}}}}`,
	})
	blob, err := json.Marshal(a.Data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "hunter2") {
		t.Fatalf("a credential was published: %s", blob)
	}
	b := a.Data.VirtualHosts[0].Backends[0]
	if b.Target != "127.0.0.1:3000" || !b.Credentials {
		t.Errorf("backend = %+v", b)
	}
}

func TestGlobalAutoHTTPSOffLeavesManagedByNull(t *testing.T) {
	a := parse(t, map[string]string{
		caddyfilePath: `{
	auto_https off
}

app.example.com {
	tls /etc/ssl/app.pem /etc/ssl/app.key
	reverse_proxy 127.0.0.1:3000
}
`,
	})
	if v := a.Data.VirtualHosts[0]; v.TLS.ManagedBy != nil {
		t.Errorf("managed_by = %q, want null with auto_https off", *v.TLS.ManagedBy)
	}
}

// The shape caddy actually saves for `example.com { reverse_proxy ... }`: a
// route with the host matcher whose only handler is a subroute. One
// declaration, so one row — not a named row and an anonymous one carrying the
// destination (which is what the first audit of a real host published).
func TestSubrouteIsOneDeclaration(t *testing.T) {
	a := parse(t, map[string]string{
		autosavePath: `{"apps":{"http":{"servers":{"srv0":{
  "listen":[":443"],
  "routes":[{"match":[{"host":["app.example.com"]}],
    "handle":[{"handler":"subroute","routes":[
      {"handle":[{"handler":"encode","encodings":{"gzip":{}}}]},
      {"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:3000"}]}]}
    ]}],
    "terminal":true}]
}}}}}`,
	})
	if len(a.Data.VirtualHosts) != 1 {
		t.Fatalf("virtual_hosts = %d, want 1: a subroute is the rest of the declaration, not a second one",
			len(a.Data.VirtualHosts))
	}
	v := a.Data.VirtualHosts[0]
	if len(v.Names) != 1 || v.Names[0].Value != "app.example.com" {
		t.Errorf("names = %+v", v.Names)
	}
	if len(v.Backends) != 1 || v.Backends[0].Target != "127.0.0.1:3000" {
		t.Errorf("backends = %+v, want the destination on the declaration's own row", v.Backends)
	}
	if a.Data.Servers[0].Declarations != 1 {
		t.Errorf("declarations = %d", a.Data.Servers[0].Declarations)
	}
}

// Caddy writes no tls_connection_policies when automatic HTTPS will add one at
// provision time (httpcaddyfile/httptype.go), so their absence is not evidence
// of plain HTTP. The first real audit read this backwards.
func TestAutoHTTPSWithoutAConnectionPolicy(t *testing.T) {
	a := parse(t, map[string]string{
		autosavePath: `{"apps":{"http":{"servers":{"srv0":{
  "listen":[":443"],
  "routes":[{"match":[{"host":["app.example.com"]}],
    "handle":[{"handler":"static_response","body":"hi"}]}]
}}}}}`,
	})
	v := a.Data.VirtualHosts[0]
	if len(v.Listen) != 1 || !v.Listen[0].TLS {
		t.Fatalf("listen = %+v, want TLS true: a named host on 443 gets automatic HTTPS", v.Listen)
	}
	if v.TLS == nil || v.TLS.Mode != vhosts.TLSModeTermination {
		t.Errorf("tls = %+v", v.TLS)
	}
	if v.TLS.ManagedBy == nil || *v.TLS.ManagedBy != vhosts.ManagedACME {
		t.Errorf("managed_by = %v, want acme", v.TLS.ManagedBy)
	}

	// The HTTP server of the same configuration stays plain.
	plain := parse(t, map[string]string{
		autosavePath: `{"apps":{"http":{"http_port":8080,"servers":{"srv1":{
  "listen":[":8080"],
  "routes":[{"match":[{"host":["app.example.com"]}],
    "handle":[{"handler":"static_response","body":"hi"}]}]
}}}}}`,
	})
	if l := plain.Data.VirtualHosts[0].Listen[0]; l.TLS {
		t.Errorf("listen = %+v, want TLS false on the http port", l)
	}
}

// With one hand-loaded certificate and several TLS names, which name it serves
// is not in the file: the certificate field stays null and the paths are named
// in a note, because a filled field would be a wrong positive.
func TestCertificateAttributionIsUnambiguousOrAbsent(t *testing.T) {
	a := parse(t, map[string]string{
		autosavePath: `{"apps":{
  "http":{"servers":{"srv0":{"listen":[":443"],"routes":[
    {"match":[{"host":["a.example.com"]}],"handle":[{"handler":"static_response"}]},
    {"match":[{"host":["b.example.com"]}],"handle":[{"handler":"static_response"}]}]}}},
  "tls":{"certificates":{"load_files":[{"certificate":"/etc/ssl/c.pem","key":"/etc/ssl/c.key"}]}}}}`,
		"/etc/ssl/c.key": "KEY",
	})
	if len(a.Data.VirtualHosts) != 2 {
		t.Fatalf("virtual_hosts = %d", len(a.Data.VirtualHosts))
	}
	for _, v := range a.Data.VirtualHosts {
		if v.TLS.Certificate != nil {
			t.Errorf("%v: certificate = %q, want null: two names, one loaded certificate", v.Names, *v.TLS.Certificate)
		}
	}
	// The note is attached to the source row of the file it is about, which is
	// where the live model publishes a sentence that is not a gap.
	var noted bool
	for _, s := range a.Data.Sources {
		if strings.Contains(s.Detail, "certificate(s) from files") && strings.Contains(s.Detail, "etc/ssl/c.pem") {
			noted = true
		}
	}
	if !noted {
		t.Errorf("sources = %+v, want the loaded certificate named", a.Data.Sources)
	}
}
