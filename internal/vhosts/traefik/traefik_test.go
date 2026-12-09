package traefik

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
)

// The fixture root of SPECS.md §11: a static file that declares the file
// provider *and* etcd, a dynamic file whose declarations produce a wrong answer
// if they are dropped, and a certificate target that carries a password.
const staticYAML = `entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"
    http:
      tls:
        certResolver: le
  tcp:
    address: ":5432"

providers:
  file:
    directory: /etc/traefik/conf
    watch: true
  etcd:
    endpoints:
      - "127.0.0.1:2379"
`

const dynamicYAML = `http:
  routers:
    app:
      rule: 'Host("app.example.com") && PathPrefix("/api")'
      entryPoints: [websecure]
      service: app
      middlewares: [auth, strip]
      priority: 10
      tls:
        certResolver: le
    wild:
      rule: 'Host("*.example.com") || HostRegexp("^www\d+\.example\.com$")'
      service: app
    creds:
      rule: 'Host("creds.example.com")'
      entryPoints: [web]
      service: internal
    catchall:
      entryPoints: [web]
  services:
    app:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:3000"
    internal:
      loadBalancer:
        servers:
          - url: "http://alice:s3cret-token@10.0.0.5:8080/"

tcp:
  routers:
    db:
      rule: 'HostSNI("db.example.com")'
      entryPoints: [tcp]
      service: db
  services:
    db:
      loadBalancer:
        servers:
          - address: "10.0.0.7:5432"

tls:
  options:
    default:
      minVersion: VersionTLS12
  certificates:
    - certFile: /etc/traefik/certs/app.pem
      keyFile: /etc/traefik/certs/app.key
`

// collect runs the parser on a fixture tree. The parser, not the collector, is
// under test: the collector's own behaviour (deduplication, sorting, status) is
// covered in internal/collect/vhosts.
// answer is what a test asserts on: the data the collector would publish for
// this engine, assembled as the collector assembles it, plus the issues and the
// budget flag. The live model carries no per-gap code — the collector derives
// one status from the outcome counts — so a problem is asserted by its outcome
// and its sentence.
type answer struct {
	Data      vhosts.Data
	Servers   []vhosts.Server
	Hosts     []vhosts.VirtualHost
	Providers []vhosts.Provider
	Sources   []vhosts.Source
	Problems  []problem
	Budget    bool
}

type problem struct {
	Outcome string
	Message string
}

// collect runs the parser the way the collector does: Discover, then Parse, then
// the platform's assembly of the server row and the foreign key.
func collect(t *testing.T, files map[string]string) answer {
	t.Helper()
	return collectDir(t, enginetest.Tree(t, files))
}

// collectDir runs the parser on a tree the test has already prepared (a chmod,
// a symlink): the same path the collector takes.
func collectDir(t *testing.T, dir string) answer {
	t.Helper()
	ectx := enginetest.Context(t, dir, enginetest.Options{})
	cfg := mustConfig(t)

	env := vhosts.NewEnv(ectx.Root, cfg.Vhosts, budgetOf(cfg))
	a := answer{}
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
		a.Servers = append(a.Servers, vhosts.Server{
			ID:           id,
			Engine:       inst.Engine,
			Instance:     inst.Name,
			ConfigPaths:  paths,
			Outcome:      inst.Outcome,
			Declarations: len(inst.Declarations),
		})
		for i := range inst.Declarations {
			inst.Declarations[i].Server = id
			a.Hosts = append(a.Hosts, inst.Declarations[i])
		}
		for _, prov := range inst.Providers {
			prov.Server = id
			a.Providers = append(a.Providers, prov)
		}
		for _, is := range inst.Issues {
			a.Problems = append(a.Problems, problem{Outcome: is.Outcome, Message: is.Detail})
		}
	}
	a.Sources = env.Sources()
	a.Data = vhosts.Data{Servers: a.Servers, VirtualHosts: a.Hosts, Providers: a.Providers, Sources: a.Sources}
	return a
}

func budgetOf(cfg *config.Keywords) vhosts.Budget {
	return vhosts.Budget{
		MaxConfigFiles:  cfg.Vhosts.Budget.MaxConfigFiles,
		MaxConfigBytes:  cfg.Vhosts.Budget.MaxConfigBytes,
		MaxIncludeDepth: cfg.Vhosts.Budget.MaxIncludeDepth,
		MaxDeclarations: cfg.Vhosts.Budget.MaxDeclarations,
		MaxGlobMatches:  cfg.Vhosts.Budget.MaxGlobMatches,
	}
}

// fullRoot is the fixture of SPECS.md §11: a static file that declares the file
// provider *and* etcd, a dynamic file, and a certificate target that carries a
// password.
func fullRoot() map[string]string {
	return map[string]string{
		"/etc/traefik/traefik.yml":   staticYAML,
		"/etc/traefik/conf/app.yml":  dynamicYAML,
		"/etc/traefik/certs/app.pem": "-----BEGIN CERTIFICATE-----\nSENTINEL-PEM-BODY\n-----END CERTIFICATE-----\n",
		"/etc/traefik/certs/app.key": "-----BEGIN PRIVATE KEY-----\nSENTINEL-KEY-BODY\n-----END PRIVATE KEY-----\n",
	}
}

func hostNamed(t *testing.T, out answer, rule string) vhosts.VirtualHost {
	t.Helper()
	for _, h := range out.Hosts {
		for _, r := range h.Rules {
			if r.Kind == "rule" && r.Verbatim == rule {
				return h
			}
		}
	}
	t.Fatalf("no virtual host declares the rule %q (hosts: %d)", rule, len(out.Hosts))
	return vhosts.VirtualHost{}
}

func hostWithoutRule(t *testing.T, out answer) vhosts.VirtualHost {
	t.Helper()
	for _, h := range out.Hosts {
		if len(h.Rules) == 0 && h.Layer == vhosts.LayerHTTP {
			return h
		}
	}
	t.Fatal("no catch-all virtual host")
	return vhosts.VirtualHost{}
}

func sourceAt(t *testing.T, out answer, path string) vhosts.Source {
	t.Helper()
	for _, s := range out.Sources {
		if s.Path == path {
			return s
		}
	}
	t.Fatalf("no source names %q", path)
	return vhosts.Source{}
}

// hasProblem asserts that a gap with this outcome was reported. The per-gap
// codes the old model carried are gone with it: the outcome and the sentence are
// what a reader sees, and "unsupported" and "unparsable" share one outcome.
func hasProblem(out answer, code engine.Code) bool {
	want := outcomeFor(code)
	for _, p := range out.Problems {
		if p.Outcome == want {
			return true
		}
	}
	return false
}

func outcomeFor(code engine.Code) string {
	switch code {
	case engine.CodePermission:
		return vhosts.OutcomeDenied
	case engine.CodeParseFailed, engine.CodeUnsupported, engine.CodeBudget, engine.CodeIncomplete:
		return vhosts.OutcomeUnparsable
	}
	return vhosts.OutcomeFailed
}

// TestStaticAndFileProvider is the positive case: one static file, one dynamic
// directory, every layer, and the provider that cannot be read.
func TestStaticAndFileProvider(t *testing.T) {
	out := collect(t, fullRoot())

	if len(out.Servers) != 1 {
		t.Fatalf("servers = %d, want 1", len(out.Servers))
	}
	server := out.Servers[0]
	if server.ID != "traefik:system" || server.Engine != "traefik" || server.Instance != "system" {
		t.Fatalf("server = %+v, want traefik:system", server)
	}
	if server.Layout != nil {
		t.Errorf("layout = %q, want null for traefik", *server.Layout)
	}
	if server.Outcome != vhosts.OutcomeRead {
		t.Errorf("outcome = %q, want read", server.Outcome)
	}
	wantPaths := []string{"etc/traefik/conf/app.yml", "etc/traefik/traefik.yml"}
	if strings.Join(server.ConfigPaths, ",") != strings.Join(wantPaths, ",") {
		t.Errorf("config_paths = %v, want %v", server.ConfigPaths, wantPaths)
	}

	// The providers, and the fact that etcd is a gap the collector must report.
	if len(out.Providers) != 2 {
		t.Fatalf("providers = %d, want file and etcd: %+v", len(out.Providers), out.Providers)
	}
	byType := map[string]vhosts.Provider{}
	for _, p := range out.Providers {
		byType[p.Type] = p
	}
	file, ok := byType["file"]
	if !ok || !file.Observable {
		t.Fatalf("file provider = %+v, want observable", file)
	}
	if got := strings.Join(file.Endpoints, ","); got != "etc/traefik/conf" {
		t.Errorf("file endpoints = %q, want the directory root-relative", got)
	}
	etcd, ok := byType["etcd"]
	if !ok || etcd.Observable {
		t.Fatalf("etcd provider = %+v, want observable:false", etcd)
	}
	if got := strings.Join(etcd.Endpoints, ","); got != "127.0.0.1:2379" {
		t.Errorf("etcd endpoints = %q, want the configured endpoint", got)
	}
	// The provider row carries the reason; the collector turns an unobservable
	// provider into `partial` on its own (it is the only engine that publishes
	// providers), so this parser test asserts the row, not a gap.
	if !strings.Contains(etcd.Detail, "no client") {
		t.Fatalf("etcd detail = %q, want it to name the missing client", etcd.Detail)
	}
	// §6.22's rule — an unobservable provider forces `partial` — is the
	// collector's to apply now that the reason lives in the provider row: it is
	// the only engine that publishes one. The parser test asserts the row.
	// The three layers are three virtual hosts with the engine's own kind.
	app := hostNamed(t, out, `Host("app.example.com") && PathPrefix("/api")`)
	if app.Kind != "router" || app.Layer != "http" {
		t.Fatalf("app = kind %q layer %q, want router/http", app.Kind, app.Layer)
	}
	if app.Enabled == nil || !*app.Enabled {
		t.Fatal("a declaration read through the file provider is enabled")
	}
	if len(app.Names) != 1 || app.Names[0].Value != "app.example.com" || app.Names[0].Kind != vhosts.NameExact {
		t.Fatalf("app names = %+v, want one exact name", app.Names)
	}
	if app.TLS == nil || app.TLS.Mode != vhosts.TLSModeTermination {
		t.Fatalf("app tls = %+v, want termination", app.TLS)
	}
	if app.TLS.ManagedBy == nil || *app.TLS.ManagedBy != vhosts.ManagedACME {
		t.Errorf("app managed_by = %v, want acme from certResolver", app.TLS.ManagedBy)
	}
	if app.TLS.MinVersion == nil || *app.TLS.MinVersion != "VersionTLS12" {
		t.Errorf("app min_version = %v, want the declared default option", app.TLS.MinVersion)
	}
	if app.TLS.Certificate != nil || app.TLS.KeyPresent != nil {
		t.Errorf("app certificate = %v key_present = %v, want null: traefik picks by SNI",
			app.TLS.Certificate, app.TLS.KeyPresent)
	}
	if len(app.Listen) != 1 || app.Listen[0].Port == nil || *app.Listen[0].Port != 443 {
		t.Fatalf("app listen = %+v, want :443 from the entry point", app.Listen)
	}
	if app.Listen[0].Address != "*" || app.Listen[0].Proto != "tcp" || !app.Listen[0].TLS {
		t.Errorf("app listen = %+v, want *:443/tcp with tls", app.Listen[0])
	}
	if app.Listen[0].Name == nil || *app.Listen[0].Name != "websecure" {
		t.Errorf("app listen name = %v, want the entry point", app.Listen[0].Name)
	}
	if len(app.Backends) != 1 {
		t.Fatalf("app backends = %+v, want one", app.Backends)
	}
	be := app.Backends[0]
	if be.Target != "http://127.0.0.1:3000" || be.TargetKind != vhosts.TargetStatic {
		t.Errorf("app backend = %+v, want the literal server", be)
	}
	if len(be.Conditions) != 1 || be.Conditions[0] != `Host("app.example.com") && PathPrefix("/api")` {
		t.Errorf("app conditions = %v, want the rule in force", be.Conditions)
	}
	if be.Credentials {
		t.Error("a target with no userinfo must not claim credentials")
	}

	// Wildcards and regexes are two kinds, not one re-spelled string.
	wild := hostNamed(t, out, `Host("*.example.com") || HostRegexp("^www\d+\.example\.com$")`)
	if len(wild.Names) != 2 {
		t.Fatalf("wild names = %+v, want two", wild.Names)
	}
	kinds := map[string]string{}
	for _, n := range wild.Names {
		kinds[n.Value] = n.Kind
	}
	if kinds["*.example.com"] != vhosts.NameWildcardStart {
		t.Errorf("*.example.com kind = %q, want wildcard_start", kinds["*.example.com"])
	}
	if kinds[`^www\d+\.example\.com$`] != vhosts.NameRegex {
		t.Errorf("regex kind = %q, want regex", kinds[`^www\d+\.example\.com$`])
	}

	// A router with no rule is a catch-all, and an empty name list is normal.
	catchall := hostWithoutRule(t, out)
	if catchall.Names == nil {
		t.Error("names must be [] and not null for a catch-all")
	}
	if len(catchall.Names) != 0 {
		t.Errorf("catchall names = %+v, want none", catchall.Names)
	}
	if catchall.TLS != nil {
		t.Errorf("catchall tls = %+v, want null on the plain entry point", catchall.TLS)
	}

	// L4: an SNI router without a tls block is a passthrough, and it is a vhost
	// with no document root.
	db := hostNamed(t, out, `HostSNI("db.example.com")`)
	if db.Layer != vhosts.LayerTCP {
		t.Errorf("db layer = %q, want tcp", db.Layer)
	}
	if db.TLS == nil || db.TLS.Mode != vhosts.TLSModePassthrough {
		t.Errorf("db tls = %+v, want passthrough", db.TLS)
	}
	if db.Root != nil {
		t.Error("a reverse proxy declares no document root")
	}
	if len(db.Backends) != 1 || db.Backends[0].Target != "10.0.0.7:5432" || db.Backends[0].TargetKind != vhosts.TargetStatic {
		t.Errorf("db backends = %+v, want the literal address", db.Backends)
	}

	// The credentials are redacted; the presence is the fact.
	creds := hostNamed(t, out, `Host("creds.example.com")`)
	if len(creds.Backends) != 1 {
		t.Fatalf("creds backends = %+v", creds.Backends)
	}
	if !creds.Backends[0].Credentials {
		t.Error("a userinfo in the target must publish credentials:true")
	}
	if strings.Contains(creds.Backends[0].Target, "s3cret-token") {
		t.Errorf("target = %q still carries the password", creds.Backends[0].Target)
	}

	// Sources: every consulted path, including the ones that were absent and
	// the directory that expanded into one file.
	for _, want := range []struct{ path, outcome string }{
		{"etc/traefik/traefik.yml", vhosts.OutcomeRead},
		{"etc/traefik/traefik.yaml", vhosts.OutcomeAbsent},
		{"etc/traefik/traefik.toml", vhosts.OutcomeAbsent},
		{"etc/traefik/conf", vhosts.OutcomeRead},
		{"etc/traefik/conf/app.yml", vhosts.OutcomeRead},
	} {
		if got := sourceAt(t, out, want.path); got.Outcome != want.outcome {
			t.Errorf("source %s = %s, want %s", want.path, got.Outcome, want.outcome)
		}
	}

	// The whole outcome must survive the trip without the password.
	blob, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, secret := range []string{"s3cret-token", "SENTINEL-PEM-BODY", "SENTINEL-KEY-BODY"} {
		if strings.Contains(string(blob), secret) {
			t.Errorf("%q leaked into the outcome", secret)
		}
	}

	// Two runs on the same tree agree byte for byte.
	again, err := json.Marshal(collect(t, fullRoot()))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(blob) != string(again) {
		t.Fatalf("two runs differ:\n%s\n---\n%s", blob, again)
	}
}

// TestNoTraefikOnTheHost: the ladder is consulted, published as absent, and
// nothing else is invented. An empty answer here is the truthful one.
func TestNoTraefikOnTheHost(t *testing.T) {
	out := collect(t, nil)

	if len(out.Servers) != 0 || len(out.Hosts) != 0 || len(out.Providers) != 0 {
		t.Fatalf("nothing declares traefik, yet servers=%d hosts=%d providers=%d",
			len(out.Servers), len(out.Hosts), len(out.Providers))
	}
	if len(out.Problems) != 0 {
		t.Fatalf("problems = %+v, want none: absent is not a gap", out.Problems)
	}
	if len(out.Sources) != 3 {
		t.Fatalf("sources = %d, want the three ladder paths consulted", len(out.Sources))
	}
	for _, s := range out.Sources {
		if s.Outcome != vhosts.OutcomeAbsent {
			t.Errorf("source %v = %s, want absent", s.Path, s.Outcome)
		}
	}
}

// TestUnitWithoutStaticConfiguration: the host runs traefik, and the only place
// its providers could be named is ExecStart, which §6.1 refuses. The instance is
// published as not_attempted, and the status cannot read as "nothing here".
func TestUnitWithoutStaticConfiguration(t *testing.T) {
	out := collect(t, map[string]string{
		"/etc/systemd/system/traefik.service": "[Service]\nExecStart=/usr/bin/traefik --providers.etcd.endpoints=127.0.0.1:2379\n",
	})

	if len(out.Servers) != 1 {
		t.Fatalf("servers = %d, want one", len(out.Servers))
	}
	if got := out.Servers[0].Outcome; got != vhosts.OutcomeNotAttempted {
		t.Errorf("outcome = %q, want not_attempted", got)
	}
	if !hasProblem(out, engine.CodeIncomplete) {
		t.Fatal("a unit with no readable static configuration is a gap")
	}
	src := sourceAt(t, out, "etc/systemd/system/traefik.service")
	if src.Outcome != vhosts.OutcomeNotAttempted {
		t.Errorf("unit source = %s, want not_attempted", src.Outcome)
	}
	if !strings.Contains(src.Detail, "ExecStart") {
		t.Errorf("unit detail = %q, want it to name ExecStart", src.Detail)
	}
}

// TestStaticWithoutProviders: the static file answers, but nothing says where
// the dynamic configuration comes from, so `virtual_hosts: []` would be a false
// negative.
func TestStaticWithoutProviders(t *testing.T) {
	out := collect(t, map[string]string{
		"/etc/traefik/traefik.yml": "entryPoints:\n  web:\n    address: \":80\"\n",
	})

	if !hasProblem(out, engine.CodeIncomplete) {
		t.Fatalf("problems = %+v, want a gap: no provider is named", out.Problems)
	}
	// The live model folds an issue into the instance outcome, so an instance
	// whose coverage is incomplete cannot also be `read`: `unparsable` is the
	// one outcome that says "this instance did not cover everything it points
	// at". A per-issue code and a note channel would express it exactly; that
	// is a model change of its own, not this port.
	if len(out.Servers) != 1 || out.Servers[0].Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("servers = %+v, want one instance marked incomplete", out.Servers)
	}
}

// TestTOMLStaticIsRead: Traefik accepts TOML for its static configuration, and
// a `.toml` file is now converted rather than refused. The declarations must be
// the same ones the YAML spelling produces: the format is not the fact.
func TestTOMLStaticIsRead(t *testing.T) {
	out := collect(t, map[string]string{
		"/etc/traefik/traefik.toml": `
[entryPoints.web]
  address = ":80"

[providers.file]
  directory = "/etc/traefik/conf"

[providers.etcd]
  endpoints = ["127.0.0.1:2379"]
`,
		"/etc/traefik/conf/app.yml": `http:
  routers:
    app:
      rule: Host(` + "`" + `app.example.com` + "`" + `)
      service: app
`,
	})

	if len(out.Servers) != 1 {
		t.Fatalf("servers = %+v, want one instance", out.Servers)
	}
	if got := out.Servers[0].Outcome; got != vhosts.OutcomeRead {
		t.Fatalf("outcome = %q, want read", got)
	}
	want := []string{"etc/traefik/conf/app.yml", "etc/traefik/traefik.toml"}
	if strings.Join(out.Servers[0].ConfigPaths, ",") != strings.Join(want, ",") {
		t.Fatalf("config_paths = %v, want %v", out.Servers[0].ConfigPaths, want)
	}
	if len(out.Providers) != 2 {
		t.Fatalf("providers = %+v, want file and etcd from the TOML static file", out.Providers)
	}
	byType := map[string]vhosts.Provider{}
	for _, p := range out.Providers {
		byType[p.Type] = p
	}
	if file, ok := byType["file"]; !ok || !file.Observable || strings.Join(file.Endpoints, ",") != "etc/traefik/conf" {
		t.Fatalf("file provider = %+v, want the declared directory", file)
	}
	if etcd, ok := byType["etcd"]; !ok || etcd.Observable || strings.Join(etcd.Endpoints, ",") != "127.0.0.1:2379" {
		t.Fatalf("etcd provider = %+v, want unobservable at the declared endpoint", etcd)
	}
	// The entry point came from `[entryPoints.web]`, so the router is on :80.
	app := hostNamed(t, out, `Host(`+"`"+`app.example.com`+"`"+`)`)
	if len(app.Listen) != 1 || app.Listen[0].Port == nil || *app.Listen[0].Port != 80 {
		t.Fatalf("listen = %+v, want the TOML-declared :80", app.Listen)
	}
}

// TestTOMLOutsideTheSubsetIsRefused: the reader has a subset, and a construct
// outside it stops the whole file with the line named — never a half-published
// provider list (§6.22's rule for a half-parsed document).
func TestTOMLOutsideTheSubsetIsRefused(t *testing.T) {
	out := collect(t, map[string]string{
		"/etc/traefik/traefik.toml": "[entryPoints.web]\naddress = \":80\"\ncreated = 1979-05-27T07:32:00Z\n",
	})

	if !hasProblem(out, engine.CodeParseFailed) {
		t.Fatalf("problems = %+v, want parse_error naming the TOML construct", out.Problems)
	}
	for _, p := range out.Problems {
		if strings.Contains(p.Message, "invalid") || strings.Contains(p.Message, "is not valid") {
			t.Errorf("problem blames the host: %q", p.Message)
		}
	}
	src := sourceAt(t, out, "etc/traefik/traefik.toml")
	if src.Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("source = %+v, want unparsable", src)
	}
	if !strings.Contains(src.Detail, "TOML") {
		t.Errorf("detail = %q, want the grammar named as the reader's subset", src.Detail)
	}
	if len(out.Providers) != 0 {
		t.Errorf("providers = %+v, want none: the file was not half-published", out.Providers)
	}
}

// TestRefusedDynamicFile is the non-root degradation: the directory is readable,
// one file is not, and the refusal is named rather than read as an absence.
func TestRefusedDynamicFile(t *testing.T) {
	dir := enginetest.Tree(t, fullRoot())
	if err := os.Chmod(dir+"/etc/traefik/conf/app.yml", 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read a 000 file; the refusal cannot be exercised here")
	}

	out := collectDir(t, dir)

	src := sourceAt(t, out, "etc/traefik/conf/app.yml")
	if src.Outcome != vhosts.OutcomeDenied {
		t.Fatalf("source = %s, want denied (a 000 file is not absent)", src.Outcome)
	}
	if !hasProblem(out, engine.CodePermission) {
		t.Fatalf("problems = %+v, want permission_denied", out.Problems)
	}
	if len(out.Hosts) != 0 {
		t.Errorf("hosts = %d, want none from a refused file", len(out.Hosts))
	}
}

// TestTruncatedDynamicFile: our cap, named as ours. A file cut by the budget is
// not a declaration, and it is not the host's fault.
func TestTruncatedDynamicFile(t *testing.T) {
	files := fullRoot()
	files["/etc/traefik/conf/app.yml"] = dynamicYAML + strings.Repeat("# padding\n", 8000)

	out := collect(t, files)

	if !out.Budget && !hasProblem(out, engine.CodeBudget) {
		t.Fatalf("problems = %+v, want budget_exceeded", out.Problems)
	}
	src := sourceAt(t, out, "etc/traefik/conf/app.yml")
	if !strings.Contains(src.Detail, "our budget") || !strings.Contains(src.Detail, "max_config_bytes") {
		t.Errorf("detail = %v, want the cap named as ours", src.Detail)
	}
	// What the cut left is still published: the model's rule is that a parser
	// publishes the declarations it saw, and the instance says the rest is
	// missing (§6.22). Dropping them would hide five routers the file declares.
	if !out.Budget {
		t.Error("the budget flag was not raised: the cut is ours to report")
	}
}

// TestUnknownEntryPointKeepsTheNullPort: an entry point defined on the command
// line is named, and its port stays null instead of being invented.
func TestUnknownEntryPointKeepsTheNullPort(t *testing.T) {
	files := fullRoot()
	files["/etc/traefik/conf/app.yml"] = `http:
  routers:
    cli:
      rule: 'Host("cli.example.com")'
      entryPoints: [fromcli]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:3000"
`
	out := collect(t, files)
	host := hostNamed(t, out, `Host("cli.example.com")`)
	if len(host.Listen) != 1 {
		t.Fatalf("listen = %+v, want one row", host.Listen)
	}
	if host.Listen[0].Port != nil {
		t.Errorf("port = %d, want null: the static file does not define the entry point", *host.Listen[0].Port)
	}
	if host.Listen[0].Name == nil || *host.Listen[0].Name != "fromcli" {
		t.Errorf("name = %v, want the entry point we could not resolve", host.Listen[0].Name)
	}
}

func mustConfig(t *testing.T) *config.Keywords {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load keywords.yaml: %v", err)
	}
	return cfg
}

// TestRuleMatchers is the rule scanner on its own: quoting, negation, and a
// matcher name that only looks like a host matcher inside a quoted string.
func TestRuleMatchers(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want []vhosts.Name
	}{
		{
			name: "single quoted with backticks",
			rule: "Host(`app.example.com`)",
			want: []vhosts.Name{{Value: "app.example.com", Kind: vhosts.NameExact}},
		},
		{
			name: "double quoted",
			rule: `Host("app.example.com")`,
			want: []vhosts.Name{{Value: "app.example.com", Kind: vhosts.NameExact}},
		},
		{
			name: "two arguments in one matcher",
			rule: "Host(`a.example.com`, `b.example.com`)",
			want: []vhosts.Name{
				{Value: "a.example.com", Kind: vhosts.NameExact},
				{Value: "b.example.com", Kind: vhosts.NameExact},
			},
		},
		{
			name: "negated host is not a name",
			rule: "!Host(`internal.example.com`) && PathPrefix(`/`)",
			want: nil,
		},
		{
			name: "the matcher name inside a quoted value is not a matcher",
			rule: "Header(`X-Note`, `Host(`) && Host(`real.example.com`)",
			want: []vhosts.Name{{Value: "real.example.com", Kind: vhosts.NameExact}},
		},
		{
			name: "regexp keeps its braces",
			rule: "HostRegexp(`{sub:[a-z]+}.example.com`)",
			want: []vhosts.Name{{Value: "{sub:[a-z]+}.example.com", Kind: vhosts.NameRegex}},
		},
		{
			name: "SNI name on a tcp router",
			rule: "HostSNI(`db.example.com`)",
			want: []vhosts.Name{{Value: "db.example.com", Kind: vhosts.NameExact}},
		},
		{
			name: "trailing wildcard",
			rule: "Host(`mail.*`)",
			want: []vhosts.Name{{Value: "mail.*", Kind: vhosts.NameWildcardEnd}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := namesFromRule(tc.rule)
			if len(got) != len(tc.want) {
				t.Fatalf("names = %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("names[%d] = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}
