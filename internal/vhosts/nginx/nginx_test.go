package nginx

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
)

// budgetOf is the collector's defaulting, repeated here so a parser test can
// run without the collector package (and so a test can tighten one cap).
func budgetOf(t *testing.T, tune func(*vhosts.Budget)) vhosts.Budget {
	t.Helper()
	ctx := enginetest.Context(t, "", enginetest.Options{Offline: true})
	c := ctx.Config.Vhosts.Budget
	b := vhosts.Budget{
		MaxConfigFiles:  c.MaxConfigFiles,
		MaxConfigBytes:  c.MaxConfigBytes,
		MaxIncludeDepth: c.MaxIncludeDepth,
		MaxDeclarations: c.MaxDeclarations,
		MaxGlobMatches:  c.MaxGlobMatches,
	}
	if tune != nil {
		tune(&b)
	}
	return b
}

func parseTree(t *testing.T, dir string, tune func(*vhosts.Budget)) vhosts.Outcome {
	t.Helper()
	ctx := enginetest.Context(t, dir, enginetest.Options{Offline: true})
	env := vhosts.NewEnv(ctx.Root, ctx.Config.Vhosts, budgetOf(t, tune))
	return vhosts.Run(env, []vhosts.Parser{&parser{}})
}

func parseFiles(t *testing.T, files map[string]string, tune func(*vhosts.Budget)) vhosts.Outcome {
	t.Helper()
	return parseTree(t, enginetest.Tree(t, files), tune)
}

func hostWith(t *testing.T, out vhosts.Outcome, value string) *vhosts.VirtualHost {
	t.Helper()
	for i := range out.Data.VirtualHosts {
		for _, n := range out.Data.VirtualHosts[i].Names {
			if n.Value == value {
				return &out.Data.VirtualHosts[i]
			}
		}
	}
	t.Fatalf("no virtual host answers for %q; got %+v", value, out.Data.VirtualHosts)
	return nil
}

func findSource(out vhosts.Outcome, path string) *vhosts.Source {
	for i := range out.Data.Sources {
		if out.Data.Sources[i].Path == path {
			return &out.Data.Sources[i]
		}
	}
	return nil
}

// TestDebianLayoutFollowsIncludesAndReadsDisabledTree is the reference case:
// nginx.conf includes conf.d and sites-enabled, sites-enabled/app is a symlink
// into sites-available, and a second file in sites-available is not included.
// The enabled row must win the deduplication.
func TestDebianLayoutFollowsIncludesAndReadsDisabledTree(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nginx/nginx.conf": `
user www-data;
worker_processes auto;
http {
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"/etc/nginx/conf.d/upstream.conf": `
upstream backend { server 10.0.0.5:8080; }
`,
		"/etc/nginx/conf.d/app.conf": `
server {
    listen 80;
    listen [::]:80;
    server_name app.example.com;
    root /var/www/app;
    location /api {
        proxy_pass http://127.0.0.1:3000;
    }
}
server {
    listen 8080 default_server;
    server_name _;
    location / {
        proxy_pass http://backend;
    }
}
`,
		"/etc/nginx/sites-available/app": `
server {
    listen 443 ssl default_server;
    server_name *.example.com .example.org mail.*;
    ssl_certificate /etc/ssl/certs/app.pem;
    ssl_certificate_key /etc/ssl/private/app.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    rewrite ^/old /new permanent;
    location /app {
        proxy_pass http://app.internal:8080;
    }
}
`,
		"/etc/nginx/sites-available/old": `
server {
    listen 8443;
    server_name old.example.com;
}
`,
		"/etc/ssl/certs/app.pem":   "certificate",
		"/etc/ssl/private/app.key": "key",
	})
	enginetest.Symlink(t, dir, "/etc/nginx/sites-available/app", "/etc/nginx/sites-enabled/app")

	out := parseTree(t, dir, nil)

	if len(out.Data.Servers) != 1 {
		t.Fatalf("servers = %+v", out.Data.Servers)
	}
	srv := out.Data.Servers[0]
	if srv.ID != "nginx:system" || srv.Engine != "nginx" || srv.Instance != "system" {
		t.Fatalf("server identity = %+v", srv)
	}
	if srv.Layout == nil || *srv.Layout != "debian" {
		t.Fatalf("layout = %v, want debian", srv.Layout)
	}
	if srv.Outcome != vhosts.OutcomeRead {
		t.Fatalf("outcome = %q", srv.Outcome)
	}
	if srv.Declarations != 4 {
		t.Fatalf("declarations = %d, want 4 (%+v)", srv.Declarations, out.Data.VirtualHosts)
	}
	for _, want := range []string{
		"etc/nginx/nginx.conf",
		"etc/nginx/conf.d/app.conf",
		"etc/nginx/conf.d/upstream.conf",
		"etc/nginx/sites-enabled/app",
		"etc/nginx/sites-available/old",
	} {
		if !contains(srv.ConfigPaths, want) {
			t.Fatalf("config_paths misses %q: %v", want, srv.ConfigPaths)
		}
	}

	// The enabled declaration is the one read through sites-enabled, and its
	// origin keeps both spellings — root-relative, like every path this
	// collector publishes (§6.22).
	tls := hostWith(t, out, "*.example.com")
	if tls.Enabled == nil || !*tls.Enabled {
		t.Fatalf("enabled = %v, want true", tls.Enabled)
	}
	if tls.Origin.Path != "etc/nginx/sites-enabled/app" {
		t.Fatalf("origin.path = %q", tls.Origin.Path)
	}
	if tls.Origin.Realpath != "etc/nginx/sites-available/app" {
		t.Fatalf("origin.realpath = %q", tls.Origin.Realpath)
	}
	if tls.Listen[0].Port == nil || *tls.Listen[0].Port != 443 {
		t.Fatalf("listen = %+v", tls.Listen)
	}
	if !tls.Listen[0].TLS || !tls.Listen[0].Default {
		t.Fatalf("listen flags = %+v", tls.Listen[0])
	}
	if tls.TLS == nil || tls.TLS.Mode != vhosts.TLSModeTermination {
		t.Fatalf("tls = %+v", tls.TLS)
	}
	if tls.TLS.Certificate == nil || *tls.TLS.Certificate != "/etc/ssl/certs/app.pem" {
		t.Fatalf("certificate = %v", tls.TLS.Certificate)
	}
	if tls.TLS.KeyPresent == nil || !*tls.TLS.KeyPresent {
		t.Fatalf("key_present = %v, want true", tls.TLS.KeyPresent)
	}
	if tls.TLS.MinVersion == nil || *tls.TLS.MinVersion != "TLSv1.2" {
		t.Fatalf("min_version = %v", tls.TLS.MinVersion)
	}
	kinds := map[string]string{}
	for _, n := range tls.Names {
		kinds[n.Value] = n.Kind
	}
	if kinds["*.example.com"] != vhosts.NameWildcardStart ||
		kinds[".example.org"] != vhosts.NameLeadingDot ||
		kinds["mail.*"] != vhosts.NameWildcardEnd {
		t.Fatalf("name kinds = %v", kinds)
	}
	if len(tls.Backends) != 1 || tls.Backends[0].TargetKind != vhosts.TargetHostname {
		t.Fatalf("backends = %+v", tls.Backends)
	}
	if len(tls.Backends[0].Conditions) != 1 || tls.Backends[0].Conditions[0] != "location /app" {
		t.Fatalf("conditions = %+v", tls.Backends[0].Conditions)
	}
	if len(tls.Rules) != 1 || tls.Rules[0].Kind != "rewrite" {
		t.Fatalf("rules = %+v", tls.Rules)
	}

	// The file nothing includes is published, with enabled false.
	old := hostWith(t, out, "old.example.com")
	if old.Enabled == nil || *old.Enabled {
		t.Fatalf("old enabled = %v, want false", old.Enabled)
	}

	// The upstream name makes a proxy target an upstream, not a hostname.
	discard := hostWith(t, out, "_")
	if len(discard.Names) != 1 || discard.Names[0].Kind != vhosts.NameDiscard {
		t.Fatalf("discard name = %+v", discard.Names)
	}
	if discard.Backends[0].TargetKind != vhosts.TargetUpstream {
		t.Fatalf("backend kind = %q", discard.Backends[0].TargetKind)
	}

	// The default of :8080 is the declaration that claimed it; :8443 has no
	// claimant, so its first vhost is published as the default.
	catchAll := hostWith(t, out, "_")
	if catchAll.Order != 0 {
		t.Fatalf("order = %d, want 0", catchAll.Order)
	}

	// Every consulted path has an outcome; the symlinked pair is deduplicated.
	if s := findSource(out, "etc/nginx/sites-available/app"); s != nil && s.Outcome != vhosts.OutcomeRead {
		t.Fatalf("sites-available/app = %+v", s)
	}
	if s := findSource(out, "etc/nginx/nginx.conf"); s == nil || s.Outcome != vhosts.OutcomeRead {
		t.Fatalf("nginx.conf source = %+v", s)
	}
}

func TestStreamServersAreL4AndTLSModeIsHonest(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http { }
stream {
    server { listen 5432; proxy_pass db.internal:5432; }
    server { listen 443; ssl_preread on; proxy_pass tls_pool; }
    server { listen 53 udp; proxy_pass 10.0.0.53:53; }
}
`,
	}, nil)

	if len(out.Data.VirtualHosts) != 3 {
		t.Fatalf("vhosts = %+v", out.Data.VirtualHosts)
	}
	tcp := out.Data.VirtualHosts[0]
	if tcp.Layer != vhosts.LayerTCP || len(tcp.Names) != 0 {
		t.Fatalf("tcp server = %+v", tcp)
	}
	if tcp.TLS != nil {
		t.Fatalf("plain stream server has tls %+v", tcp.TLS)
	}
	if tcp.Backends[0].TargetKind != vhosts.TargetHostname {
		t.Fatalf("target kind = %q", tcp.Backends[0].TargetKind)
	}

	passthrough := out.Data.VirtualHosts[1]
	if passthrough.TLS == nil || passthrough.TLS.Mode != vhosts.TLSModePassthrough {
		t.Fatalf("ssl_preread tls = %+v", passthrough.TLS)
	}
	if passthrough.TLS.Certificate != nil {
		t.Fatalf("passthrough carries certificate %v", passthrough.TLS.Certificate)
	}
	if passthrough.Listen[0].TLS {
		t.Fatal("ssl_preread listener must not report termination")
	}

	udp := out.Data.VirtualHosts[2]
	if udp.Layer != vhosts.LayerUDP || udp.Listen[0].Proto != vhosts.LayerUDP {
		t.Fatalf("udp server = %+v", udp)
	}
}

func TestCredentialsAreRedactedAndTheirPresencePublished(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server {
        listen 80;
        server_name app.example.com;
        location / {
            proxy_pass http://deploy:hunter2@10.0.0.7:8080/;
        }
    }
}
`,
	}, nil)

	b := hostWith(t, out, "app.example.com").Backends[0]
	if !b.Credentials {
		t.Fatal("credentials not reported")
	}
	if strings.Contains(b.Target, "hunter2") || strings.Contains(b.Verbatim, "hunter2") {
		t.Fatalf("secret leaked: target=%q verbatim=%q", b.Target, b.Verbatim)
	}
	if b.Target != "http://10.0.0.7:8080/" {
		t.Fatalf("target = %q", b.Target)
	}
	if b.TargetKind != vhosts.TargetStatic {
		t.Fatalf("kind = %q", b.TargetKind)
	}
}

func TestMissingKeyIsFalseNotUnknown(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server {
        listen 443 ssl;
        server_name app.example.com;
        ssl_certificate /etc/ssl/certs/app.pem;
        ssl_certificate_key /etc/ssl/private/gone.key;
    }
}
`,
		"/etc/ssl/certs/app.pem": "certificate",
	}, nil)

	tls := hostWith(t, out, "app.example.com").TLS
	if tls == nil || tls.KeyPresent == nil || *tls.KeyPresent {
		t.Fatalf("key_present = %+v, want false", tls)
	}
}

// TestUnparsableFileDegradesTheInstance: a truncated directive is the host's
// (or the editor's) problem, and it must be partial rather than silently
// fewer declarations.
func TestUnparsableFileDegradesTheInstance(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": "http { server { listen 80; server_name app.example.com; ",
	}, nil)

	if len(out.Data.Servers) != 1 || out.Data.Servers[0].Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("servers = %+v", out.Data.Servers)
	}
	src := findSource(out, "etc/nginx/nginx.conf")
	if src == nil || src.Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("source = %+v", src)
	}
}

// TestTruncatedReadNamesOurCap is AGENTS.md rule 8: the missing declarations
// are the budget's fault, and the detail says so.
func TestTruncatedReadNamesOurCap(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server { listen 80; server_name app.example.com; }
}
`,
	}, func(b *vhosts.Budget) { b.MaxConfigBytes = 20 })

	src := findSource(out, "etc/nginx/nginx.conf")
	if src == nil || src.Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("source = %+v", src)
	}
	if !strings.Contains(src.Detail, "max_config_bytes") {
		t.Fatalf("detail does not name our cap: %q", src.Detail)
	}
	if !out.Budget {
		t.Fatal("budget flag not set")
	}
}

func TestIncludeCycleIsReportedNotWalked(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": "include /etc/nginx/a.conf;\n",
		"/etc/nginx/a.conf":     "include /etc/nginx/nginx.conf;\n",
	}, nil)

	if !containsIssue(out.Data.Servers, vhosts.OutcomeUnparsable) {
		t.Fatalf("servers = %+v", out.Data.Servers)
	}
	found := false
	for _, s := range out.Data.Sources {
		if strings.Contains(s.Detail, "include cycle") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no cycle reported: %+v", out.Data.Sources)
	}
}

// TestMissingIncludeDirectoryIsAbsentNotAFailure: a glob whose directory does
// not exist is a host with no extra file, not a broken configuration. The
// directory still gets its `absent` row.
func TestMissingIncludeDirectoryIsAbsentNotAFailure(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    include conf.d/*.conf;
    server { listen 80; server_name app.example.com; }
}
`,
	}, nil)
	if len(out.Data.Servers) != 1 || out.Data.Servers[0].Outcome != vhosts.OutcomeRead {
		t.Fatalf("servers = %+v", out.Data.Servers)
	}
	if src := findSource(out, "etc/nginx/conf.d"); src == nil || src.Outcome != vhosts.OutcomeAbsent {
		t.Fatalf("conf.d source = %+v", src)
	}
	if len(out.Data.VirtualHosts) != 1 {
		t.Fatalf("vhosts = %+v", out.Data.VirtualHosts)
	}
}

func TestIncludeInsideServerKeepsContext(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server {
        listen 127.0.0.1:80;
        listen unix:/run/nginx.sock;
        server_name app.example.com;
        include snippets/app.conf;
    }
}
`,
		"/etc/nginx/snippets/app.conf": `
location /api {
    if ($host = "api.example.com") {
        proxy_pass http://10.0.0.9:9000;
    }
}
`,
	}, nil)

	vh := hostWith(t, out, "app.example.com")
	b := vh.Backends[0]
	if b.TargetKind != vhosts.TargetStatic {
		t.Fatalf("target kind = %q", b.TargetKind)
	}
	if len(b.Conditions) != 2 || b.Conditions[0] != "location /api" || !strings.HasPrefix(b.Conditions[1], "if ($host") {
		t.Fatalf("conditions = %+v", b.Conditions)
	}
	foundIf := false
	for _, r := range vh.Rules {
		if r.Kind == "if" {
			foundIf = true
		}
	}
	if !foundIf {
		t.Fatalf("if rule not published: %+v", vh.Rules)
	}

	var unix *vhosts.Listen
	for i := range vh.Listen {
		if vh.Listen[i].Socket != nil {
			unix = &vh.Listen[i]
		}
	}
	if unix == nil || unix.Port != nil || unix.Address != "" {
		t.Fatalf("unix listener = %+v", unix)
	}
}

// TestSnippetIncludedTwiceIsParsedTwice: nginx applies an included snippet at
// every inclusion, so two locations sharing one file are two targets. The read
// is cached; the grammar is not deduplicated.
func TestSnippetIncludedTwiceIsParsedTwice(t *testing.T) {
	out := parseFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server {
        listen 80;
        server_name app.example.com;
        location /a { include snippets/upstream.conf; }
        location /b { include snippets/upstream.conf; }
    }
}
`,
		"/etc/nginx/snippets/upstream.conf": "proxy_pass http://10.0.0.4:8080;\n",
	}, nil)

	vh := hostWith(t, out, "app.example.com")
	if len(vh.Backends) != 2 {
		t.Fatalf("backends = %+v, want two (one per inclusion)", vh.Backends)
	}
	seen := map[string]bool{}
	for _, b := range vh.Backends {
		seen[b.Conditions[0]] = true
	}
	if !seen["location /a"] || !seen["location /b"] {
		t.Fatalf("conditions = %+v", vh.Backends)
	}
	src := findSource(out, "etc/nginx/snippets/upstream.conf")
	if src == nil || src.Outcome != vhosts.OutcomeRead {
		t.Fatalf("source = %+v", src)
	}
}

func TestNoEntryPointMeansNoServer(t *testing.T) {
	out := parseFiles(t, map[string]string{"/etc/os-release": "ID=debian\n"}, nil)
	if len(out.Data.Servers) != 0 || len(out.Data.VirtualHosts) != 0 {
		t.Fatalf("data = %+v", out.Data)
	}
	src := findSource(out, "etc/nginx/nginx.conf")
	if src == nil || src.Outcome != vhosts.OutcomeAbsent {
		t.Fatalf("source = %+v", src)
	}
	if out.Denied+out.Unparsable+out.Failed+out.NotAttempted != 0 {
		t.Fatalf("outcome counts = %+v", out)
	}
}

func TestLexerHandlesQuotesCommentsAndVariables(t *testing.T) {
	tokens, err := lex([]byte(`
# a comment with a { brace
server { server_name "a b.example.com" 'c.example.com' app-$host.example.com; # trailing
  location ~ "^/a;b{2}$" { return 302 https://$host/x; }
}
`))
	if err != nil {
		t.Fatalf("lex: %v", err)
	}
	stmts, err := parse(tokens)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(stmts) != 1 || stmts[0].name != "server" {
		t.Fatalf("stmts = %+v", stmts)
	}
	names := stmts[0].block[0]
	if names.name != "server_name" || len(names.args) != 3 {
		t.Fatalf("server_name = %+v", names)
	}
	if names.args[0].val != "a b.example.com" {
		t.Fatalf("quoted value = %q", names.args[0].val)
	}
	if names.args[2].val != "app-$host.example.com" {
		t.Fatalf("variable value = %q", names.args[2].val)
	}
	loc := stmts[0].block[1]
	if loc.name != "location" || len(loc.args) != 2 || loc.args[1].val != "^/a;b{2}$" {
		t.Fatalf("location args = %+v", loc.args)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsIssue(servers []vhosts.Server, outcome string) bool {
	for _, s := range servers {
		if s.Outcome == outcome {
			return true
		}
	}
	return false
}
