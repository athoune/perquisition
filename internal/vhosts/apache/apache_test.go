package apache

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
)

// The fixtures are built in code rather than committed: the case that matters
// most is a Debian tree where sites-enabled/app.conf is a *symlink* to
// sites-available/app.conf, and git cannot carry that portably (enginetest.Tree
// exists for exactly this).

// debianFixtures is a working Debian packaging: apache2.conf, ports.conf, a
// module load file, an enabled default site and an enabled vhost that terminates
// TLS, proxies three different ways and carries a credential.
func debianFixtures() map[string]string {
	return map[string]string{
		"/etc/apache2/apache2.conf": `# It is split into several files forming the configuration hierarchy
ServerRoot "/etc/apache2"

Mutex file:${APACHE_LOCK_DIR} default
PidFile ${APACHE_PID_FILE}

Include ports.conf

IncludeOptional mods-enabled/*.load
IncludeOptional mods-enabled/*.conf
IncludeOptional sites-enabled/*

<Directory /var/www/>
	Options Indexes FollowSymLinks
	Require all granted
</Directory>
`,
		"/etc/apache2/ports.conf": `Listen 80

<IfModule ssl_module>
	Listen 443 https
</IfModule>
`,
		"/etc/apache2/mods-available/ssl.load": "LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so\n",
		"/etc/apache2/mods-available/ssl.conf": "<IfModule mod_ssl.c>\n\tSSLRandomSeed startup builtin\n</IfModule>\n",
		// A key exists, and only a Stat is ever made on it. The sentinel is
		// asserted absent from the payload: reading it would leak it.
		"/etc/ssl/private/app.key": "SENTINEL-PRIVATE-KEY-9f3a\n",
		"/etc/apache2/sites-available/000-default.conf": `<VirtualHost *:80>
	ServerName default.example.com
	DocumentRoot /var/www/html
	ErrorLog ${APACHE_LOG_DIR}/error.log
</VirtualHost>
`,
		"/etc/apache2/sites-available/app.conf": `<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName app.example.com
	ServerAlias www.app.example.com *.app.example.com
	DocumentRoot /srv/app

	SSLEngine on
	SSLCertificateFile /etc/ssl/certs/app.pem
	SSLCertificateKeyFile /etc/ssl/private/app.key
	SSLProtocol -all +TLSv1.2 +TLSv1.3
	SSLHonorCipherOrder off

	ProxyPass /api http://user:hunter2@127.0.0.1:3000/api retry=0
	ProxyPassMatch ^/v2/(.*)$ http://app.internal:8080/$1
	ProxyPassReverse /api http://127.0.0.1:3000/api

	<Location /admin>
		ProxyPass http://127.0.0.1:9000/admin
		Require ip 10.0.0.0/8
	</Location>

	RewriteEngine On
	RewriteRule ^/old$ /new [R=301,L]

	Header always set Strict-Transport-Security "max-age=63072000"
</VirtualHost>
</IfModule>
`,
	}
}

func debianLinks() [][3]string {
	return [][3]string{
		{"../sites-available/000-default.conf", "/etc/apache2/sites-enabled/000-default.conf"},
		{"../sites-available/app.conf", "/etc/apache2/sites-enabled/app.conf"},
		{"../mods-available/ssl.load", "/etc/apache2/mods-enabled/ssl.load"},
		{"../mods-available/ssl.conf", "/etc/apache2/mods-enabled/ssl.conf"},
	}
}

// budget is keywords.yaml's vhosts block, inlined so a grammar test does not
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

// result is what a test asserts on: the declarations and the ledger, assembled
// the way the collector does (Discover, Parse per instance, the platform's
// fold). ConfigPaths are spelled as `data` publishes them.
type result struct {
	Instances []vhosts.Instance
	Sources   []vhosts.Source
}

// runApache executes the parser against a fixture tree and returns the answer,
// without going through the collector: this package is the grammar's test, and
// the collector's own tests own the status rule.
func runApache(t *testing.T, files map[string]string, links [][3]string, opts enginetest.Options) result {
	t.Helper()
	dir := enginetest.Tree(t, files)
	for _, l := range links {
		enginetest.Symlink(t, dir, l[0], l[1])
	}
	ctx := enginetest.Context(t, dir, opts)

	env := vhosts.NewEnv(ctx.Root, ctx.Config.Vhosts, budget())
	var out result
	for _, inst := range (parser{}).Discover(env) {
		scope := env.Scope(inst)
		if err := (parser{}).Parse(scope, inst); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		inst.Outcome = scope.FinalOutcome()
		for i, p := range inst.ConfigPaths {
			inst.ConfigPaths[i] = vhosts.RelativePath(p)
		}
		sort.Strings(inst.ConfigPaths)
		out.Instances = append(out.Instances, *inst)
	}
	out.Sources = env.Sources()
	if _, err := json.Marshal(out); err != nil {
		t.Fatalf("result is not JSON-marshalable: %v", err)
	}
	return out
}

func instance(t *testing.T, res result) vhosts.Instance {
	t.Helper()
	if len(res.Instances) != 1 {
		t.Fatalf("instances = %d, want 1: %s", len(res.Instances), enginetest.JSON(t, res.Instances))
	}
	return res.Instances[0]
}

func TestDebianLayout(t *testing.T) {
	res := runApache(t, debianFixtures(), debianLinks(), enginetest.Options{})
	in := instance(t, res)

	if in.Name != "system" {
		t.Fatalf("instance = %q, want system", in.Name)
	}
	if in.Layout != "debian" {
		t.Fatalf("layout = %q, want debian", in.Layout)
	}
	if in.Outcome != vhosts.OutcomeRead {
		t.Fatalf("instance outcome = %s, want read: %s", in.Outcome, enginetest.JSON(t, res.Sources))
	}
	if len(in.Declarations) != 2 {
		t.Fatalf("declarations = %d, want 2: %s", len(in.Declarations), enginetest.JSON(t, in.Declarations))
	}

	// config_paths: files only, root-relative, sorted, deduplicated.
	for i, p := range in.ConfigPaths {
		if strings.HasPrefix(p, "/") {
			t.Fatalf("config_paths[%d] = %q: the payload spells paths root-relative", i, p)
		}
		if i > 0 && in.ConfigPaths[i-1] > p {
			t.Fatalf("config_paths is not sorted: %v", in.ConfigPaths)
		}
	}
	if hasString(in.ConfigPaths, "etc/apache2/sites-enabled") {
		t.Fatalf("a directory leaked into config_paths: %v", in.ConfigPaths)
	}
	if !hasString(in.ConfigPaths, "etc/apache2/sites-enabled/app.conf") {
		t.Fatalf("the enabled site is missing from config_paths: %v", in.ConfigPaths)
	}

	app := hostByName(t, in.Declarations, "app.example.com")
	if app.Kind != "virtualhost" || app.Layer != vhosts.LayerHTTP {
		t.Fatalf("kind/layer = %q/%q", app.Kind, app.Layer)
	}
	if app.Enabled == nil || !*app.Enabled {
		t.Fatalf("a vhost read through sites-enabled must be enabled, got %v", app.Enabled)
	}

	// The order is the file's: ServerName then ServerAlias in written order.
	// Sorting by (kind, value) is Normalize's job in the collector, so this
	// package asserts the set and the matcher, not an order it does not own.
	wantNames := []vhosts.Name{
		{Value: "app.example.com", Kind: vhosts.NameExact},
		{Value: "www.app.example.com", Kind: vhosts.NameExact},
		{Value: "*.app.example.com", Kind: vhosts.NameWildcardStart},
	}
	if len(app.Names) != len(wantNames) {
		t.Fatalf("names = %+v, want %+v", app.Names, wantNames)
	}
	for i := range wantNames {
		if app.Names[i] != wantNames[i] {
			t.Fatalf("names[%d] = %+v, want %+v", i, app.Names[i], wantNames[i])
		}
	}

	// Origin: the enabled path is the one we read through, the realpath is the
	// file in sites-available.
	if app.Origin.Path != "etc/apache2/sites-enabled/app.conf" {
		t.Fatalf("origin.path = %q", app.Origin.Path)
	}
	if app.Origin.Realpath != "etc/apache2/sites-available/app.conf" {
		t.Fatalf("origin.realpath = %v", app.Origin.Realpath)
	}
	if app.Origin.Line != 2 {
		t.Fatalf("origin.line = %d, want 2 (the <VirtualHost> line)", app.Origin.Line)
	}

	// The condition is published, never folded into enabled.
	if app.Condition == nil || *app.Condition != "IfModule mod_ssl.c" {
		t.Fatalf("condition = %v", app.Condition)
	}
	if app.Root == nil || *app.Root != "/srv/app" {
		t.Fatalf("root = %v", app.Root)
	}

	if app.TLS == nil {
		t.Fatal("tls is nil on an SSLEngine on vhost")
	}
	if app.TLS.Mode != vhosts.TLSModeTermination {
		t.Fatalf("tls.mode = %q", app.TLS.Mode)
	}
	if app.TLS.Certificate == nil || *app.TLS.Certificate != "/etc/ssl/certs/app.pem" {
		t.Fatalf("tls.certificate = %v", app.TLS.Certificate)
	}
	if app.TLS.KeyPresent == nil || !*app.TLS.KeyPresent {
		t.Fatalf("tls.key_present = %v, want true (the fixture file exists)", app.TLS.KeyPresent)
	}
	if app.TLS.MinVersion == nil || *app.TLS.MinVersion != "TLSv1.2" {
		t.Fatalf("tls.min_version = %v, want TLSv1.2 from '-all +TLSv1.2 +TLSv1.3'", app.TLS.MinVersion)
	}

	if len(app.Listen) != 1 {
		t.Fatalf("listen = %+v", app.Listen)
	}
	l := app.Listen[0]
	if l.Address != "*" || l.Port == nil || *l.Port != 443 || !l.TLS || !l.Default {
		t.Fatalf("listen[0] = %+v", l)
	}

	// Backends: the credential is redacted, its presence published, and the
	// target classified without resolving anything.
	api := backendByCondition(t, app, "path /api")
	if api.Target != "http://REDACTED@127.0.0.1:3000/api" {
		t.Fatalf("credentialed target = %q", api.Target)
	}
	if !api.Credentials || api.TargetKind != vhosts.TargetStatic {
		t.Fatalf("api backend = %+v", api)
	}
	if strings.Contains(api.Verbatim, "hunter2") {
		t.Fatalf("verbatim leaks the credential: %q", api.Verbatim)
	}

	v2 := backendByCondition(t, app, "match ^/v2/(.*)$")
	if v2.TargetKind != vhosts.TargetHostname || v2.Target != "http://app.internal:8080/$1" {
		t.Fatalf("proxypassmatch backend = %+v", v2)
	}

	admin := backendByCondition(t, app, "location /admin")
	if admin.Target != "http://127.0.0.1:9000/admin" {
		t.Fatalf("location-scoped backend = %+v", admin)
	}

	for _, want := range []struct{ kind, verbatim string }{
		{"other", "<Location /admin>"},
		{"acl", "Require ip 10.0.0.0/8"},
		{"rewrite", "RewriteRule ^/old$ /new [R=301,L]"},
		{"other", `Header always set Strict-Transport-Security "max-age=63072000"`},
		{"other", "ProxyPassReverse /api http://127.0.0.1:3000/api"},
		{"other", "SSLHonorCipherOrder off"},
	} {
		if !hasRule(app.Rules, want.kind, want.verbatim) {
			t.Fatalf("rules[] is missing {%s %q}: %s", want.kind, want.verbatim, enginetest.JSON(t, app.Rules))
		}
	}

	// The whole answer, not just the fields we looked at, must be free of the
	// credential and of the key's content: the audit file is archived and
	// transmitted (§6.22).
	payload := enginetest.JSON(t, res)
	if strings.Contains(payload, "hunter2") {
		t.Fatal("the payload leaks a proxy credential")
	}
	if strings.Contains(payload, "SENTINEL-PRIVATE-KEY") {
		t.Fatal("the payload leaks the certificate key: a key is a Stat, never a read")
	}

	def := hostByName(t, in.Declarations, "default.example.com")
	if len(def.Listen) != 1 || !def.Listen[0].Default || def.Listen[0].Port == nil || *def.Listen[0].Port != 80 {
		t.Fatalf("default site listen = %+v", def.Listen)
	}
	if def.TLS != nil {
		t.Fatalf("a plain :80 vhost has no tls block, got %+v", def.TLS)
	}
	if def.Condition != nil {
		t.Fatalf("default site has no condition, got %q", *def.Condition)
	}
}

func TestSitesAvailableIsDeduplicated(t *testing.T) {
	res := runApache(t, debianFixtures(), debianLinks(), enginetest.Options{})
	in := instance(t, res)

	// Two declarations, not four: the enabled rows won by canonical path, and
	// the disabled files were never even read.
	if len(in.Declarations) != 2 {
		t.Fatalf("virtual hosts = %d, want 2 (deduplicated by canonical path): %s",
			len(in.Declarations), enginetest.JSON(t, in.Declarations))
	}
	for _, src := range res.Sources {
		if strings.HasPrefix(src.Path, "etc/apache2/sites-available/") && src.Outcome == vhosts.OutcomeRead {
			t.Fatalf("%s was read twice (the enabled row should win): %s", src.Path, enginetest.JSON(t, res.Sources))
		}
	}
}

func TestDisabledSiteIsPublished(t *testing.T) {
	files := debianFixtures()
	files["/etc/apache2/sites-available/legacy.conf"] = `<VirtualHost *:80>
	ServerName legacy.example.com
	DocumentRoot /var/www/legacy
</VirtualHost>
`
	in := instance(t, runApache(t, files, debianLinks(), enginetest.Options{}))

	legacy := hostByName(t, in.Declarations, "legacy.example.com")
	if legacy.Enabled == nil || *legacy.Enabled {
		t.Fatalf("a site only in sites-available must be enabled=false, got %v", legacy.Enabled)
	}
	if legacy.Origin.Path != "etc/apache2/sites-available/legacy.conf" {
		t.Fatalf("origin.path = %q", legacy.Origin.Path)
	}
	if legacy.Origin.Realpath != "" {
		t.Fatalf("origin.realpath = %v, want null for a file that is not a link", legacy.Origin.Realpath)
	}
	for _, l := range legacy.Listen {
		if l.Default {
			t.Fatal("a disabled vhost cannot be the default of its port")
		}
	}
	def := hostByName(t, in.Declarations, "default.example.com")
	if !def.Listen[0].Default {
		t.Fatal("the disabled site stole the default flag of port 80")
	}
}

func TestRHELLayout(t *testing.T) {
	files := map[string]string{
		"/etc/httpd/conf/httpd.conf": `ServerRoot "/etc/httpd"
Listen 80
Include conf.modules.d/*.conf
IncludeOptional conf.d/*.conf

<Directory "/var/www/html">
    AllowOverride None
    Require all granted
</Directory>
`,
		"/etc/httpd/conf.modules.d/00-base.conf": "LoadModule unixd_module modules/mod_unixd.so\n",
		"/etc/httpd/conf.d/welcome.conf": `
<VirtualHost *:80>
    ServerName welcome.example.com
    DocumentRoot /var/www/html
    Alias /docs /usr/share/doc
</VirtualHost>
`,
	}
	res := runApache(t, files, nil, enginetest.Options{})
	in := instance(t, res)

	if in.Layout != "rhel" {
		t.Fatalf("layout = %q, want rhel", in.Layout)
	}
	// The Debian main config is absent, and its absence is a consulted path.
	if got := sourceOutcome(res, "etc/apache2/apache2.conf"); got != vhosts.OutcomeAbsent {
		t.Fatalf("etc/apache2/apache2.conf = %q, want absent", got)
	}
	welcome := hostByName(t, in.Declarations, "welcome.example.com")
	if !hasRule(welcome.Rules, "other", "Alias /docs /usr/share/doc") {
		t.Fatalf("Alias is missing from rules[]: %s", enginetest.JSON(t, welcome.Rules))
	}
	// RHEL has no disabled tree: the ladder names one Debian path, and a host
	// that does not have it says so instead of inventing an empty tree.
	if got := sourceOutcome(res, "etc/apache2/sites-available"); got != vhosts.OutcomeAbsent {
		t.Fatalf("etc/apache2/sites-available = %q, want absent", got)
	}
}

func TestNoApacheIsAbsenceNotAnEmptyServer(t *testing.T) {
	res := runApache(t, map[string]string{"/etc/os-release": "ID=debian\n"}, nil, enginetest.Options{})

	if len(res.Instances) != 0 {
		t.Fatalf("no apache must publish no instance: %s", enginetest.JSON(t, res.Instances))
	}
	// Every path in the ladder was consulted, and each says why it is not there.
	for _, p := range []string{"etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"} {
		if got := sourceOutcome(res, p); got != vhosts.OutcomeAbsent {
			t.Fatalf("%s = %q, want absent", p, got)
		}
	}
}

func TestUnparsableIsAPartialFileNotADiscardedOne(t *testing.T) {
	files := map[string]string{
		"/etc/apache2/apache2.conf":              "Listen 80\nIncludeOptional sites-enabled/*\n",
		"/etc/apache2/sites-enabled/broken.conf": "<VirtualHost *:80>\n\tServerName broken.example.com\n",
	}
	res := runApache(t, files, nil, enginetest.Options{})

	if got := sourceOutcome(res, "etc/apache2/sites-enabled/broken.conf"); got != vhosts.OutcomeUnparsable {
		t.Fatalf("unclosed <VirtualHost> = %q, want unparsable: %s", got, enginetest.JSON(t, res.Sources))
	}
	if sourceDetail(res, "etc/apache2/sites-enabled/broken.conf") == "" {
		t.Fatal("an unparsable file must say why in its detail")
	}
	if in := instance(t, res); in.Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("instance outcome = %s, want unparsable", in.Outcome)
	}
}

func TestIncludeFromVariableIsNeverExpanded(t *testing.T) {
	res := runApache(t, map[string]string{
		"/etc/apache2/apache2.conf": "Include ${MY_VHOSTS}/app.conf\n",
	}, nil, enginetest.Options{})

	if got := sourceOutcome(res, "${MY_VHOSTS}/app.conf"); got != vhosts.OutcomeUnparsable {
		t.Fatalf("a ${VAR} include = %q, want unparsable: %s", got, enginetest.JSON(t, res.Sources))
	}
	if !strings.Contains(sourceDetail(res, "${MY_VHOSTS}/app.conf"), "never expanded") {
		t.Fatalf("the detail must say the include was not expanded: %s", enginetest.JSON(t, res.Sources))
	}
}

func TestDeclaredPortWithoutListenIsAPublishedGap(t *testing.T) {
	files := map[string]string{
		"/etc/apache2/apache2.conf": "Listen 80\nIncludeOptional sites-enabled/*\n",
		"/etc/apache2/sites-enabled/odd.conf": `<VirtualHost *:8080>
	ServerName odd.example.com
</VirtualHost>
`,
	}
	res := runApache(t, files, nil, enginetest.Options{})

	if !strings.Contains(sourceDetail(res, "etc/apache2/sites-enabled/odd.conf"), "declares port 8080") {
		t.Fatalf("a port nothing listens on must be a published gap: %s", enginetest.JSON(t, res.Sources))
	}
}

func TestDeniedSiteIsNamedNotSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything; the refused-file case needs an unprivileged run")
	}
	files := map[string]string{
		"/etc/apache2/apache2.conf": "Listen 80\nIncludeOptional sites-enabled/*\n",
		"/etc/apache2/sites-enabled/hidden.conf": `<VirtualHost *:80>
	ServerName hidden.example.com
</VirtualHost>
`,
	}
	dir := enginetest.Tree(t, files)
	if err := os.Chmod(dir+"/etc/apache2/sites-enabled/hidden.conf", 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	env := vhosts.NewEnv(ctx.Root, ctx.Config.Vhosts, budget())
	res := result{}
	for _, inst := range (parser{}).Discover(env) {
		scope := env.Scope(inst)
		if err := (parser{}).Parse(scope, inst); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		inst.Outcome = scope.FinalOutcome()
		res.Instances = append(res.Instances, *inst)
	}
	res.Sources = env.Sources()

	if got := sourceOutcome(res, "etc/apache2/sites-enabled/hidden.conf"); got != vhosts.OutcomeDenied {
		t.Fatalf("hidden.conf = %q, want denied: %s", got, enginetest.JSON(t, res.Sources))
	}
	if in := instance(t, res); in.Outcome != vhosts.OutcomeDenied {
		t.Fatalf("instance outcome = %s, want denied", in.Outcome)
	}
}

// TestOfflineAnswersTheSame is §6.22's "the rare collector whose whole answer is
// a file read": a mounted image must produce the same declarations, enabled
// included.
func TestOfflineAnswersTheSame(t *testing.T) {
	live := runApache(t, debianFixtures(), debianLinks(), enginetest.Options{})
	offline := runApache(t, debianFixtures(), debianLinks(), enginetest.Options{Offline: true})

	if got, want := enginetest.JSON(t, offline), enginetest.JSON(t, live); got != want {
		t.Fatalf("offline answer differs from live:\noffline: %s\nlive:    %s", got, want)
	}
}

// ---- helpers ------------------------------------------------------------

func hostByName(t *testing.T, hosts []vhosts.VirtualHost, name string) vhosts.VirtualHost {
	t.Helper()
	for _, h := range hosts {
		for _, n := range h.Names {
			if n.Value == name {
				return h
			}
		}
	}
	t.Fatalf("no virtual host answers for %q: %s", name, enginetest.JSON(t, hosts))
	return vhosts.VirtualHost{}
}

func backendByCondition(t *testing.T, h vhosts.VirtualHost, cond string) vhosts.Backend {
	t.Helper()
	for _, b := range h.Backends {
		for _, c := range b.Conditions {
			if c == cond {
				return b
			}
		}
	}
	t.Fatalf("no backend conditioned on %q: %s", cond, enginetest.JSON(t, h.Backends))
	return vhosts.Backend{}
}

func hasRule(rules []vhosts.Rule, kind, verbatim string) bool {
	for _, r := range rules {
		if r.Kind == kind && r.Verbatim == verbatim {
			return true
		}
	}
	return false
}

func sourceOutcome(res result, path string) string {
	for _, src := range res.Sources {
		if src.Path == path {
			return src.Outcome
		}
	}
	return ""
}

func sourceDetail(res result, path string) string {
	for _, src := range res.Sources {
		if src.Path == path {
			return src.Detail
		}
	}
	return ""
}

func hasString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
