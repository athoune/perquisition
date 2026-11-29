package haproxy

import (
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/vhosts"
)

// mainPath is the ladder of this engine: keywords.vhosts.haproxy.main plus the
// conf.d directory derived from it.
var mainPath = []string{"/etc/haproxy/haproxy.cfg"}

// budget is keywords.yaml's vhosts block, inlined so a parser test does not
// depend on the embedded file it is configured by.
func budget() vhosts.Budget {
	return vhosts.Budget{
		MaxConfigFiles:  16,
		MaxConfigBytes:  65536,
		MaxIncludeDepth: 8,
		MaxDeclarations: 512,
		MaxGlobMatches:  64,
	}
}

// answer is what a test asserts on, assembled from the two calls the collector
// makes. ConfigPaths are spelled the way `data` publishes them (root-relative)
// and Outcome is the platform's fold, so an assertion here is an assertion
// about the audit.
type answer struct {
	Instances []*vhosts.Instance
	Sources   []vhosts.Source
	Issues    []vhosts.Issue
	Budget    bool
}

// gap is the test's reading of an issue: the live model carries no code per
// gap — the collector derives one from the outcome counts — so a test asserts
// the outcome and the sentence, which is what an operator sees anyway.
type gap struct {
	Outcome string
	Message string
}

// gaps is every issue the instance collected, in order.
func (a *answer) gaps() []gap {
	out := make([]gap, 0, len(a.Issues))
	for _, i := range a.Issues {
		out = append(out, gap{Outcome: i.Outcome, Message: i.Detail})
	}
	return out
}

// port is a test reader of the optional port: -1 for "no port", which is what
// a unix, abns@ or fd@ bind publishes.
func port(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// text is every sentence the parser published — issue details and source
// details — joined: an assertion on a message does not have to know which row
// carries it, and the cut of a budget is named on the row it cut.
func text(a *answer) string {
	var b strings.Builder
	for _, g := range a.gaps() {
		b.WriteString(g.Message)
		b.WriteString("\n")
	}
	for _, s := range a.Sources {
		b.WriteString(s.Detail)
		b.WriteString("\n")
	}
	return b.String()
}

// parse runs the parser against a fixture tree, the way the collector does:
// Discover, then Parse per instance. Budgets are a parameter because the
// interesting cases are the ones where a budget stops us — and a test that has
// to grow a 64 KiB fixture to see it would never be written.
func parse(t *testing.T, b vhosts.Budget, files map[string]string) *answer {
	t.Helper()
	dir := enginetest.Tree(t, files)
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("open fixture root: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	env := vhosts.NewEnv(root, config.Vhosts{Haproxy: config.VhostPaths{Main: mainPath}}, b)
	ans := &answer{}
	for _, inst := range (&parser{}).Discover(env) {
		scope := env.Scope(inst)
		if err := (&parser{}).Parse(scope, inst); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		inst.Outcome = scope.FinalOutcome()
		for i, p := range inst.ConfigPaths {
			inst.ConfigPaths[i] = vhosts.RelativePath(p)
		}
		sort.Strings(inst.ConfigPaths)
		ans.Instances = append(ans.Instances, inst)
		ans.Issues = append(ans.Issues, inst.Issues...)
		ans.Budget = ans.Budget || scope.BudgetHit() || inst.Budget
	}
	ans.Sources = env.Sources()
	return ans
}

// fullConfig is a realistic single-file haproxy configuration: an HTTP
// frontend with three name matchers, a TLS passthrough frontend, a listen
// section carrying its own servers, a second frontend on the same port, and a
// backend that must not be expanded into a virtual host.
const fullConfig = `global
    log /dev/log local0
    ssl-default-bind-options ssl-min-ver TLSv1.2
    stats socket /run/haproxy/admin.sock mode 660 level admin

defaults
    mode                tcp
    log                 global
    option              tcplog
    timeout connect     10s
    timeout client      30s
    timeout server      30s

frontend web
    mode http
    bind *:80
    bind *:443 ssl crt /etc/haproxy/certs/site.pem name web-https
    acl is_app  hdr(host) -i app.example.com
    acl is_wild hdr(host) -i *.example.com
    acl is_reg  hdr(host) -m reg ^www[0-9]+\.example\.com$
    use_backend app if is_app
    use_backend wildcard if is_wild
    use_backend www if is_reg
    default_backend fallback

frontend web2
    mode http
    bind *:443 ssl crt /etc/haproxy/certs/other.pem

frontend passthru
    mode tcp
    bind *:8443
    tcp-request inspect-delay 5s
    use_backend tls_backend if { req_ssl_sni -i secure.example.com }

listen metrics
    mode http
    bind 127.0.0.1:9090
    server stats 127.0.0.1:9091

backend app
    balance roundrobin
    server app1 127.0.0.1:3000 check
    server app2 app.internal:3000 check
`

func findServer(t *testing.T, ans *answer, id string) vhosts.Instance {
	t.Helper()
	for _, inst := range ans.Instances {
		if "haproxy:"+inst.Name == id {
			return *inst
		}
	}
	t.Fatalf("instance %q not published: %d instance(s)", id, len(ans.Instances))
	return vhosts.Instance{}
}

// decl returns a declaration by its order index, or fails with the whole
// answer, so a failing test shows what was actually parsed.
func decl(t *testing.T, ans *answer, order int) vhosts.VirtualHost {
	t.Helper()
	for _, inst := range ans.Instances {
		for _, vh := range inst.Declarations {
			if vh.Order == order {
				return vh
			}
		}
	}
	t.Fatalf("no declaration with order %d:\n%s", order, enginetest.JSON(t, ans))
	return vhosts.VirtualHost{}
}

func TestFullConfig(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	if len(ans.gaps()) != 0 {
		t.Fatalf("a complete file produced %d gap(s): %v", len(ans.gaps()), ans.gaps())
	}

	inst := findServer(t, ans, "haproxy:system")
	if inst.Outcome != vhosts.OutcomeRead {
		t.Errorf("outcome = %q, want %q", inst.Outcome, vhosts.OutcomeRead)
	}
	if len(inst.ConfigPaths) != 1 || inst.ConfigPaths[0] != "etc/haproxy/haproxy.cfg" {
		t.Errorf("config_paths = %v, want [etc/haproxy/haproxy.cfg]", inst.ConfigPaths)
	}
	// frontend, frontend, frontend, listen — a backend section is not an
	// entry point and must not become one.
	if len(inst.Declarations) != 4 {
		t.Fatalf("declarations = %d, want 4:\n%s", len(inst.Declarations), enginetest.JSON(t, inst.Declarations))
	}

	web := decl(t, ans, 0)
	if web.Kind != "frontend" || web.Layer != vhosts.LayerHTTP {
		t.Errorf("web kind/layer = %q/%q, want frontend/http", web.Kind, web.Layer)
	}
	if web.Enabled != nil {
		t.Errorf("enabled = %v, want null: the -f list lives in ExecStart", *web.Enabled)
	}
	if web.Origin.Path != "/etc/haproxy/haproxy.cfg" || web.Origin.Line != 14 {
		t.Errorf("origin = %+v, want the opening line of `frontend web` (14)", web.Origin)
	}
	if web.Root != nil {
		t.Errorf("root = %v, want null: a proxy has no document root", *web.Root)
	}
	if web.Condition != nil {
		t.Errorf("condition = %v, want null", *web.Condition)
	}

	// Names, and the kind each shape has: three matchers that do not cover the
	// same requests. Sorted by value, so the order is stable and not the
	// order the file happened to declare them in.
	wantNames := []vhosts.Name{
		{Value: "*.example.com", Kind: vhosts.NameWildcardStart},
		{Value: "^www[0-9]+\\.example\\.com$", Kind: vhosts.NameRegex},
		{Value: "app.example.com", Kind: vhosts.NameExact},
	}
	if len(web.Names) != len(wantNames) {
		t.Fatalf("names = %s, want %s", enginetest.JSON(t, web.Names), enginetest.JSON(t, wantNames))
	}
	for i, want := range wantNames {
		if web.Names[i] != want {
			t.Errorf("names[%d] = %+v, want %+v", i, web.Names[i], want)
		}
	}

	// Two binds: :80 and :443. web owns both, so both are default.
	if len(web.Listen) != 2 {
		t.Fatalf("web.listen = %s, want 2 rows", enginetest.JSON(t, web.Listen))
	}
	l80, l443 := web.Listen[0], web.Listen[1]
	if port(l80.Port) != 80 || !l80.Default {
		t.Errorf("listen[0] = %+v, want port 80 and default (it is the first declaration of the port)", l80)
	}
	if port(l443.Port) != 443 || !l443.Default || !l443.TLS {
		t.Errorf("listen[1] = %+v, want port 443 default and TLS", l443)
	}
	if deref(l443.Name) != "web-https" {
		t.Errorf("bind name = %q, want web-https", deref(l443.Name))
	}
	if l443.Raw != "*:443 ssl crt /etc/haproxy/certs/site.pem name web-https" {
		t.Errorf("raw = %q", l443.Raw)
	}

	// TLS: termination, the configured certificate, the key deliberately null
	// (a combined PEM holds a key we must not read), and the minimum version
	// from global's ssl-default-bind-options.
	if web.TLS == nil || web.TLS.Mode != vhosts.TLSModeTermination {
		t.Fatalf("tls = %+v, want termination", web.TLS)
	}
	if deref(web.TLS.Certificate) != "/etc/haproxy/certs/site.pem" {
		t.Errorf("certificate = %q", deref(web.TLS.Certificate))
	}
	if web.TLS.KeyPresent != nil {
		t.Errorf("key_present = %v, want null: the key is inside a file we must not read", *web.TLS.KeyPresent)
	}
	if deref(web.TLS.MinVersion) != "TLSv1.2" {
		t.Errorf("min_version = %q, want TLSv1.2 from global", deref(web.TLS.MinVersion))
	}
	if web.TLS.ManagedBy != nil {
		t.Errorf("managed_by = %q, want null", deref(web.TLS.ManagedBy))
	}

	// Backends: one per use_backend plus the default. The ACL definitions
	// live in rules, never in both arrays.
	wantBackends := map[string]struct {
		kind       string
		conditions []string
	}{
		"app":      {vhosts.TargetUpstream, []string{"is_app"}},
		"wildcard": {vhosts.TargetUpstream, []string{"is_wild"}},
		"www":      {vhosts.TargetUpstream, []string{"is_reg"}},
		"fallback": {vhosts.TargetUpstream, []string{}},
	}
	if len(web.Backends) != len(wantBackends) {
		t.Fatalf("backends = %s, want %d", enginetest.JSON(t, web.Backends), len(wantBackends))
	}
	for _, b := range web.Backends {
		want, ok := wantBackends[b.Target]
		if !ok {
			t.Errorf("unexpected backend %q", b.Target)
			continue
		}
		if b.TargetKind != want.kind {
			t.Errorf("backend %q kind = %q, want %q", b.Target, b.TargetKind, want.kind)
		}
		if strings.Join(b.Conditions, ";") != strings.Join(want.conditions, ";") {
			t.Errorf("backend %q conditions = %v, want %v", b.Target, b.Conditions, want.conditions)
		}
		if b.Credentials {
			t.Errorf("backend %q published credentials", b.Target)
		}
	}

	// rules: the three ACL definitions, once each, under their name.
	rulesByName := map[string]string{}
	for _, r := range web.Rules {
		if r.Kind != "acl" {
			t.Errorf("rule kind = %q, want acl in a frontend that declared no defaults directive", r.Kind)
			continue
		}
		if r.Name == nil {
			t.Errorf("acl rule without a name: %+v", r)
			continue
		}
		rulesByName[*r.Name] = r.Verbatim
	}
	if len(rulesByName) != 3 {
		t.Errorf("rules = %s, want three ACL definitions", enginetest.JSON(t, web.Rules))
	}
	if got := rulesByName["is_app"]; got != "acl is_app  hdr(host) -i app.example.com" {
		t.Errorf("is_app rule = %q", got)
	}
}

func TestSecondFrontendOnTheSamePortIsNotDefault(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	first, second := decl(t, ans, 0), decl(t, ans, 1)
	if second.Order != 1 {
		t.Fatalf("order = %d, want 1 (declaration index in parse order)", second.Order)
	}
	firstPort443 := first.Listen[1]
	secondPort443 := second.Listen[0]
	if port(firstPort443.Port) != 443 || port(secondPort443.Port) != 443 {
		t.Fatalf("both frontends should bind 443: %+v / %+v", firstPort443, secondPort443)
	}
	if !firstPort443.Default {
		t.Error("the first declaration of :443 must be the default")
	}
	if secondPort443.Default {
		t.Error("the second declaration of :443 must not be default")
	}
}

// A listen section is both a frontend and a backend: its `server` lines are the
// backends, and the backend sections of the file are not entry points.
func TestListenCarriesItsOwnServers(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	metrics := decl(t, ans, 3)
	if metrics.Kind != "listen" {
		t.Errorf("kind = %q, want listen", metrics.Kind)
	}
	if len(metrics.Backends) != 1 {
		t.Fatalf("backends = %s, want one server", enginetest.JSON(t, metrics.Backends))
	}
	b := metrics.Backends[0]
	if b.Target != "127.0.0.1:9091" || b.TargetKind != vhosts.TargetStatic {
		t.Errorf("server = %+v, want a static 127.0.0.1:9091", b)
	}
	if !strings.Contains(b.Verbatim, "server stats") {
		t.Errorf("verbatim must keep the server name: %q", b.Verbatim)
	}
}

// No hostname is ever resolved: `server app2 app.internal:3000` in a backend
// section stays as written — and a backend section is not published at all,
// because a use_backend reference already names it.
func TestBackendSectionsAreNotVirtualHosts(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	out := enginetest.JSON(t, ans)
	if strings.Contains(out, "app.internal") {
		t.Error("a backend section's servers were published as virtual hosts")
	}
	if strings.Contains(out, "app1") {
		t.Error("a backend section's servers were published as virtual hosts")
	}
}

// An L4 frontend routing on SNI does not terminate TLS: tls.mode says so, and
// the name it matches on is still published.
func TestSniPassthrough(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	passthru := decl(t, ans, 2)
	if passthru.Layer != vhosts.LayerTCP {
		t.Errorf("layer = %q, want tcp", passthru.Layer)
	}
	if len(passthru.Names) != 1 || passthru.Names[0].Value != "secure.example.com" {
		t.Errorf("names = %s, want the SNI name", enginetest.JSON(t, passthru.Names))
	}
	if passthru.TLS == nil || passthru.TLS.Mode != vhosts.TLSModePassthrough {
		t.Fatalf("tls = %+v, want passthrough", passthru.TLS)
	}
	if passthru.TLS.Certificate != nil || passthru.TLS.KeyPresent != nil || passthru.TLS.MinVersion != nil {
		t.Errorf("a passthrough entry published certificate material: %s", enginetest.JSON(t, passthru.TLS))
	}
	if passthru.Rules[0].Kind != "tcp-request" {
		t.Errorf("rules = %s, want the tcp-request line published verbatim", enginetest.JSON(t, passthru.Rules))
	}
}

// `defaults` inheritance: an absent directive is not false, it is whatever the
// section inherits — and the value is published with the block it came from.
func TestDefaultsInheritance(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": `defaults tcp-default
    mode tcp

frontend l4
    bind :22

frontend explicit
    mode http
    bind :8080
	`,
	})
	if len(ans.gaps()) != 0 {
		t.Fatalf("unexpected gaps: %v", ans.gaps())
	}
	l4 := decl(t, ans, 0)
	if l4.Layer != vhosts.LayerTCP {
		t.Errorf("layer = %q, want tcp (the inherited mode)", l4.Layer)
	}
	found := false
	for _, r := range l4.Rules {
		if r.Kind != "defaults" {
			continue
		}
		found = true
		if r.Name == nil || *r.Name != "tcp-default" {
			t.Errorf("rule name = %v, want tcp-default", r.Name)
		}
		if r.Verbatim != "mode tcp" {
			t.Errorf("rule verbatim = %q, want %q", r.Verbatim, "mode tcp")
		}
	}
	if !found {
		t.Errorf("an inherited mode was published without its source block: %s", enginetest.JSON(t, l4.Rules))
	}

	explicit := decl(t, ans, 1)
	if explicit.Layer != vhosts.LayerHTTP {
		t.Errorf("layer = %q, want http", explicit.Layer)
	}
	for _, r := range explicit.Rules {
		if r.Kind == "defaults" {
			t.Errorf("a declared mode was published as inherited: %+v", r)
		}
	}
}

// haproxy's own default when nothing says otherwise is tcp. A section with no
// rule at all still publishes `rules: []`, never null: "this section decides
// nothing" and "nothing was parsed here" must not read the same.
func TestNoModeMeansTcp(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend bare\n    bind *:5672\n",
	})
	vh := decl(t, ans, 0)
	if vh.Layer != vhosts.LayerTCP {
		t.Errorf("layer = %q, want tcp", vh.Layer)
	}
	if vh.Rules == nil || len(vh.Rules) != 0 {
		t.Errorf("rules = %s, want []", enginetest.JSON(t, vh.Rules))
	}
	if vh.Backends == nil || vh.Names == nil || vh.Listen == nil {
		t.Errorf("names/listen/backends must be [] and never null: %s", enginetest.JSON(t, vh))
	}
}

// A match against a map file is not a list of names: the names are not in this
// declaration, and reading the map would re-implement the engine's matching.
func TestMapACLDoesNotBecomeNames(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": `frontend web
    mode http
    bind :80
    acl app hdr(host) -f /etc/haproxy/hosts.map
    use_backend app_be if app
	`,
	})
	vh := decl(t, ans, 0)
	if len(vh.Names) != 0 {
		t.Errorf("names = %s, want []: the matcher reads a map we did not read", enginetest.JSON(t, vh.Names))
	}
	if len(vh.Backends) != 1 {
		t.Fatalf("backends = %s", enginetest.JSON(t, vh.Backends))
	}
	if len(vh.Backends[0].Conditions) != 1 {
		t.Errorf("the condition must still be published verbatim: %+v", vh.Backends[0])
	}
	if !strings.Contains(enginetest.JSON(t, vh.Rules), "hosts.map") {
		t.Errorf("the ACL definition was dropped instead of published: %s", enginetest.JSON(t, vh.Rules))
	}
}

// A compound condition and an `unless` are not a set of names either: the
// backend answers for rows this parser cannot enumerate.
func TestCompoundAndNegativeConditionsAreNotNames(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": `frontend web
    mode http
    bind :80
    acl is_prod hdr(host) -i prod.example.com
    acl is_admin hdr(host) -i admin.example.com
    use_backend both if is_prod is_admin
    use_backend not_admin unless is_admin
    default_backend rest
	`,
	})
	vh := decl(t, ans, 0)
	if len(vh.Names) != 0 {
		t.Errorf("names = %s, want []", enginetest.JSON(t, vh.Names))
	}
	conds := map[string][]string{}
	for _, b := range vh.Backends {
		conds[b.Target] = b.Conditions
	}
	if len(conds["both"]) != 2 {
		t.Errorf("both conditions = %v, want both published", conds["both"])
	}
	if len(conds["not_admin"]) != 1 || !strings.HasPrefix(conds["not_admin"][0], "unless ") {
		t.Errorf("not_admin conditions = %v, want the polarity preserved", conds["not_admin"])
	}
}

// A port range is several listeners, bounded by the glob budget: a
// `bind :1-65535` typo must not allocate 65k rows.
func TestPortRange(t *testing.T) {
	b := budget()
	b.MaxGlobMatches = 4
	ans := parse(t, b, map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend web\n    mode http\n    bind :80-84\n",
	})
	if !ans.Budget {
		t.Fatal("no budget was hit: the cut must be reported as ours, not as the host's")
	}
	vh := decl(t, ans, 0)
	if len(vh.Listen) != 4 {
		t.Fatalf("listen = %s, want 4 rows", enginetest.JSON(t, vh.Listen))
	}
	for i, l := range vh.Listen {
		if port(l.Port) != 80+i {
			t.Errorf("listen[%d].port = %d, want %d", i, port(l.Port), 80+i)
		}
	}
}

func TestQuicBindIsUdp(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend h3\n    mode http\n    bind quic4@:443 ssl crt /etc/x.pem alpn h3\n",
	})
	vh := decl(t, ans, 0)
	if len(vh.Listen) != 1 {
		t.Fatalf("listen = %s", enginetest.JSON(t, vh.Listen))
	}
	if vh.Listen[0].Proto != "udp" || port(vh.Listen[0].Port) != 443 {
		t.Errorf("bind = %+v, want udp/443", vh.Listen[0])
	}
	if vh.Layer != vhosts.LayerHTTP {
		t.Errorf("layer = %q, want http: the mode decides, the transport does not", vh.Layer)
	}
}

func TestUnixSocketBind(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend api\n    mode http\n    bind /run/haproxy/api.sock\n",
	})
	vh := decl(t, ans, 0)
	if len(vh.Listen) != 1 {
		t.Fatalf("listen = %s", enginetest.JSON(t, vh.Listen))
	}
	l := vh.Listen[0]
	if l.Address != "" || l.Port != nil {
		t.Errorf("bind = %+v, want a null address and no port for a unix socket", l)
	}
	if deref(l.Socket) != "unix:/run/haproxy/api.sock" {
		t.Errorf("socket = %q", deref(l.Socket))
	}
}

// A bind haproxy itself would refuse is a parse finding with a line number, and
// the rest of the declaration still publishes.
func TestMalformedBindIsAGapNotACrash(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend web\n    mode http\n    bind 8080\n    bind :80\n",
	})
	if len(ans.gaps()) != 1 || ans.gaps()[0].Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("gaps = %+v, want one parse_error", ans.gaps())
	}
	if !strings.Contains(text(ans), "haproxy.cfg:3") {
		t.Errorf("gap = %q, want the file and line", text(ans))
	}
	vh := decl(t, ans, 0)
	if len(vh.Listen) != 1 || port(vh.Listen[0].Port) != 80 {
		t.Errorf("listen = %s, want the valid bind only", enginetest.JSON(t, vh.Listen))
	}
	if vh.Origin.Line != 1 {
		t.Errorf("origin.line = %d, want 1", vh.Origin.Line)
	}
	if findServer(t, ans, "haproxy:system").Outcome != vhosts.OutcomeUnparsable {
		t.Errorf("outcome = %q, want unparsable", findServer(t, ans, "haproxy:system").Outcome)
	}
}

// An empty ladder is an answer, not a failure: every configured path consulted
// and published as absent, no instances, no gaps.
func TestNoConfiguration(t *testing.T) {
	ans := parse(t, budget(), map[string]string{})
	if len(ans.Instances) != 0 {
		t.Errorf("instances = %d, want 0", len(ans.Instances))
	}
	if len(ans.gaps()) != 0 {
		t.Errorf("gaps = %v, want none: absence is not a failure", ans.gaps())
	}
	if len(ans.Sources) != 2 {
		t.Fatalf("sources = %s, want main and conf.d", enginetest.JSON(t, ans.Sources))
	}
	for _, s := range ans.Sources {
		if s.Outcome != vhosts.OutcomeAbsent {
			t.Errorf("outcome = %q for %q, want absent", s.Outcome, s.Path)
		}
	}
}

// conf.d is the layout, not a keyword: a host whose configuration is split in
// /etc/haproxy/conf.d is read too, and it can be the only file there is.
func TestConfD(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/conf.d/zz-app.cfg": "frontend app\n    mode http\n    bind :8080\n",
	})
	inst := findServer(t, ans, "haproxy:system")
	want := []string{"etc/haproxy/conf.d/zz-app.cfg"}
	if strings.Join(inst.ConfigPaths, ",") != strings.Join(want, ",") {
		t.Errorf("config_paths = %v, want %v", inst.ConfigPaths, want)
	}
	if len(inst.Declarations) != 1 {
		t.Errorf("declarations = %d, want 1", len(inst.Declarations))
	}
	// Both consulted, one absent and one read; the ledger is sorted by
	// (source, path), so the assertion looks the rows up rather than
	// assuming an order.
	outcomes := map[string]string{}
	for _, s := range ans.Sources {
		outcomes[s.Path] = s.Outcome
	}
	if outcomes["etc/haproxy/haproxy.cfg"] != vhosts.OutcomeAbsent ||
		outcomes["etc/haproxy/conf.d"] != vhosts.OutcomeRead {
		t.Errorf("sources = %s, want the main file absent and conf.d read", enginetest.JSON(t, ans.Sources))
	}
}

func TestConfDGlobBudget(t *testing.T) {
	b := budget()
	b.MaxGlobMatches = 2
	ans := parse(t, b, map[string]string{
		"/etc/haproxy/conf.d/a.cfg":       "frontend a\n    mode http\n    bind :80\n",
		"/etc/haproxy/conf.d/b.cfg":       "frontend b\n    mode http\n    bind :81\n",
		"/etc/haproxy/conf.d/c.cfg":       "frontend c\n    mode http\n    bind :82\n",
		"/etc/haproxy/conf.d/ignored.txt": "not a config",
	})
	if !ans.Budget {
		t.Fatal("no budget was hit: the cut must be reported as ours, not as the host's")
	}
	if !strings.Contains(text(ans), "our budget") {
		t.Errorf("gap = %q, must name our limit, not the host", text(ans))
	}
	if len(findServer(t, ans, "haproxy:system").Declarations) != 2 {
		t.Errorf("declarations = %d, want 2 published", len(findServer(t, ans, "haproxy:system").Declarations))
	}
}

func TestFileCountBudget(t *testing.T) {
	b := budget()
	b.MaxConfigFiles = 1
	ans := parse(t, b, map[string]string{
		"/etc/haproxy/haproxy.cfg":      "frontend web\n    mode http\n    bind :80\n",
		"/etc/haproxy/conf.d/later.cfg": "frontend later\n    mode http\n    bind :81\n",
	})
	if !ans.Budget {
		t.Fatal("no budget was hit: the cut must be reported as ours, not as the host's")
	}
	if len(findServer(t, ans, "haproxy:system").Declarations) != 1 {
		t.Errorf("the first file must still publish its declaration")
	}
}

// A file cut by our own byte budget is our limit, published as such — and the
// part we could read is still published.
func TestByteBudgetTruncation(t *testing.T) {
	b := budget()
	b.MaxConfigBytes = 120
	ans := parse(t, b, map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	if !ans.Budget {
		t.Fatal("no budget was hit: the cut must be reported as ours, not as the host's")
	}
	if !strings.Contains(text(ans), "our budget") {
		t.Errorf("gap = %q, must name our limit", text(ans))
	}
	var detail string
	for _, s := range ans.Sources {
		if s.Path == "etc/haproxy/haproxy.cfg" {
			detail = s.Detail
		}
	}
	if !strings.Contains(detail, "max_config_bytes=120") {
		t.Errorf("source detail = %q, want the truncation named", detail)
	}
}

// A declaration budget stops the ladder, and says so.
func TestDeclarationBudget(t *testing.T) {
	b := budget()
	b.MaxDeclarations = 1
	ans := parse(t, b, map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend a\n    mode http\n    bind :80\nfrontend b\n    mode http\n    bind :81\n",
	})
	if !ans.Budget {
		t.Fatal("no budget was hit: the cut must be reported as ours, not as the host's")
	}
	if len(findServer(t, ans, "haproxy:system").Declarations) != 1 {
		t.Errorf("declarations = %d, want 1", len(findServer(t, ans, "haproxy:system").Declarations))
	}
}

// A hardened /etc/haproxy (0750 root:haproxy) is a denial, not an absence: the
// host has a configuration and we could not read it.
func TestDeniedDirectoryIsNotAbsence(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits do not deny")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/haproxy/haproxy.cfg": "frontend web\n    mode http\n    bind :80\n",
	})
	if err := os.Chmod(dir+"/etc/haproxy", 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir+"/etc/haproxy", 0o755) })

	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	env := vhosts.NewEnv(root, config.Vhosts{Haproxy: config.VhostPaths{Main: mainPath}}, budget())
	insts := (&parser{}).Discover(env)
	if len(insts) != 1 {
		t.Fatalf("instances = %d, want 1: the host has a configuration we could not read", len(insts))
	}
	scope := env.Scope(insts[0])
	if err := (&parser{}).Parse(scope, insts[0]); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// Both consultations — the file and the conf.d directory behind it — are
	// the same finding, and it is denied, never absent: an absent answer would
	// read as "no haproxy here".
	denied := 0
	for _, s := range env.Sources() {
		switch s.Outcome {
		case vhosts.OutcomeDenied:
			denied++
		case vhosts.OutcomeAbsent, vhosts.OutcomeRead:
			t.Errorf("source %q is %q under a 0000 directory", s.Path, s.Outcome)
		}
	}
	if denied == 0 {
		t.Fatal("a denied configuration published nothing denied: it would read as 'no haproxy here'")
	}
	if got := scope.FinalOutcome(); got != vhosts.OutcomeDenied {
		t.Errorf("instance outcome = %q, want denied", got)
	}
}

// The audit file is archived and transmitted: a certificate path is a fact, a
// key byte is not. This test greps the marshalled answer rather than a named
// field, so a new field cannot quietly become an escape hatch.
func TestNoSecretReachesTheOutput(t *testing.T) {
	const (
		privateKey  = "-----BEGIN RSA PRIVATE KEY-----\nSENTINEL-KEY-abc123"
		password    = "SENTINEL-PASSWORD-def456"
		basicHeader = "SENTINEL-BASIC-cred789"
	)
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": `frontend web
    mode http
    bind :443 ssl crt /etc/haproxy/certs/site.pem
    http-request set-header Authorization "Basic ` + basicHeader + `"
    http-request redirect location https://user:` + password + `@internal.example.com/login
    acl app hdr(host) -i app.example.com
    use_backend app_be if app
`,
		"/etc/haproxy/certs/site.pem": privateKey,
		"/etc/haproxy/hosts.map":      "SENTINEL-MAP-elem000 app.example.com\n",
	})

	out := enginetest.JSON(t, ans)
	for _, secret := range []string{privateKey, password, basicHeader, "SENTINEL-MAP"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q leaked into the audit output:\n%s", secret, out)
		}
	}
	// The certificate path itself is a fact and must survive.
	if !strings.Contains(out, "/etc/haproxy/certs/site.pem") {
		t.Errorf("the configured certificate path disappeared:\n%s", out)
	}
	if !strings.Contains(out, "redacted@internal.example.com") {
		t.Errorf("the embedded credential was dropped rather than redacted:\n%s", out)
	}
	// An inline credential is redacted too: rules are verbatim, the credential
	// is not a fact (§6.15). Asserted on the parsed rule, not on the JSON, so
	// the escaping of a quote cannot hide a leak or a miss.
	asserted := false
	for _, inst := range ans.Instances {
		for _, vh := range inst.Declarations {
			for _, r := range vh.Rules {
				if r.Kind != "http-request" || !strings.Contains(r.Verbatim, "Authorization") {
					continue
				}
				asserted = true
				if r.Verbatim != `http-request set-header Authorization "redacted"` {
					t.Errorf("authorization rule = %q, want the value redacted and the shape kept", r.Verbatim)
				}
			}
		}
	}
	if !asserted {
		t.Errorf("the Authorization header line was not published at all")
	}
	// The key file was never opened: sources[] names configuration only.
	for _, s := range ans.Sources {
		if s.Path == "etc/haproxy/certs/site.pem" {
			t.Errorf("the key file was consulted: %s", enginetest.JSON(t, s))
		}
	}
}

// The unit's -f list lives in ExecStart, which §6.1 refuses to publish: the
// refusal is published instead of a guessed enabled flag — and only when the
// unit exists, because a row about a file that is not there would describe the
// host's layout wrongly.
func TestEnabledIsNullAndTheRefusalIsNamed(t *testing.T) {
	const unit = "/etc/systemd/system/haproxy.service"
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
		unit:                       "[Service]\nExecStart=/usr/sbin/haproxy -f /etc/haproxy/haproxy.cfg\n",
	})
	var systemd *vhosts.Source
	for i := range ans.Sources {
		if ans.Sources[i].Source == vhosts.SourceSystemd {
			systemd = &ans.Sources[i]
		}
	}
	if systemd == nil {
		t.Fatal("the ExecStart refusal was not published in sources[]")
	}
	if systemd.Outcome != vhosts.OutcomeNotAttempted || systemd.Path != "etc/systemd/system/haproxy.service" {
		t.Errorf("source = %+v, want a not_attempted row naming the unit", systemd)
	}
	if !strings.Contains(systemd.Detail, "ExecStart") {
		t.Errorf("detail = %q, must name where the -f list lives", systemd.Detail)
	}
	// The flag is null with or without a unit: the -f list may come from a
	// container entrypoint or a hand-run command just as well.
	for _, vh := range findServer(t, ans, "haproxy:system").Declarations {
		if vh.Enabled != nil {
			t.Errorf("%s: enabled = %v, want null", vh.Names, *vh.Enabled)
		}
	}
}

// Without a unit there is nothing to report about one, and `enabled` is still
// null: the absence of a unit is not evidence of an activation list.
func TestNoUnitPublishesNoRefusal(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": fullConfig,
	})
	for _, s := range ans.Sources {
		if s.Source == vhosts.SourceSystemd {
			t.Fatalf("a systemd row was published for a unit that does not exist: %+v", s)
		}
	}
}

// A directive before any section means the file is not what haproxy would
// accept; the count is published and the rest of the file still parses.
func TestOrphanDirective(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": "mode http\nfrontend web\n    bind :80\n",
	})
	if len(ans.gaps()) != 1 || ans.gaps()[0].Outcome != vhosts.OutcomeUnparsable {
		t.Fatalf("gaps = %+v, want one parse_error", ans.gaps())
	}
	if findServer(t, ans, "haproxy:system").Outcome != vhosts.OutcomeUnparsable {
		t.Errorf("outcome = %q, want unparsable", findServer(t, ans, "haproxy:system").Outcome)
	}
	if len(findServer(t, ans, "haproxy:system").Declarations) != 1 {
		t.Errorf("the valid section must still publish")
	}
}

// Comments, quoting and continuations are the lexer's job; each of them has a
// way of eating the rest of the file if it is wrong.
func TestLexerEdges(t *testing.T) {
	ans := parse(t, budget(), map[string]string{
		"/etc/haproxy/haproxy.cfg": `# a comment at column 0
frontend web # trailing comment
    mode http
    bind *:80
    bind *:8080 # another
    http-request set-header X-Path "/a/#b"
    acl app hdr(host) -i app.example.com
    use_backend app_be \
        if app
`,
	})
	if len(ans.gaps()) != 0 {
		t.Fatalf("gaps = %v, want none", ans.gaps())
	}
	vh := decl(t, ans, 0)
	if len(vh.Listen) != 2 {
		t.Fatalf("listen = %s, want both binds", enginetest.JSON(t, vh.Listen))
	}
	for _, r := range vh.Rules {
		if r.Kind == "acl" && strings.HasSuffix(r.Verbatim, "if") {
			t.Errorf("the continuation was not joined: %q", r.Verbatim)
		}
	}
	// A `#` inside a quoted argument is not a comment.
	if !strings.Contains(enginetest.JSON(t, vh.Rules), "/a/#b") {
		t.Errorf("a quoted fragment was treated as a comment: %s", enginetest.JSON(t, vh.Rules))
	}
	// A trailing comment after a directive name must not become an argument.
	if len(vh.Backends) != 1 || vh.Backends[0].Target != "app_be" {
		t.Errorf("backends = %s, want app_be without a comment as an argument", enginetest.JSON(t, vh.Backends))
	}
	if len(vh.Names) != 1 || vh.Names[0].Value != "app.example.com" {
		t.Errorf("names = %s, want the acl resolved through the continuation", enginetest.JSON(t, vh.Names))
	}
}

// Determinism: two runs of the same file are byte-identical, whatever the map
// iteration inside the parser did.
func TestDeterministicOutput(t *testing.T) {
	files := map[string]string{"/etc/haproxy/haproxy.cfg": fullConfig}
	first := enginetest.JSON(t, parse(t, budget(), files))
	for i := 0; i < 5; i++ {
		again := enginetest.JSON(t, parse(t, budget(), files))
		if again != first {
			t.Fatalf("run %d differs:\n%s\n---\n%s", i, first, again)
		}
	}
}
