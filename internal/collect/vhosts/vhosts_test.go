package vhosts

import (
	"os"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
)

func dataOf(t *testing.T, res *engine.Result) vhosts.Data {
	t.Helper()
	data, ok := res.Data.(vhosts.Data)
	if !ok {
		t.Fatalf("data is %T, want vhosts.Data", res.Data)
	}
	return data
}

// TestEmptyHostIsOKWithEveryLadderConsulted: "no web server here" is an answer,
// not a skip, and every entry point must be named absent (§6.22 status rule).
func TestEmptyHostIsOKWithEveryLadderConsulted(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	data := dataOf(t, res)
	if len(data.Servers) != 0 || len(data.VirtualHosts) != 0 {
		t.Fatalf("data = %+v", data)
	}
	if len(data.Providers) != 0 || data.Providers == nil {
		t.Fatalf("providers = %#v, want an empty array", data.Providers)
	}
	// No engine may be missing from the ladder, and nothing may be read on an
	// empty host: the count grows as engines are implemented (haproxy adds its
	// conf.d directory), so the assertion is a floor plus the outcome, never a
	// magic number that an engine branch would have to edit.
	absent := 0
	for _, s := range data.Sources {
		if s.Outcome != vhosts.OutcomeAbsent {
			t.Errorf("source %q = %q on an empty host, want absent", s.Path, s.Outcome)
		}
		absent++
	}
	if absent < 5 {
		t.Fatalf("only %d path(s) consulted: an engine ladder is missing: %+v", absent, data.Sources)
	}
}

func TestImplementedEngineIsOK(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server {
        listen 80;
        server_name app.example.com;
    }
}
`,
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	data := dataOf(t, res)
	if len(data.Servers) != 1 || data.Servers[0].ID != "nginx:system" {
		t.Fatalf("servers = %+v", data.Servers)
	}
	if len(data.VirtualHosts) != 1 || data.VirtualHosts[0].Server != "nginx:system" {
		t.Fatalf("vhosts = %+v", data.VirtualHosts)
	}
	assertRootRelative(t, data)
}

// assertRootRelative is the contract §6.22 spells once: every path this
// collector publishes is relative to the audited root, with no leading slash.
// It is asserted here rather than in each engine's tests so the next parser
// cannot reintroduce the ambiguity — and a leading slash is not cosmetic: it
// invites a consumer to open the operator's machine instead of the tree.
func assertRootRelative(t *testing.T, data vhosts.Data) {
	t.Helper()
	check := func(where, p string) {
		if p != "" && strings.HasPrefix(p, "/") {
			t.Errorf("%s = %q: paths are root-relative, no leading slash", where, p)
		}
	}
	for _, s := range data.Servers {
		for _, p := range s.ConfigPaths {
			check("config_paths[]", p)
		}
	}
	for _, v := range data.VirtualHosts {
		check("origin.path", v.Origin.Path)
		check("origin.realpath", v.Origin.Realpath)
	}
	for _, s := range data.Sources {
		check("sources[].path", s.Path)
	}
}

// TestUnwrittenEngineForcesPartial is §6.18's absence-of-evidence rule applied
// to a configuration source: a host whose apache vhosts this build cannot read
// must not look like a host without apache.
func TestUnwrittenEngineForcesPartial(t *testing.T) {
	// Every engine gets a configuration, so whichever parsers this build still
	// lacks report themselves. The assertion is the invariant, not a snapshot
	// of which engine is a stub: a parser that is not written makes the host
	// partial and names itself — and the day the last one lands, this test
	// asserts the same thing about an empty set.
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nginx/nginx.conf":     "http { server { listen 80; } }\n",
		"/etc/apache2/apache2.conf": "Listen 80\n",
		"/etc/haproxy/haproxy.cfg":  "frontend web\n    bind :80\n",
		"/etc/caddy/Caddyfile":      "example.com {\n}\n",
		"/etc/traefik/traefik.yml":  "entryPoints:\n  web:\n    address: \":80\"\nproviders:\n  file:\n    directory: /etc/traefik/conf\n",
		"/etc/traefik/conf/app.yml": "http:\n  routers:\n    app:\n      rule: 'Host(\"app.example.com\")'\n      service: app\n  services:\n    app:\n      loadBalancer:\n        servers: [{url: \"http://127.0.0.1:3000\"}]\n",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	data := dataOf(t, res)

	unwritten := map[string]bool{}
	for _, s := range data.Sources {
		if s.Outcome == vhosts.OutcomeNotAttempted {
			unwritten[s.Path] = true
		}
	}
	if len(unwritten) == 0 {
		if res.Status != engine.StatusOK {
			t.Fatalf("no stub reported and status = %s (%v)", res.Status, res.Error)
		}
		return
	}
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeNotImplemented {
		t.Fatalf("status = %s error = %+v, want partial/not_implemented", res.Status, res.Error)
	}
	if len(data.Servers) == 0 {
		t.Fatal("no server row: the engines that answered must still be published")
	}
}

func TestTruncatedReadIsPartialAndNamesTheBudget(t *testing.T) {
	// A comment longer than max_config_bytes: the parser never reaches the
	// server block, and the audit must say the cap is ours.
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nginx/nginx.conf": "# " + strings.Repeat("x", 70<<10) + "\nhttp { server { listen 80; } }\n",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeBudget {
		t.Fatalf("error = %+v", res.Error)
	}
}

func TestRefusedFileIsPartialWithPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 000 file; the degradation needs an unprivileged probe")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nginx/nginx.conf": "http { }\n",
	})
	if err := os.Chmod(dir+"/etc/nginx/nginx.conf", 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("error = %+v", res.Error)
	}
	data := dataOf(t, res)
	found := false
	for _, s := range data.Sources {
		if s.Path == "etc/nginx/nginx.conf" && s.Outcome == vhosts.OutcomeDenied {
			found = true
		}
	}
	if !found {
		t.Fatalf("refused path not named in sources[]: %+v", data.Sources)
	}
}

// TestNoHostnameIsResolved is the contract's cheapest proof: a hostname target
// stays a hostname, and nothing in the payload looks like a resolved address.
func TestNoHostnameIsResolved(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/nginx/nginx.conf": `
http {
    server {
        listen 80;
        server_name app.example.com;
        location / { proxy_pass http://backend.internal; }
    }
}
`,
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	data := dataOf(t, res)
	b := data.VirtualHosts[0].Backends[0]
	if b.Target != "http://backend.internal" || b.TargetKind != vhosts.TargetHostname {
		t.Fatalf("backend = %+v", b)
	}
}

// A stat that refuses says nothing about the file: it refuses when an
// *ancestor* denies traversal. /root/.config/caddy/autosave.json is on every
// caddy ladder, /root is 0700 on every stock host, and the old code took that
// refusal for presence — so a non-root audit of Debian without caddy published
// a caddy instance nobody could verify and reported `partial` for it. The row
// keeps the refusal; the instance does not get built from it.
func TestUnreachableHomeIsNotAPresentEngine(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root walks every directory; the refusal needs an unprivileged probe")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/root/.config/caddy/autosave.json": "{}",
	})
	if err := os.Chmod(dir+"/root", 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// Restore before TempDir cleanup: RemoveAll needs to read the directory,
	// and a 000 mode would fail the *cleanup*, not the assertion.
	t.Cleanup(func() { _ = os.Chmod(dir+"/root", 0o755) })

	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v): nothing here says caddy is installed — a home "+
			"we may not enter is not an engine", res.Status, res.Error)
	}
	data := dataOf(t, res)

	for _, srv := range data.Servers {
		if srv.Engine == vhosts.EngineCaddy {
			t.Fatalf("servers = %+v: an instance was built from a refusal that proves nothing",
				data.Servers)
		}
	}

	row := sourceAt(t, data, "root/.config/caddy/autosave.json")
	if row.Outcome != vhosts.OutcomeDenied {
		t.Errorf("outcome = %s, want %s: we were refused, and sources[] says so",
			row.Outcome, vhosts.OutcomeDenied)
	}
	if !strings.Contains(row.Detail, "could not be stat'ed either") {
		t.Errorf("detail = %q, want what the refusal does not prove", row.Detail)
	}
}

// The other half of the same rule, so the fix cannot over-correct: a caddy
// whose *directory* answers is a caddy that exists, and §7's row says that
// refusal is `partial`.
func TestEngineDirectoryThatAnswersIsStillDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root walks every directory; the refusal needs an unprivileged probe")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/var/lib/caddy/.config/caddy/autosave.json": `{"apps":{}}`,
	})
	if err := os.Chmod(dir+"/var/lib/caddy", 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir+"/var/lib/caddy", 0o755) })

	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusPartial || res.Error == nil ||
		res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied: /var/lib/caddy exists, "+
			"we may not enter it, so the engine is present", res.Status, res.Error)
	}

	data := dataOf(t, res)
	found := false
	for _, srv := range data.Servers {
		if srv.Engine == vhosts.EngineCaddy {
			found = true
		}
	}
	if !found {
		t.Errorf("servers = %+v, want the caddy instance", data.Servers)
	}

	row := sourceAt(t, data, "var/lib/caddy/.config/caddy/autosave.json")
	if strings.Contains(row.Detail, "could not be stat'ed either") {
		t.Errorf("detail = %q: that directory *was* stat'ed", row.Detail)
	}
}

// sourceAt returns one row of sources[] by path, failing the test when it is
// missing — every assertion below is about a path the collector must have
// recorded, whatever it decided about it.
func sourceAt(t *testing.T, d vhosts.Data, path string) *vhosts.Source {
	t.Helper()
	for i := range d.Sources {
		if d.Sources[i].Path == path {
			return &d.Sources[i]
		}
	}
	t.Fatalf("sources = %+v, want %q", d.Sources, path)
	return nil
}
