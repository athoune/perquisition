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
