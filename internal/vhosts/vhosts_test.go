package vhosts_test

import (
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
)

// The model is the contract five parser packages write against, so its tests are
// about the contract and not about any grammar: the matcher vocabulary, the sort
// order every engine inherits, the dedup that makes sites-enabled and
// sites-available one declaration, and the budget that reads nothing rather than
// reading unbounded.

func TestClassifyName(t *testing.T) {
	cases := map[string]vhosts.NameKind{
		"app.example.com":   vhosts.KindExact,
		"*.example.com":     vhosts.KindWildcardStart,
		"*.internal":        vhosts.KindWildcardStart,
		"mail.*":            vhosts.KindWildcardEnd,
		"app.*.example.com": vhosts.KindWildcardInfix,
		"~^www\\d+\\.":      vhosts.KindRegex,
		"^/api":             vhosts.KindRegex,
		"_":                 vhosts.KindDiscard,
		"*":                 vhosts.KindAny,
		"":                  vhosts.KindAny,
	}
	for in, want := range cases {
		if got := vhosts.ClassifyName(in); got != want {
			t.Fatalf("ClassifyName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParsePort(t *testing.T) {
	for _, in := range []string{"80", "443", "65535"} {
		p := vhosts.ParsePort(in)
		if p == nil || *p == 0 {
			t.Fatalf("ParsePort(%q) = %v", in, p)
		}
	}
	// 0 would read as a port and be wrong, which is the guess §1.3 forbids.
	for _, in := range []string{"", "http", "0", "70000", "-1", "80/tcp"} {
		if p := vhosts.ParsePort(in); p != nil {
			t.Fatalf("ParsePort(%q) = %d, want null", in, *p)
		}
	}
}

func TestMergeSortsDedupesAndRecounts(t *testing.T) {
	scans := []vhosts.Scan{
		{
			Servers: []vhosts.Server{{
				ID:          "nginx:system",
				Engine:      vhosts.EngineNginx,
				Instance:    "system",
				ConfigPaths: []string{"etc/nginx/z.conf", "etc/nginx/a.conf", "etc/nginx/a.conf"},
			}},
			VirtualHosts: []vhosts.VirtualHost{
				{Server: "nginx:system", Order: 2, Origin: vhosts.Origin{Path: "b.conf", Line: vhosts.Ptr(4)}},
				{
					Server: "nginx:system", Order: 1,
					Origin: vhosts.Origin{Path: "a.conf", Line: vhosts.Ptr(9)},
					Names: []vhosts.Name{
						{Value: "zeta.example.com", Kind: vhosts.KindExact},
						{Value: "alpha.example.com", Kind: vhosts.KindExact},
						{Value: "alpha.example.com", Kind: vhosts.KindExact},
					},
				},
			},
			Sources: []vhosts.Source{
				{Source: "config", Path: "b.conf", Outcome: vhosts.OutcomeRead},
				{Source: "config", Path: "a.conf", Outcome: vhosts.OutcomeRead},
			},
			Notes: []string{"second note", "first note"},
		},
		{
			// Another engine consulted the same path: one row, not two.
			Sources: []vhosts.Source{{Source: "config", Path: "a.conf", Outcome: vhosts.OutcomeAbsent}},
			Notes:   []string{"first note"},
		},
	}

	d := vhosts.Merge(scans...)

	if len(d.Servers) != 1 {
		t.Fatalf("servers = %+v", d.Servers)
	}
	sv := d.Servers[0]
	if len(sv.ConfigPaths) != 2 || sv.ConfigPaths[0] != "etc/nginx/a.conf" || sv.ConfigPaths[1] != "etc/nginx/z.conf" {
		t.Fatalf("config_paths = %v, want sorted and deduplicated", sv.ConfigPaths)
	}
	if sv.Declarations != 2 {
		t.Fatalf("declarations = %d, want the number of published rows", sv.Declarations)
	}

	// (server, order, origin.path, origin.line): order 1 before order 2.
	if len(d.VirtualHosts) != 2 {
		t.Fatalf("virtual hosts = %+v", d.VirtualHosts)
	}
	if d.VirtualHosts[0].Order != 1 || d.VirtualHosts[1].Order != 2 {
		t.Fatalf("virtual hosts are not sorted by order: %+v", d.VirtualHosts)
	}
	names := d.VirtualHosts[0].Names
	if len(names) != 2 || names[0].Value != "alpha.example.com" || names[1].Value != "zeta.example.com" {
		t.Fatalf("names = %+v, want sorted and deduplicated", names)
	}
	if d.VirtualHosts[0].Listen == nil || d.VirtualHosts[0].Backends == nil || d.VirtualHosts[0].Rules == nil {
		t.Fatalf("a published vhost must carry empty arrays, not nulls: %+v", d.VirtualHosts[0])
	}

	if len(d.Sources) != 2 {
		t.Fatalf("sources = %+v, want one row per (source, path)", d.Sources)
	}
	if d.Sources[0].Path != "a.conf" || d.Sources[1].Path != "b.conf" {
		t.Fatalf("sources are not sorted: %+v", d.Sources)
	}
	// The first row wins the dedup, so the engine order decides — which is the
	// property that keeps two runs byte-identical.
	if d.Sources[0].Outcome != vhosts.OutcomeRead {
		t.Fatalf("dedup kept the wrong row: %+v", d.Sources[0])
	}

	if d.Providers == nil {
		t.Fatal("providers must be an array, never null")
	}
}

func TestMergeNotesAreDeduplicatedInFirstSeenOrder(t *testing.T) {
	scans := []vhosts.Scan{
		{Notes: []string{"b", "a"}},
		{Notes: []string{"a", "c"}},
	}
	merged := vhosts.Merge(scans...)
	got := merged.Notes
	want := []string{"b", "a", "c"}
	if len(got) != len(want) {
		t.Fatalf("notes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("notes[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// TestSessionWithoutBudgetReadsNothing is §1.4's floor: a context that carries
// no keywords.yaml must read nothing and say so, never fall back to an unbounded
// read.
func TestSessionWithoutBudgetReadsNothing(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/etc/apache2/apache2.conf": "Listen 80\n"})
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	ctx.Config = nil

	s := vhosts.NewSession(ctx, vhosts.EngineApache, config.VhostPaths{Main: []string{"/etc/apache2/apache2.conf"}})
	f, out := s.Read("/etc/apache2/apache2.conf")
	if out != vhosts.OutcomeNotAttempted || f != nil {
		t.Fatalf("Read without a budget = (%v, %q), want (nil, not_attempted)", f, out)
	}
	scan := s.Finish()
	if len(scan.Sources) != 1 || scan.Sources[0].Outcome != vhosts.OutcomeNotAttempted {
		t.Fatalf("sources = %+v", scan.Sources)
	}
	if scan.Sources[0].Detail == nil || *scan.Sources[0].Detail == "" {
		t.Fatal("a path we did not read must say why")
	}
}

func TestPathsForAnswersPerEngine(t *testing.T) {
	v := config.Vhosts{
		Nginx:   config.VhostPaths{Main: []string{"/etc/nginx/nginx.conf"}},
		Apache:  config.VhostPaths{Main: []string{"/etc/apache2/apache2.conf"}},
		Haproxy: config.VhostPaths{Main: []string{"/etc/haproxy/haproxy.cfg"}},
		Caddy:   config.VhostPaths{Autosave: []string{"/var/lib/caddy/autosave.json"}, Caddyfile: []string{"/etc/caddy/Caddyfile"}},
		Traefik: config.VhostPaths{Static: []string{"/etc/traefik/traefik.yml"}},
	}
	for e, want := range map[vhosts.Engine]string{
		vhosts.EngineNginx:   "/etc/nginx/nginx.conf",
		vhosts.EngineApache:  "/etc/apache2/apache2.conf",
		vhosts.EngineHaproxy: "/etc/haproxy/haproxy.cfg",
		vhosts.EngineTraefik: "/etc/traefik/traefik.yml",
	} {
		got := vhosts.PathsFor(v, e).Loaded()
		if len(got) != 1 || got[0] != want {
			t.Fatalf("PathsFor(%s) = %v, want [%s]", e, got, want)
		}
	}
	// Caddy names two ladders: the loaded configuration and the declaration.
	if got := vhosts.PathsFor(v, vhosts.EngineCaddy).Loaded(); len(got) != 2 {
		t.Fatalf("PathsFor(caddy) = %v, want autosave + Caddyfile", got)
	}
}
