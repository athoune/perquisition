package vhosts

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	model "github.com/athoune/perquisition/internal/vhosts"
)

// TestEveryEngineHasAParser is the guard rail the blank imports cannot give:
// dropping one of the five lines in vhosts.go would silently remove an engine
// from every audit, and "no nginx here" would then be a lie the collector tells
// itself.
func TestEveryEngineHasAParser(t *testing.T) {
	parsers := model.Parsers()
	if len(parsers) != len(model.Engines) {
		t.Fatalf("%d parsers registered for %d engines: %v", len(parsers), len(model.Engines), model.Engines)
	}
	for i, p := range parsers {
		if p.Engine() != model.Engines[i] {
			t.Fatalf("parser %d answers for %q, want %q (the order must not depend on import order)",
				i, p.Engine(), model.Engines[i])
		}
	}
}

// TestEmptyRootIsPartial names the current state of the batch: apache answers,
// and the four skeletons are a gap named as ours. This test changes when the
// fourth engine lands, and that is the point — it is the one place that records
// how complete the collector is.
func TestEmptyRootIsPartial(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})

	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial while four engines are skeletons", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("error = %+v, want incomplete_data", res.Error)
	}
	if !strings.Contains(res.Error.Message, "not attempted") {
		t.Fatalf("the message must name the gap, got %q", res.Error.Message)
	}

	d, ok := res.Data.(model.Data)
	if !ok {
		t.Fatalf("data has type %T, want the model's Data", res.Data)
	}
	if d.Servers == nil || d.VirtualHosts == nil || d.Providers == nil || d.Sources == nil {
		t.Fatalf("every array must be present, never null: %s", enginetest.JSON(t, d))
	}
	if len(d.VirtualHosts) != 0 {
		t.Fatalf("an empty root declares no virtual host, got %d", len(d.VirtualHosts))
	}

	// The apache ladder was consulted and every path is genuinely absent; the
	// four skeletons say not_attempted instead, which is the difference
	// between "there is nothing" and "I did not look" (§1.3).
	outcomes := map[string]model.Outcome{}
	for _, src := range d.Sources {
		outcomes[src.Path] = src.Outcome
	}
	if got := outcomes["etc/apache2/apache2.conf"]; got != model.OutcomeAbsent {
		t.Fatalf("etc/apache2/apache2.conf = %q, want absent", got)
	}
	for _, p := range []string{
		"etc/nginx/nginx.conf",
		"etc/haproxy/haproxy.cfg",
		"etc/caddy/Caddyfile",
		"etc/traefik/traefik.yml",
	} {
		if got := outcomes[p]; got != model.OutcomeNotAttempted {
			t.Fatalf("%s = %q, want not_attempted (that engine is a skeleton)", p, got)
		}
	}
}

// TestStatusRule pins §6.22's status sentence without a host: every path
// consulted and absent is ok, because "this host declares no vhost" is an
// answer; any refusal or non-attempt is partial.
func TestStatusRule(t *testing.T) {
	absent := model.Scan{Sources: []model.Source{
		{Source: model.SourceConfig, Path: "etc/nginx/nginx.conf", Outcome: model.OutcomeAbsent},
		{Source: model.SourceConfig, Path: "etc/apache2/apache2.conf", Outcome: model.OutcomeAbsent},
	}}
	if res := status(absent); res.Status != engine.StatusOK {
		t.Fatalf("all-absent = %s (%+v), want ok", res.Status, res.Error)
	}

	for _, outcome := range []model.Outcome{
		model.OutcomeNotAttempted,
		model.OutcomeDenied,
		model.OutcomeUnparsable,
		model.OutcomeFailed,
	} {
		s := model.Scan{Sources: []model.Source{
			{Source: model.SourceConfig, Path: "etc/apache2/apache2.conf", Outcome: model.OutcomeRead},
			{Source: model.SourceConfig, Path: "etc/apache2/sites-enabled/app.conf", Outcome: outcome},
		}}
		res := status(s)
		if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeIncomplete {
			t.Fatalf("%s = %s (%+v), want partial/incomplete_data", outcome, res.Status, res.Error)
		}
	}
}

// TestEndToEndDebian runs the collector, not the parser: one apache declaration
// must reach the payload through the registry, the session and the merge.
func TestEndToEndDebian(t *testing.T) {
	files := map[string]string{
		"/etc/apache2/apache2.conf": "Listen 80\nIncludeOptional sites-enabled/*\n",
		"/etc/apache2/sites-enabled/app.conf": `<VirtualHost *:80>
	ServerName app.example.com
	DocumentRoot /srv/app
</VirtualHost>
`,
	}
	dir := enginetest.Tree(t, files)
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})

	d := res.Data.(model.Data)
	if len(d.Servers) != 1 || d.Servers[0].ID != "apache:system" {
		t.Fatalf("servers = %s", enginetest.JSON(t, d.Servers))
	}
	if d.Servers[0].Declarations != 1 || len(d.VirtualHosts) != 1 {
		t.Fatalf("declarations = %d, virtual hosts = %d", d.Servers[0].Declarations, len(d.VirtualHosts))
	}
	vh := d.VirtualHosts[0]
	if len(vh.Names) != 1 || vh.Names[0].Value != "app.example.com" {
		t.Fatalf("names = %+v", vh.Names)
	}
	if vh.Enabled == nil || !*vh.Enabled {
		t.Fatalf("enabled = %v", vh.Enabled)
	}

	// Apache answered; the four skeletons are why this is partial.
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
}

// TestOfflineAnswersTheSame is §6.22's promise: the whole answer is a file read,
// so a mounted image gives the same declarations, enabled included.
func TestOfflineAnswersTheSame(t *testing.T) {
	files := map[string]string{
		"/etc/apache2/apache2.conf": "Listen 443 https\nIncludeOptional sites-enabled/*\n",
		"/etc/apache2/sites-enabled/app.conf": `<VirtualHost *:443>
	ServerName app.example.com
	SSLEngine on
</VirtualHost>
`,
	}
	dir := enginetest.Tree(t, files)
	live := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	offline := enginetest.Run(t, &collector{}, dir, enginetest.Options{Offline: true})

	if got, want := enginetest.JSON(t, offline.Data), enginetest.JSON(t, live.Data); got != want {
		t.Fatalf("offline differs from live:\noffline: %s\nlive:    %s", got, want)
	}
}
