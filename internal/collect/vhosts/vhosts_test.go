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

// TestEmptyRootIsPartial names the current state of the batch: every engine is a
// skeleton, and each one is a gap named as ours rather than a comment on the
// host. This test changes when the parsers land, and that is the point — it is
// the one place that records how complete the collector is.
func TestEmptyRootIsPartial(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})

	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial while every engine is a skeleton", res.Status)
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
	if len(d.Servers) != 0 || len(d.VirtualHosts) != 0 {
		t.Fatalf("an engine we did not look at must publish no server: %s", enginetest.JSON(t, d))
	}

	// Every configured path of every engine appears, as not_attempted: that is
	// the difference between "there is nothing" and "I did not look" (§1.3).
	outcomes := map[string]model.Outcome{}
	for _, src := range d.Sources {
		outcomes[src.Path] = src.Outcome
	}
	for _, p := range []string{
		"etc/apache2/apache2.conf",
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
