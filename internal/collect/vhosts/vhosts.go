// Package vhosts is the collector: it asks the five registered engine parsers
// for this host's declarations and publishes one answer (SPECS.md §6.22).
//
// The package is deliberately thin. Everything that could differ between two
// engines lives in the model (internal/vhosts): the payload shape, the shared
// budgets, the sources[] vocabulary, the sort order and the status rule. This
// file only wires the parsers, merges their answers and turns the gaps into a
// status, which is what lets an engine land as one package plus one keywords
// sub-block (AGENTS.md).
//
// The five parsers are blank-imported here, not in internal/collect/all, so the
// registry of one collector is one file: an engine branch never edits a shared
// list.
package vhosts

import (
	"fmt"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"

	// The five engine parsers. Each registers itself from init(); removing one
	// line removes one engine from every audit, which is why a test asserts
	// all five are present rather than trusting the imports.
	_ "github.com/athoune/perquisition/internal/vhosts/apache"
	_ "github.com/athoune/perquisition/internal/vhosts/caddy"
	_ "github.com/athoune/perquisition/internal/vhosts/haproxy"
	_ "github.com/athoune/perquisition/internal/vhosts/nginx"
	_ "github.com/athoune/perquisition/internal/vhosts/traefik"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "vhosts",
		Summary: "Web servers and proxies: declared virtual hosts, listeners, backends, TLS",
		// The whole answer is a file read, so a mounted image answers
		// everything — enabled included, wherever activation is a file
		// (§6.22).
		RuntimeOnly: false,
		// caddy's autosave.json is 0600 and haproxy's directory is sometimes
		// 0750 root:haproxy: the full answer needs root, and the collector
		// degrades with a named path in sources[] instead (SPECS.md §7).
		Privileged: true,
		Priority:   50,
	}
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	var scans []vhosts.Scan
	for _, p := range vhosts.Parsers() {
		paths := config.VhostPaths{}
		if ctx.Config != nil {
			paths = vhosts.PathsFor(ctx.Config.Vhosts, p.Engine())
		}
		s := vhosts.NewSession(ctx, p.Engine(), paths)
		p.Collect(ctx, s)
		scans = append(scans, s.Finish())
	}

	merged := vhosts.Merge(scans...)
	res := status(merged)
	res.Data = merged.Data()
	for _, n := range merged.Notes {
		res.Notes = append(res.Notes, engine.Note{Message: n})
	}
	return res
}

// status applies §6.22's rule: ok when every configured path answered and every
// declaration parsed; partial/incomplete_data when a file was denied or
// unparsable, or when a path was not attempted at all. `ok` with an empty
// inventory is a real answer — "every path in the ladder was consulted and this
// host declares no virtual host" — while a skeleton engine is a gap named as
// ours, never as an empty host.
func status(s vhosts.Scan) *engine.Result {
	var reasons []string
	for _, b := range []struct {
		outcome vhosts.Outcome
		why     string
	}{
		{vhosts.OutcomeNotAttempted, "not attempted"},
		{vhosts.OutcomeDenied, "denied"},
		{vhosts.OutcomeUnparsable, "unparsable"},
		{vhosts.OutcomeFailed, "failed"},
	} {
		n := 0
		for _, src := range s.Sources {
			if src.Outcome == b.outcome {
				n++
			}
		}
		if n > 0 {
			reasons = append(reasons, fmt.Sprintf("%d configuration path(s) %s", n, b.why))
		}
	}
	if len(reasons) == 0 {
		return engine.OK(nil)
	}
	return engine.Partial(engine.CodeIncomplete,
		strings.Join(reasons, ", ")+": the virtual host inventory is a lower bound", nil)
}
