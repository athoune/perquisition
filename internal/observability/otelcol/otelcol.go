// Package otelcol is the `Otelcol` half of the `observability` collector
// (SPECS.md §6.30): the grammar that reads YAML whose service.pipelines is the explicit edge list, receivers the inputs and exporters the outputs.
//
// It is a parser registered from init(), so the collector, the model and the
// ladder in keywords.yaml are written once and this package owns everything
// between them. Until it lands, Parse answers ErrNotAttempted and the platform
// publishes `partial` naming the engine — never a host without agents.
package otelcol

import (
	"github.com/athoune/perquisition/internal/observability"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineOtelcol }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Otelcol
	return observability.SimpleDiscover(env, observability.EngineOtelcol,
		observability.InstanceSystem, observability.LayoutUpstream, l.Main, l.Dirs, l.Evidence)
}

// Parse is the grammar. It is not written yet: this branch lands the model, the
// ladder and the registry, so the seven engine branches never touch a shared
// file.
func (*parser) Parse(*observability.Scope, *observability.Instance) error {
	return observability.ErrNotAttempted
}
