// Package datadog is the `Datadog` half of the `observability` collector
// (SPECS.md §6.30): the grammar that reads datadog.yaml plus conf.d/<check>.d/conf.yaml, where the .example and .default files beside it are declarations nothing loads.
//
// It is a parser registered from init(), so the collector, the model and the
// ladder in keywords.yaml are written once and this package owns everything
// between them. Until it lands, Parse answers ErrNotAttempted and the platform
// publishes `partial` naming the engine — never a host without agents.
package datadog

import (
	"github.com/athoune/perquisition/internal/observability"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineDatadog }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Datadog
	return observability.SimpleDiscover(env, observability.EngineDatadog,
		observability.InstanceSystem, observability.LayoutDebian, l.Main, l.Dirs, l.Evidence)
}

// Parse is the grammar. It is not written yet: this branch lands the model, the
// ladder and the registry, so the seven engine branches never touch a shared
// file.
func (*parser) Parse(*observability.Scope, *observability.Instance) error {
	return observability.ErrNotAttempted
}
