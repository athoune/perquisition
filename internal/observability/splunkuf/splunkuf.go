// Package splunkuf is the `SplunkUF` half of the `observability` collector
// (SPECS.md §6.30): the grammar that reads a real INI whose stanzas are the paths themselves ([monitor:///var/log/app.log]) and whose disabled = 0/1 is the tri-state enabled field.
//
// It is a parser registered from init(), so the collector, the model and the
// ladder in keywords.yaml are written once and this package owns everything
// between them. Until it lands, Parse answers ErrNotAttempted and the platform
// publishes `partial` naming the engine — never a host without agents.
package splunkuf

import (
	"github.com/athoune/perquisition/internal/observability"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineSplunkUF }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.SplunkUF
	return observability.SimpleDiscover(env, observability.EngineSplunkUF,
		observability.InstanceSystem, observability.LayoutUpstream, l.Main, l.Dirs, l.Evidence)
}

// Parse is the grammar. It is not written yet: this branch lands the model, the
// ladder and the registry, so the seven engine branches never touch a shared
// file.
func (*parser) Parse(*observability.Scope, *observability.Instance) error {
	return observability.ErrNotAttempted
}
