// Package haproxy is the haproxy parser slot of the vhosts collector
// (SPECS.md §6.22).
//
// This build carries the discovery ladder and nothing else: the main
// configuration is consulted (so a host without haproxy reports it absent) and
// a host that carries it reports the engine as `not_attempted`, making the
// collector partial. `enabled` is null for haproxy by design: the `-f` list
// lives in `ExecStart`, which §6.1 refuses to publish.
package haproxy

import "github.com/athoune/perquisition/internal/vhosts"

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() string { return vhosts.EngineHaproxy }

func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	return vhosts.SimpleDiscover(env, vhosts.EngineHaproxy, "system",
		env.Cfg.Haproxy.Main, env.Cfg.Haproxy.Disabled)
}

func (p *parser) Parse(*vhosts.Scope, *vhosts.Instance) error {
	return vhosts.ErrNotAttempted
}
