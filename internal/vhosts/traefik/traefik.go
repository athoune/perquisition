// Package traefik is the traefik parser slot of the vhosts collector
// (SPECS.md §6.22).
//
// This build carries the discovery ladder and nothing else. The static
// configuration is consulted (so a host without traefik reports it absent) and
// a host that carries it reports the engine as `not_attempted`, making the
// collector partial. A traefik provider that cannot be read must never look
// like a host without virtual hosts.
package traefik

import "github.com/athoune/perquisition/internal/vhosts"

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() string { return vhosts.EngineTraefik }

func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	return vhosts.SimpleDiscover(env, vhosts.EngineTraefik, "system",
		env.Cfg.Traefik.Static, nil)
}

func (p *parser) Parse(*vhosts.Scope, *vhosts.Instance) error {
	return vhosts.ErrNotAttempted
}
