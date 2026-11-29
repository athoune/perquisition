// Package caddy is the caddy parser slot of the vhosts collector
// (SPECS.md §6.22).
//
// This build carries the discovery ladder and nothing else. The two document
// shapes are consulted separately on purpose: `autosave.json` is the
// configuration Caddy actually loaded and the Caddyfile is only a declaration
// view (the adapted JSON needs `caddy adapt`, an exec). A host that carries
// either reports the engine as `not_attempted`, making the collector partial.
package caddy

import "github.com/athoune/perquisition/internal/vhosts"

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() string { return vhosts.EngineCaddy }

func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	main := append(append([]string{}, env.Cfg.Caddy.Autosave...), env.Cfg.Caddy.Caddyfile...)
	return vhosts.SimpleDiscover(env, vhosts.EngineCaddy, "system", main, nil)
}

func (p *parser) Parse(*vhosts.Scope, *vhosts.Instance) error {
	return vhosts.ErrNotAttempted
}
