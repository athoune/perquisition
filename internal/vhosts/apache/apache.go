// Package apache is the apache parser slot of the vhosts collector
// (SPECS.md §6.22).
//
// This build carries the discovery ladder and nothing else: the entry points
// are consulted (so a host without apache reports them absent, not unread) and
// a host that carries apache reports the engine as `not_attempted`, which makes
// the collector partial. That is the honest intermediate state — a host whose
// vhosts this build cannot read must not present as a host without vhosts.
package apache

import "github.com/athoune/perquisition/internal/vhosts"

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() string { return vhosts.EngineApache }

func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	return vhosts.SimpleDiscover(env, vhosts.EngineApache, "system",
		env.Cfg.Apache.Main, env.Cfg.Apache.Disabled)
}

func (p *parser) Parse(*vhosts.Scope, *vhosts.Instance) error {
	return vhosts.ErrNotAttempted
}
