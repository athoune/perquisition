// Package caddy is the caddy parser of the vhosts collector (SPECS.md §6.22).
//
// This build carries the skeleton, not the parser: the engine is registered and
// every configured path is published as `not_attempted`, so a host whose
// caddy declarations were not read is a named gap in `sources[]` — never the
// claim "no caddy here". SPECS.md §6.22 wrote the skeleton to answer for
// exactly that reason: a flag five parallel branches would each have to edit is
// a shared file edited five times, and the collector must produce a complete
// envelope before any of them lands.
//
// It reads `autosave.json` (the configuration caddy actually loaded, `0600`
// under `/var/lib/caddy`, hence a `partial` without root) and reports
// `enabled: true` for it; a `Caddyfile` is a declared view only, so it is
// published with `enabled: null` — the adapted JSON it becomes needs
// `caddy adapt`, which this collector does not run (§12).
package caddy

import (
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() vhosts.Engine { return vhosts.EngineCaddy }

// Collect publishes the gap. Session.Skeleton records one not_attempted row per
// configured path and one server row with no declarations, which is the shape
// the collector's status logic reads as "we did not look".
func (p *parser) Collect(_ *engine.Context, s *vhosts.Session) { s.Skeleton() }
