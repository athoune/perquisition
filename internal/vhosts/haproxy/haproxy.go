// Package haproxy is the haproxy parser of the vhosts collector (SPECS.md §6.22).
//
// This build carries the skeleton, not the parser: the engine is registered and
// every configured path is published as `not_attempted`, so a host whose
// haproxy declarations were not read is a named gap in `sources[]` — never the
// claim "no haproxy here". SPECS.md §6.22 wrote the skeleton to answer for
// exactly that reason: a flag five parallel branches would each have to edit is
// a shared file edited five times, and the collector must produce a complete
// envelope before any of them lands.
//
// It reads `/etc/haproxy/haproxy.cfg` — a line grammar plus `defaults`
// inheritance, where an absent directive is whatever the section inherits and an
// inherited value is published with the section it came from. `mode tcp`
// frontends are virtual hosts with no names and `tls.mode: passthrough`, and
// `enabled` is `null` for every row because the `-f` list that says which
// configuration is loaded lives in `ExecStart`, which §6.1 refuses to publish.
package haproxy

import (
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() vhosts.Engine { return vhosts.EngineHaproxy }

// Collect publishes the gap. Session.Skeleton records one not_attempted row per
// configured path and one server row with no declarations, which is the shape
// the collector's status logic reads as "we did not look".
func (p *parser) Collect(_ *engine.Context, s *vhosts.Session) { s.Skeleton() }
