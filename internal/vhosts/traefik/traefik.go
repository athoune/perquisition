// Package traefik is the traefik parser of the vhosts collector (SPECS.md §6.22).
//
// This build carries the skeleton, not the parser: the engine is registered and
// every configured path is published as `not_attempted`, so a host whose
// traefik declarations were not read is a named gap in `sources[]` — never the
// claim "no traefik here". SPECS.md §6.22 wrote the skeleton to answer for
// exactly that reason: a flag five parallel branches would each have to edit is
// a shared file edited five times, and the collector must produce a complete
// envelope before any of them lands.
//
// It reads the static configuration — which providers traefik watches — and the
// `file` provider's `directory`/`filename`. A remote provider (`etcd`, `consul`,
// `docker`, `kubernetes`, …) has no file to read: it is published as one
// `providers[]` row with `observable: false`, because a declared provider that
// cannot be read forces `partial` even when the file provider answered
// completely (§6.22).
package traefik

import (
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() vhosts.Engine { return vhosts.EngineTraefik }

// Collect publishes the gap. Session.Skeleton records one not_attempted row per
// configured path and one server row with no declarations, which is the shape
// the collector's status logic reads as "we did not look".
func (p *parser) Collect(_ *engine.Context, s *vhosts.Session) { s.Skeleton() }
