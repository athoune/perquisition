// Package apache is the apache httpd parser of the vhosts collector
// (SPECS.md §6.22).
//
// This build carries the skeleton, not the parser: the engine is registered and
// every configured path is published as `not_attempted`, so a host whose apache
// declarations were not read is a named gap in `sources[]` — never the claim
// "no apache here". SPECS.md §6.22 wrote the skeleton to answer for exactly that
// reason: a flag five parallel branches would each have to edit is a shared file
// edited five times, and the collector must produce a complete envelope before
// any of them lands.
//
// The parser this package will hold reads `/etc/apache2/apache2.conf` and
// `/etc/httpd/conf/httpd.conf`, follows `Include`/`IncludeOptional` with globs
// and a depth bound, reads `Listen` out of `ports.conf`, publishes the disabled
// `sites-available/` tree with `enabled: false` deduplicated against
// `sites-enabled/` by realpath, and keeps `<IfModule>` conditions out of
// `enabled` as a published `condition`.
package apache

import (
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() vhosts.Engine { return vhosts.EngineApache }

// Collect publishes the gap. Session.Skeleton records one not_attempted row per
// configured path, which is the shape the collector's status logic reads as
// "we did not look".
func (p *parser) Collect(_ *engine.Context, s *vhosts.Session) { s.Skeleton() }
