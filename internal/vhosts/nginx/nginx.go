// Package nginx is the nginx parser of the vhosts collector (SPECS.md §6.22).
//
// This build carries the skeleton, not the parser: the engine is registered and
// every configured path is published as `not_attempted`, so a host whose
// nginx declarations were not read is a named gap in `sources[]` — never the
// claim "no nginx here". SPECS.md §6.22 wrote the skeleton to answer for
// exactly that reason: a flag five parallel branches would each have to edit is
// a shared file edited five times, and the collector must produce a complete
// envelope before any of them lands.
//
// It reads `/etc/nginx/nginx.conf`, `conf.d/*.conf` and `sites-enabled/*`, follows
// `include` with globs, and parses a real tokenizer: `;`, `{}`, `#`, quoted
// strings with escapes and `$variables`, with `stream{}` published as L4. The
// disabled `sites-available/` tree is read and its declarations published with
// `enabled: false`, deduplicated against `sites-enabled` by realpath.
package nginx

import (
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() vhosts.Engine { return vhosts.EngineNginx }

// Collect publishes the gap. Session.Skeleton records one not_attempted row per
// configured path and one server row with no declarations, which is the shape
// the collector's status logic reads as "we did not look".
func (p *parser) Collect(_ *engine.Context, s *vhosts.Session) { s.Skeleton() }
