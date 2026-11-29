// Package all is the only place where the five web-server parsers are listed.
//
// Each engine registers itself from its own package's init(); this file
// blank-imports them so internal/collect/vhosts links them in. Adding an engine
// costs one line here, once, and that is the point: with the list written in
// one place that belongs to the model rather than to the collector registry,
// an agent working on one engine never edits a shared file, so five branches
// never conflict on a registry (AGENTS.md, SPECS.md §2 and §6.22).
package all

import (
	_ "github.com/athoune/perquisition/internal/vhosts/apache"
	_ "github.com/athoune/perquisition/internal/vhosts/caddy"
	_ "github.com/athoune/perquisition/internal/vhosts/haproxy"
	_ "github.com/athoune/perquisition/internal/vhosts/nginx"
	_ "github.com/athoune/perquisition/internal/vhosts/traefik"
)
