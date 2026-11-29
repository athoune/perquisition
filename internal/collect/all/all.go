// Package all is the only place where collectors are listed.
//
// Each collector registers itself from its own package's init(); this file
// blank-imports them so cmd/perquisition links them in. Adding a collector costs
// one line here, once — and that is exactly the point: after the skeleton, an
// agent working on one collector never edits a shared file, so two branches
// never conflict on a registry (see AGENTS.md).
package all

import (
	_ "github.com/athoune/perquisition/internal/collect/accounts"
	_ "github.com/athoune/perquisition/internal/collect/ansible"
	_ "github.com/athoune/perquisition/internal/collect/apparmor"
	_ "github.com/athoune/perquisition/internal/collect/cpu"
	_ "github.com/athoune/perquisition/internal/collect/distribution"
	_ "github.com/athoune/perquisition/internal/collect/init"
	_ "github.com/athoune/perquisition/internal/collect/ip"
	_ "github.com/athoune/perquisition/internal/collect/kernelmodules"
	_ "github.com/athoune/perquisition/internal/collect/load"
	_ "github.com/athoune/perquisition/internal/collect/machine"
	_ "github.com/athoune/perquisition/internal/collect/network"
	_ "github.com/athoune/perquisition/internal/collect/openrc"
	_ "github.com/athoune/perquisition/internal/collect/packages"
	_ "github.com/athoune/perquisition/internal/collect/processes"
	_ "github.com/athoune/perquisition/internal/collect/provenance"
	_ "github.com/athoune/perquisition/internal/collect/selinux"
	_ "github.com/athoune/perquisition/internal/collect/sudo"
	_ "github.com/athoune/perquisition/internal/collect/systemd"
	_ "github.com/athoune/perquisition/internal/collect/vhosts"
	_ "github.com/athoune/perquisition/internal/collect/vpn"
	// The five vhosts engine parsers register into internal/vhosts from their
	// own init(); the collector imports none of them, so an engine branch
	// replaces one package and edits no shared file (§6.22).
	_ "github.com/athoune/perquisition/internal/vhosts/apache"
	_ "github.com/athoune/perquisition/internal/vhosts/caddy"
	_ "github.com/athoune/perquisition/internal/vhosts/haproxy"
	_ "github.com/athoune/perquisition/internal/vhosts/nginx"
	_ "github.com/athoune/perquisition/internal/vhosts/traefik"
)
