// Package vhosts answers which entry points this host declares in a web
// server or a reverse proxy (SPECS.md §6.22): the names each one answers for,
// the sockets it claims, where it forwards traffic, and whether the
// declaration is in force.
//
// It is one collector over five parser packages (internal/vhosts/<engine>)
// because *this host answers for that name on that port* is one fact whatever
// parsed it. Two properties carry the design:
//
//   - declarations, not observation. The file says the host will answer; the
//     kernel says whether something listens (`network` §6.9, `processes`
//     §6.17). §3.1 forbids the join here, and "declared and not listening" is
//     exactly the finding this split exists to make visible.
//   - every consulted path answers. A missing entry point, a refused file, a
//     truncated read and an unread provider each keep an outcome in
//     `sources[]`; `ok` with `virtual_hosts: []` means every path in the
//     ladder was consulted, never that we did not look.
//
// The collector itself owns no grammar: it builds the budget, runs the
// registered parsers in engine order, and folds their instances into one
// payload and one status. Adding an engine costs a package, not an edit here.
package vhosts

import (
	"fmt"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
	// The five engine parsers register into internal/vhosts from their own
	// init(); the list lives with the model, not with the collector registry.
	_ "github.com/athoune/perquisition/internal/vhosts/all"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "vhosts",
		Summary: "Web servers and proxies: declared virtual hosts, listeners, backends, TLS",
		// The whole answer is a file read, so a mounted image answers it
		// completely, `enabled` included wherever activation is a file in the
		// tree (§6.22).
		RuntimeOnly: false,
		// caddy's autosave.json is 0600 and a hardened haproxy directory is
		// refused to a non-root probe; both degrade to `partial` with the path
		// named in sources[] (§7).
		Privileged: true,
		// The default wave: no Facts dependency, no exec, no database to
		// contend with.
		Priority: 50,
	}
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	budget := budgetOf(ctx.Config.Vhosts.Budget)
	env := vhosts.NewEnv(ctx.Root, ctx.Config.Vhosts, budget)
	out := vhosts.Run(env, vhosts.Parsers())

	switch {
	case out.Unobservable > 0:
		return engine.Partial(engine.CodeIncomplete,
			"a declared provider cannot be read: the host may declare virtual hosts that are not published (see providers[])", out.Data)
	case out.Budget:
		return engine.Partial(engine.CodeBudget,
			"a read budget cut the vhosts scan: the host may declare more than was published (see sources[])", out.Data)
	case out.Denied > 0:
		return engine.Partialf(engine.CodePermission, out.Data,
			"%s refused a configuration path; those declarations are missing (see sources[])", plural(out.Denied, "instance"))
	case out.Unparsable > 0:
		return engine.Partialf(engine.CodeParseFailed, out.Data,
			"%s could not be parsed completely; those declarations are missing (see sources[])", plural(out.Unparsable, "configuration"))
	case out.Failed > 0:
		return engine.Partialf(engine.CodeIncomplete, out.Data,
			"%s could not be read; those declarations are missing (see sources[])", plural(out.Failed, "instance"))
	case out.NotAttempted > 0:
		return engine.Partialf(engine.CodeNotImplemented, out.Data,
			"no parser for %s in this build: the host may declare virtual hosts that are not published",
			join(out.EnginesNotAttempted))
	}
	return engine.OK(out.Data)
}

// budgetOf reads the platform caps. The fallbacks are not decoration: a zero
// cap is not "unlimited", it is a collector that reads nothing, and an
// unbounded read is forbidden whatever the YAML says (§1.4).
func budgetOf(c config.VhostsBudget) vhosts.Budget {
	b := vhosts.Budget{
		MaxConfigFiles:  c.MaxConfigFiles,
		MaxConfigBytes:  c.MaxConfigBytes,
		MaxIncludeDepth: c.MaxIncludeDepth,
		MaxDeclarations: c.MaxDeclarations,
		MaxGlobMatches:  c.MaxGlobMatches,
	}
	if b.MaxConfigFiles <= 0 {
		b.MaxConfigFiles = 32
	}
	if b.MaxConfigBytes <= 0 {
		b.MaxConfigBytes = 64 << 10
	}
	if b.MaxIncludeDepth <= 0 {
		b.MaxIncludeDepth = 8
	}
	if b.MaxDeclarations <= 0 {
		b.MaxDeclarations = 512
	}
	if b.MaxGlobMatches <= 0 {
		b.MaxGlobMatches = 64
	}
	return b
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func join(names []string) string {
	if len(names) == 0 {
		return "a web server"
	}
	return strings.Join(names, ", ")
}
