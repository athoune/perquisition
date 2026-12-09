// Package observability answers which telemetry agents this host runs, what each
// one reads, and which endpoints it exposes (SPECS.md §6.30): Vector, Fluent
// Bit, Telegraf, the OpenTelemetry Collector, Filebeat, the Datadog Agent and
// the Splunk Universal Forwarder.
//
// It is one collector over seven parser packages (internal/observability/<engine>)
// because *this host's telemetry pipeline* is one question whatever parsed it.
// Two properties carry the design:
//
//   - declarations, not observation. The file says the agent reads
//     `/var/log/app.log`; the kernel says whether the process exists and which
//     sockets are open (`network` §6.9, `processes` §6.17). §3.1 forbids the
//     join here, and "configured to ship a file that does not exist" is exactly
//     the finding this split exists to make visible.
//   - on this host, the path; off this host, the shape. `inputs[]`,
//     `endpoints[]` and a local `outputs[].target` are facts about the audited
//     machine and are published verbatim. A remote collector's address is a fact
//     about a third party: `outputs[].target` is null there and
//     `target_scope: offhost` says why. The audit is not a copy of the
//     operator's vendor relationship.
//
// The collector itself owns no grammar: it builds the budget, runs the
// registered parsers in engine order, and folds their instances into one payload
// and one status. Adding an engine costs a package, not an edit here.
package observability

import (
	"fmt"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/observability"
	// The seven engine parsers register into internal/observability from their
	// own init(); the list lives with the model, not with the collector registry.
	_ "github.com/athoune/perquisition/internal/observability/all"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "observability",
		Summary: "Telemetry agents (Vector, Fluent Bit, Telegraf, otelcol, Filebeat, Datadog, Splunk UF): inputs, outputs, endpoints",
		// The whole answer is a file read, so a mounted image answers it
		// completely — except that an input path outside the image is not
		// there, and `inputs[].exists` says so rather than lying.
		RuntimeOnly: false,
		// /etc/datadog-agent/conf.d and a hardened Splunk installation are
		// refused to a non-root probe; both degrade to `partial` with the path
		// named in sources[] (§7).
		Privileged: true,
		// The default wave: no Facts dependency, no exec, no database.
		Priority: 50,
	}
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	budget := budgetOf(ctx.Config.Observability.Budget)
	env := observability.NewEnv(ctx.Root, ctx.Config.Observability, budget)
	out := observability.Run(env, observability.Parsers())

	switch {
	case out.Budget:
		return engine.Partial(engine.CodeBudget,
			"a read budget cut the observability scan: the host may run more agents, or read more files, than was published (see sources[])", out.Data)
	case out.Denied > 0:
		return engine.Partialf(engine.CodePermission, out.Data,
			"%s refused a configuration path; those agents are missing (see sources[])", plural(out.Denied, "instance"))
	case out.Unparsable > 0:
		return engine.Partialf(engine.CodeParseFailed, out.Data,
			"%s could not be parsed completely; those declarations are missing (see sources[])", plural(out.Unparsable, "configuration"))
	case out.Failed > 0:
		return engine.Partialf(engine.CodeIncomplete, out.Data,
			"%s could not be read; those declarations are missing (see sources[])", plural(out.Failed, "instance"))
	case out.Unread > 0:
		// The etcd lesson (§6.26): an agent whose binary is there and whose
		// declaration is in an argv we may not read is a finding, never
		// "no agent here".
		return engine.Partialf(engine.CodeIncomplete, out.Data,
			"%s installed with no readable configuration (see agents[].evidence): the declaration is in an argv this collector refuses to read",
			plural(out.Unread, "agent"))
	case out.NotAttempted > 0:
		return engine.Partialf(engine.CodeNotImplemented, out.Data,
			"no parser for %s in this build: the host may run agents that are not published",
			join(out.EnginesNotAttempted))
	}
	return engine.OK(out.Data)
}

// budgetOf reads the platform caps. The fallbacks are not decoration: a zero cap
// is not "unlimited", it is a collector that reads nothing, and an unbounded
// read is forbidden whatever the YAML says (§1.4).
func budgetOf(c config.ObservabilityBudget) observability.Budget {
	b := observability.Budget{
		MaxConfigFiles:  c.MaxConfigFiles,
		MaxConfigBytes:  c.MaxConfigBytes,
		MaxIncludeDepth: c.MaxIncludeDepth,
		MaxDeclarations: c.MaxDeclarations,
		MaxGlobEntries:  c.MaxGlobEntries,
		MaxGlobFiles:    c.MaxGlobFiles,
		MaxGlobDepth:    c.MaxGlobDepth,
		MaxStatPaths:    c.MaxStatPaths,
	}
	if b.MaxConfigFiles <= 0 {
		b.MaxConfigFiles = 64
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
	if b.MaxGlobEntries <= 0 {
		b.MaxGlobEntries = 64
	}
	if b.MaxGlobFiles < b.MaxGlobEntries {
		b.MaxGlobFiles = 16 * b.MaxGlobEntries
	}
	if b.MaxGlobDepth <= 0 {
		b.MaxGlobDepth = 8
	}
	if b.MaxStatPaths <= 0 {
		b.MaxStatPaths = 512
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
		return "an observability agent"
	}
	return strings.Join(names, ", ")
}
