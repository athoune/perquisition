// Package observability is the shared model of the `observability` collector
// (SPECS.md §6.30): the telemetry agents a host runs — Vector, Fluent Bit,
// Telegraf, the OpenTelemetry Collector, Filebeat, the Datadog Agent and the
// Splunk Universal Forwarder — with what each one reads, where the data leaves
// the machine, and which endpoints the agent exposes.
//
// The model is deliberately frozen before the first parser. Seven engines spell
// the same three questions seven ways, and a model that drifts with the first
// parser forces the other six to be rewritten. So this file holds only what the
// seven share:
//
//   - the data shapes published in `data`, with their closed vocabularies;
//   - the read-only environment and its budgets (§1.4);
//   - the `Parser` interface, and the registry each engine package fills from
//     its own `init()` (the `internal/vhosts` pattern, one collector further).
//
// What it does not hold is grammar. A parser owns its tokenizer (an INI with
// space-separated values, a block DSL, a YAML or TOML document), its include
// resolution and its own reading of the agent's activation path. The platform
// owns the budget, the source ledger, the id allocator and the assembly of
// `agents[]`/`inputs[]`/`outputs[]` from the rows the parsers produced.
//
// # Three lines this collector draws, and why
//
//   - **Declarations, not observation.** The file says the agent reads
//     `/var/log/app.log` and ships to a remote endpoint; the kernel says whether
//     the agent's process exists and which sockets are open (`network` §6.9,
//     `processes` §6.17). §3.1 forbids the join here. "The agent is configured
//     to ship a file that does not exist" is the finding that split exists to
//     make visible.
//   - **On this host, the path; off this host, the shape.** A file it reads, a
//     socket it binds, an endpoint it exposes are facts *about the host* and are
//     published verbatim. A destination it forwards to is a fact about a third
//     party: `outputs[].target` is null for anything that is not a local path or
//     a unix socket, and `target_scope` says which case it is. No hostname, IP
//     or URL of a remote collector ever reaches the JSON — the audit is not a
//     copy of the operator's vendor relationship.
//   - **A limit of ours is never dressed as a property of the host.** A refused
//     configuration path, an expansion cut by a cap, a Stat the budget stopped:
//     each keeps its own outcome or its own note, never `observed: down` and
//     never `matches: 0` (§1.3, AGENTS.md rule 8).
package observability

import "github.com/athoune/perquisition/internal/outcomes"

// The engines, in the order their parsers are reported. The list is closed:
// Phase 2 branches on `agents[].engine`, so a new value is a schema decision.
//
// The ids are the products' own names where one exists, because an operator
// reads them in the output and a consumer joins them to `packages[]` (§6.10)
// without a translation table. `splunk-uf` is the Universal Forwarder (the
// deployment that reads files on a host), not Splunk Enterprise; `otelcol` is
// the binary of the OpenTelemetry Collector, whatever the distribution.
const (
	EngineFluentBit = "fluent-bit"
	EngineSplunkUF  = "splunk-uf"
	EngineDatadog   = "datadog"
	EngineOtelcol   = "otelcol"
	EngineFilebeat  = "filebeat"
	EngineVector    = "vector"
	EngineTelegraf  = "telegraf"
)

// InstanceSystem is the instance id of a host-wide configuration. A parser that
// later reads a container's configuration publishes that container's id here;
// this version reads the host root only.
const InstanceSystem = "system"

// Layouts: the packaging a declaration was read from, when the engine's paths
// differ by distribution or by deployment shape. `unknown` is the honest answer
// for a file that matches no known packaging, and null (the empty string) for an
// engine whose paths do not vary.
const (
	LayoutDebian    = "debian"
	LayoutRHEL      = "rhel"
	LayoutUpstream  = "upstream"
	LayoutContainer = "container"
	LayoutUnknown   = "unknown"
)

// Input kinds. This is the field that stops the collector from lying: a
// `logstash`-style `beats` input has no path at all, because the file is read by
// a shipper on another machine, and publishing `paths: []` for it would say
// "reads nothing" where the truth is "waits for a remote agent".
const (
	// InputFile is a literal path.
	InputFile = "file"
	// InputGlob is a pattern. `matches` is its bounded expansion, never a walk
	// of the whole tree (§1.4).
	InputGlob = "glob"
	// InputJournal is the systemd journal, which is not a file this collector
	// may enumerate: the daemon's store is `systemd`'s and `init`'s.
	InputJournal = "journal"
	// InputSocket is a socket the agent binds and receives telemetry on. The
	// bind is a local fact and is published; whether something listens on it is
	// `network`'s (§6.9).
	InputSocket = "socket"
	// InputAgent is an input fed by a remote agent (a beats/forward protocol),
	// so the files are on another host and are not ours to name.
	InputAgent = "agent"
	// InputExec is a plugin that runs a program. Only argv0 is published: the
	// rest of that line is where the token is (§6.19's `command_exe` rule).
	InputExec = "exec"
	// InputCloud is a remote pull: a cloud or SaaS provider API, a Kafka or
	// NATS broker, an SNMP agent, a scrape target. It names no path and no
	// socket on this host — the declaration names somebody else's — and the
	// credentials are published as a form, never as bytes.
	InputCloud = "cloud"
	// InputUnknown is a source this build can see but cannot classify. It is a
	// row on purpose: an input whose kind we guessed is worse than one we name.
	InputUnknown = "unknown"
)

// Output kinds. `discard` exists because a `blackhole`/`null` sink is a real
// declaration — telemetry that leaves the pipeline and reaches nobody is worth
// knowing, and folding it into `unknown` would hide it.
const (
	OutputNetwork = "network"
	OutputFile    = "file"
	OutputDiscard = "discard"
	OutputAgent   = "agent"
	OutputUnknown = "unknown"
)

// Target scopes. Three values, and the middle one is the point: an address that
// is not on this host is not published (`target` is null), so a consumer must be
// able to tell "off-host, name withheld" from "we could not read it".
const (
	// ScopeLocal: the destination is a path or a socket in this tree, and
	// `target` names it root-relative.
	ScopeLocal = "local"
	// ScopeOffHost: the destination is an address elsewhere. `target` is null.
	ScopeOffHost = "offhost"
	// ScopeUnknown: the declaration does not say (a template, an environment
	// variable, an unresolved include). `target` is null.
	ScopeUnknown = "unknown"
	// ScopeNone: there is no destination (`discard`, console).
	ScopeNone = "none"
)

// Route outcomes. `unresolved` is what a routing rule with a condition this
// build cannot evaluate gets: publishing `to: []` alone would read as "drops
// everything".
const (
	RouteResolved   = "resolved"
	RouteUnresolved = "unresolved"
	RouteDropped    = "dropped"
)

// Endpoint kinds: the agent's own control surface, never its data intake.
// Confusing the two is the mistake this vocabulary exists to prevent: the agent
// API on `:8686` is an exposure, the OTLP receiver on `:4317` is an `inputs[]`
// row.
const (
	EndpointAPI     = "api"
	EndpointStatsd  = "statsd"
	EndpointHealth  = "health"
	EndpointMetrics = "metrics"
	EndpointPprof   = "pprof"
	EndpointUnknown = "unknown"
)

// ManagedBy says who owns the configuration in force. A fleet-managed agent
// (Datadog Fleet Automation, Elastic Fleet, a Wazuh manager, osquery's TLS
// server) reads a file that is not the whole truth, and the honest answer is a
// row saying so rather than a confident parse (§6.22's rule for a provider this
// build cannot read).
const (
	ManagedLocal   = "local"
	ManagedFleet   = "fleet"
	ManagedUnknown = "unknown"
)

// Outcomes of `sources[]`, the closed vocabulary §6.13 defined and this
// collector reuses. `unparsable` covers our own truncated read too: the file
// was read, but not completely, and the detail names the budget. The values are
// owned by internal/outcomes.
const (
	OutcomeRead         = outcomes.Read
	OutcomeAbsent       = outcomes.Absent
	OutcomeDenied       = outcomes.Denied
	OutcomeUnparsable   = outcomes.Unparsable
	OutcomeNotAttempted = outcomes.NotAttempted
	OutcomeFailed       = outcomes.Failed
)

// OutcomeOf classifies the error of one read against the audited tree.
func OutcomeOf(err error) string { return outcomes.Of(err) }

// Reference kinds, for the material an output carries: the same discipline as
// §6.15's `secrets[]` and §6.29's `secret_refs[]`. An agent's configuration is
// the densest secret store on a host — a Datadog API key, an Elasticsearch
// password, an OTLP `Authorization` header, a Splunk `sslPassword` — so what is
// published is the *form* and the *reference*, never the bytes.
const (
	RefNone    = "none"
	RefEnv     = "env"
	RefFile    = "file"
	RefLiteral = "literal"
	RefUnset   = "unset"
	RefUnknown = "unknown"
)

// The source families of `sources[]`. `config` is a file in the audited tree;
// `environment` is an `EnvironmentFile` the unit passes (the file is read, but
// only names are published); `systemd` names the unit whose ExecStart holds the
// activation list, which §6.1 refuses to publish.
const (
	SourceConfig      = "config"
	SourceEnvironment = "environment"
	SourceSystemd     = "systemd"
)

// Data is the collector's payload. Every slice is initialised by the platform:
// an omitted array reads as "not collected", which is the silence §1.3 bans.
type Data struct {
	// Agents is the per-engine instance list, sorted by (engine, instance).
	Agents []Agent `json:"agents"`
	// Inputs is what each agent reads, sorted by id.
	Inputs []Input `json:"inputs"`
	// Filters is the transform stage, sorted by id. It carries the plugin's
	// name and nothing of its body: a filter is code, and half-parsing one
	// would publish a redaction that may not happen.
	Filters []Filter `json:"filters"`
	// Outputs is where the data goes, sorted by id.
	Outputs []Output `json:"outputs"`
	// Overrides is every key whose effective value came from somewhere other
	// than the file that declares it, sorted by (agent, key).
	Overrides []Override `json:"overrides"`
	// Sources is every path consulted, sorted by (source, path).
	Sources []Source `json:"sources"`
}

// Agent is one configuration root of one engine.
type Agent struct {
	// ID is `<engine>:<instance>`, the foreign key of everything below.
	ID string `json:"id"`
	// Engine is one of the engine constants.
	Engine string `json:"engine"`
	// Instance is the config root, unit name or container id; "system" today.
	Instance string `json:"instance"`
	// Layout is the packaging (debian|rhel|upstream|container|unknown), null
	// when the engine's paths do not vary.
	Layout *string `json:"layout"`
	// ConfigPaths is every file this instance was read from, root-relative and
	// sorted.
	ConfigPaths []string `json:"config_paths"`
	// Outcome is the §6.13 vocabulary for the instance as a whole.
	Outcome string `json:"outcome"`
	// ManagedBy is local|fleet|unknown: whether the file we read is the
	// configuration in force.
	ManagedBy string `json:"managed_by"`
	// InForce is tri-state: true when we read the file the daemon loads, false
	// when what we found is a declaration nothing loads, null when the
	// activation path is not a file this collector may read (`vector --config`,
	// `fluent-bit -c` and every `EnvironmentFile` override live in ExecStart,
	// which §6.1 refuses).
	InForce *bool `json:"in_force"`
	// Endpoints is the agent's own control surface, sorted by (kind, address,
	// port). Declared endpoints only: a default the host never wrote is not a
	// fact about the host (§6.25).
	Endpoints []Endpoint `json:"endpoints"`
	// Evidence is the artefact that proves the agent is installed when no
	// declaration answered, sorted by (kind, path). An agent published with
	// `outcome: absent` and evidence is a finding, not an omission: something
	// runs here and its configuration is in an argv we may not read.
	Evidence []Evidence `json:"evidence"`
	// Counts is what the instance published, so a reader does not have to scan
	// three arrays to know whether a declaration was found at all.
	Counts Counts `json:"counts"`
}

// Counts is the per-instance row tally.
type Counts struct {
	Inputs  int `json:"inputs"`
	Filters int `json:"filters"`
	Outputs int `json:"outputs"`
}

// Endpoint is one declared control surface of the agent.
type Endpoint struct {
	// Kind is api|statsd|health|metrics|pprof|unknown.
	Kind string `json:"kind"`
	// Address is the bind address as written; "*" when the declaration names
	// only a port, and "" when it names a socket.
	Address string `json:"address"`
	// Port is null for a unix socket or an address we could not split.
	Port *int `json:"port"`
	// Socket is "unix:/run/x.sock" and the like; null for an inet socket.
	Socket *string `json:"socket"`
	// TLS reports whether the declaration terminates TLS on it.
	TLS bool `json:"tls"`
	// Raw is the declaration as re-serialised from its tokens.
	Raw string `json:"raw"`
}

// Evidence is one artefact that proves an engine is installed.
type Evidence struct {
	Kind string `json:"kind"` // binary
	Path string `json:"path"` // root-relative
}

// Input is one declaration of what the agent reads.
type Input struct {
	// ID is `<engine>:<instance>:<name>`, allocated by the platform.
	ID string `json:"id"`
	// Agent is the owning Agent.ID.
	Agent string `json:"agent"`
	// Kind is file|glob|journal|socket|agent|exec|cloud|unknown.
	Kind string `json:"kind"`
	// Path is the path or pattern as declared, absolute and verbatim. Null for
	// every kind that names no path.
	Path *string `json:"path"`
	// Exists is a Stat on a literal path: true when it resolves, false when it
	// does not, null when the budget stopped us or the kind is not a literal.
	// The file is never read.
	Exists *bool `json:"exists"`
	// Matches is the bounded expansion of a glob. Null when the kind is not a
	// glob, or when nothing was expanded.
	Matches *Matches `json:"matches"`
	// Socket is the bind of a socket input.
	Socket *Bind `json:"socket"`
	// Format is the codec the declaration names (json, syslog, multiline…),
	// verbatim; null when it names none.
	Format *string `json:"format"`
	// Tags are the labels the declaration attaches, sorted. They are the join
	// key between a source and its route in most engines.
	Tags []string `json:"tags"`
	// Enabled is tri-state: false when the declaration exists in a disabled
	// state (a `.example`, `disabled = 1`, `enabled: false`), null when the
	// engine's enablement is not in the file.
	Enabled *bool `json:"enabled"`
	// Route is what this input feeds, sorted by (outcome, first target).
	Route []Route `json:"route"`
	// Origin points a human at the declaration.
	Origin Origin `json:"origin"`
}

// Matches is one glob's bounded expansion.
type Matches struct {
	// Outcome is the expansion's own result: read|denied|failed|not_attempted.
	// A denied directory is never `count: 0`. `not_attempted` also covers a
	// pattern deeper than max_glob_depth — `truncated` then says that a cap of
	// ours is why nothing was expanded.
	Outcome string `json:"outcome"`
	// Count is the number of files that matched, capped. Null when the
	// expansion could not run at all.
	Count *int `json:"count"`
	// Paths are the matches kept, root-relative and sorted, capped by
	// max_glob_entries.
	Paths []string `json:"paths"`
	// Truncated says a cap of ours stopped the expansion: the count is a lower
	// bound, not the host's answer.
	Truncated bool `json:"truncated"`
}

// Bind is one declared socket: a listening input, or the address an endpoint
// answers on.
type Bind struct {
	// Proto is the declared scheme: tcp|udp for an inet bind, and the engine's
	// own word for a unix one (`unix`, `unix_stream`, `unix_datagram`). It is
	// not restricted to two values, because a unix-domain bind has neither and
	// inventing one would describe a socket the host does not have.
	Proto string `json:"proto"`
	// Address is the bind address as written; "*" when only a port is named.
	Address string `json:"address"`
	// Port is null for a unix socket or an unresolvable spelling.
	Port *int `json:"port"`
	// Socket is "unix:/run/x.sock" and the like; null for an inet socket.
	Socket *string `json:"socket"`
}

// Route is one edge from an input to an output, through an ordered filter
// chain. §3.1's rule for the service graph applies here: the probe publishes
// the edge, never the assembled pipeline.
type Route struct {
	// To is the output ids this input feeds, sorted. Empty with
	// `outcome: unresolved` means the routing rule exists and this build cannot
	// evaluate it; empty with `outcome: dropped` means nothing is forwarded.
	To []string `json:"to"`
	// Filters is the filter ids in chain order — the one array this collector
	// does not sort, because a filter chain is a sequence.
	Filters []string `json:"filters"`
	// Condition is the verbatim matcher in force ("if [type] == \"app\""),
	// published and never evaluated.
	Condition *string `json:"condition"`
	// Outcome is resolved|unresolved|dropped.
	Outcome string `json:"outcome"`
}

// Filter is one transform declaration, by name only.
type Filter struct {
	ID    string `json:"id"`
	Agent string `json:"agent"`
	// Kind is the engine's own plugin word, verbatim: `mutate`, `remap`,
	// `lua`, `record_modifier`. It is provenance, not a category.
	Kind string `json:"kind"`
	// Name is the declaration's own name; null when it has none.
	Name *string `json:"name"`
}

// Output is one declaration of where the data goes.
type Output struct {
	ID    string `json:"id"`
	Agent string `json:"agent"`
	// Kind is network|file|discard|agent|unknown.
	Kind string `json:"kind"`
	// Target is a destination **on this host**: a root-relative path for a file
	// sink, "unix:/path" for a local socket. Null otherwise — a remote address
	// is not published (the package comment's second rule).
	Target *string `json:"target"`
	// TargetScope is local|offhost|unknown|none, which is what makes a null
	// target interpretable.
	TargetScope string `json:"target_scope"`
	// Protocol is the transport family the declaration names, verbatim or
	// normalised to the engine's own word: elasticsearch, loki, otlp_grpc,
	// splunk_hec, prometheus_remote_write, syslog, kafka… Null when it names
	// none. It is not a destination: it says how the data leaves, not who
	// receives it.
	Protocol *string `json:"protocol"`
	// Auth is the material the output presents, as form and reference.
	Auth Auth `json:"auth"`
	// TLS is tri-state: true when the declaration enables it, false when it
	// explicitly does not, null when it does not say.
	TLS *bool `json:"tls"`
	// Enabled is tri-state, same rule as inputs[].enabled.
	Enabled *bool `json:"enabled"`
	// Origin points a human at the declaration.
	Origin Origin `json:"origin"`
}

// Reference names a piece of material without carrying it.
type Reference struct {
	// Kind is none|env|file|literal|unset|unknown.
	Kind string `json:"kind"`
	// Ref is the variable name for `env` and the path for `file`. Null for
	// `literal` (the value is in the file at origin, and that is all we say)
	// and for every other kind.
	Ref *string `json:"ref"`
}

// Auth is a Reference plus the one question a reader asks next: is it set?
type Auth struct {
	Reference
	// Present is true when the declaration carries non-empty material, false
	// when it names a slot and leaves it empty, null when we cannot say. The
	// value itself is never published.
	Present *bool `json:"present"`
}

// Override is one key whose effective value came from somewhere other than the
// declaration that sets it — Datadog's documented `DD_*` environment precedence
// is the case this array exists for.
type Override struct {
	Agent string `json:"agent"`
	// Key is the dotted key, as the daemon spells it.
	Key string `json:"key"`
	// From is the source the daemon uses: "environment:/etc/default/datadog-agent"
	// or "file:/etc/vector/vector.toml".
	From string `json:"from"`
	// Ignored names the declaration this one overrode; null when none was seen.
	Ignored *string `json:"ignored"`
	// Value is the winning value's form and reference.
	Value Reference `json:"value"`
}

// Origin is where a declaration was read.
type Origin struct {
	// Path is the file it was read through, root-relative.
	Path string `json:"path"`
	// Realpath is the canonical in-root path, which is what deduplicates two
	// spellings of one file.
	Realpath string `json:"realpath"`
	// Line is the line the declaration opens on, 0 when the grammar has none.
	Line int `json:"line"`
}

// Source is one consulted path. A source that could not answer keeps its
// outcome: "there is nothing here" and "I did not look" are different findings
// (§1.3).
type Source struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// Ptr returns a pointer to v, so a parser can publish a tri-state without a
// local variable per field.
func Ptr[T any](v T) *T { return &v }
