// Package datadog is the Datadog Agent grammar of the `observability`
// collector (SPECS.md §6.30).
//
// The Agent is the densest declaration store of the seven, and the one whose
// packaging lies loudest about what actually runs. A Debian install carries
// three kinds of YAML under /etc/datadog-agent:
//
//   - `datadog.yaml`, the file the agent loads: the API key, the site, the ports
//     it exposes, and the switches that decide whether logs and traces ship at
//     all;
//   - `conf.d/<check>.d/conf.yaml`, the operator's configuration of one
//     integration: the instances it polls and the log sources it collects;
//   - beside it `conf.yaml.example` (the integration's sample) and
//     `conf.yaml.default` (the integration's default configuration).
//     `datadog-agent integration install` copies all three onto the host, so
//     their presence says nothing by itself about whether the check runs.
//
// # What is published, and what decides it
//
//   - A `.example` is never loaded: its extension is not `.yaml`, and the
//     loader in the agent's own `comp/core/autodiscovery/providers/config_reader.go`
//     skips it for exactly that reason. It is published as one row with
//     `enabled: false` — "this check is installed and nothing reads it" is the
//     finding this engine exists for, so it is a row and never a silence.
//   - A `.default` **is** loaded, and SPECS.md §6.30's table is wrong about it:
//     the loader collects `*.yaml.default` as a *default* configuration and runs
//     it unless a regular configuration of the same check was found — and a
//     regular configuration that is logs-only does not count, because the loader
//     registers a name only for a configuration that carries instances. So the
//     `.default` is published with `enabled: true` when it runs and `false` when
//     a regular configuration shadows it. Publishing `false` unconditionally, as
//     the table reads, would say "nothing loads this" about a file the agent runs
//     on a stock host.
//   - A regular `conf.yaml` is published with `enabled: true`: presence in the
//     `.d` directory *is* the enablement mechanism, and no key in the file turns
//     a check off.
//
// A check instance is a metrics poller of a service, and the model's closed kind
// list has no `poller`: an instance that names a `host`, a `port`, a `*_url` or a
// `jmx_url` is published as `cloud` rather than `unknown`, because `unknown`
// would drop the one fact the row carries. An instance that names nothing (the
// disk check's `use_mount: false`) stays `unknown`: it configures an internal
// collector, and calling that a provider would be the wrong positive. An
// instance that names a unix socket (the docker check's
// `url: unix:///var/run/docker.sock`) is a `socket` row instead — that bind is a
// fact about this host, not about a third party — and it is published as such,
// never as a file.
//
// # Refusals, each deliberate
//
//   - No default port is published. The agent listens on 8125/udp, 5001/tcp and
//     8126/tcp when `datadog.yaml` is silent, and §6.30's rule ("no default the
//     host never wrote") makes those defaults not facts about this host. A port
//     is published because the file spells it, and `GUI_port: -1` (the Linux
//     default, "the GUI is off") is published as nothing at all.
//   - No address off this host is published. `site` names the vendor's intake and
//     `logs_config.logs_dd_url` / `apm_config.apm_dd_url` name a proxy; none of
//     them reaches the JSON. Outputs are `network` rows with a null target and
//     `target_scope: offhost`; what survives is the protocol family, the TLS
//     tri-state and the auth form. TLS is stated only where the file states it:
//     `logs_config.force_use_http: true` is a declaration that logs go over
//     HTTPS, and `logs_config.logs_no_ssl: true` a declaration that they do not;
//     elsewhere the field is null, because the vendor's documented default is not
//     a value this host wrote.
//   - `app_key` is not read at all. It opens the vendor's *API*, not the intake,
//     and this model has no row for it; a credential we never read cannot leak.
//   - `auto_conf.yaml` is not turned into rows. It is the Autodiscovery template
//     for a containerized check: its `%%host%%`-style placeholders are resolved
//     by the agent at discovery time, so publishing them as inputs would put
//     invented paths on a host that never declared them. `metrics.yaml` (metric
//     metadata) and `additional_checksd` (Python check *code*) are not read for
//     the same reason: neither declares a file, a socket or an endpoint.
//   - The second daemon of the same package, `system-probe.yaml`, is read and
//     accounted for but publishes nothing: its keys configure eBPF network and
//     security monitoring, in a vocabulary of their own (`network_config`,
//     `runtime_security_config`, the event monitor's gRPC endpoint), and none of
//     them is a file, a socket or a control surface this model names. It is not
//     `unparsable`: it is a document this grammar reads as YAML and does not
//     model, which is a different fact and is published as such.
//   - `in_force` is null. The packaged unit passes an EnvironmentFile and its
//     ExecStart carries flags this collector refuses to read (§6.1), so the
//     configuration in force cannot be certified. Datadog documents
//     environment-over-file precedence, which is why every documented `DD_*`
//     variable the EnvironmentFiles set becomes an `overrides[]` row naming the
//     variable — and why a key whose variable is set is not published from the
//     YAML at all: we know the file's value lost, and we do not know the winner.
//   - `managed_by` is `fleet` when the file asks to be managed
//     (`remote_configuration.enabled: true`, or `remote_updates: true` for
//     remote configuration changes), `local` when it explicitly opts out
//     (`remote_configuration.enabled: false`), and `unknown` otherwise: recent
//     agents enable Remote Configuration by default, so a file that says nothing
//     is a file that does not answer, which is not the same as "local".
//
// A key this model does not publish is ignored. That is not an unsupported
// construct — `datadog.yaml` carries hundreds of settings with no field here —
// and the difference matters: a construct the grammar cannot honour (more than
// one YAML document, a `<<` merge key, a non-scalar key, a port that is not a
// number) makes the **whole file** `unparsable` and publishes nothing from it,
// while a key nobody models costs nothing (§6.27's rule).
package datadog

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/observability"
)

const (
	// agentConfigName is the file the agent loads, relative to the configuration
	// directory the ladder names. It is matched by base name because the ladder
	// may carry more than one entry point and only one of them is this grammar's.
	agentConfigName = "datadog.yaml"
	// probeConfigName is the system-probe daemon's own configuration, shipped by
	// the same package in the same directory. It is read and accounted for, and
	// publishes nothing: see the package comment.
	probeConfigName = "system-probe.yaml"

	// protocolIntake is the transport family every Datadog output names. It is
	// the vendor's intake protocol, not the vendor's address: the address is
	// never published (§6.30's second line).
	protocolIntake = "datadog"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineDatadog }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones. The ladder is the platform's
// (keywords.observability.datadog): datadog.yaml, system-probe.yaml, the conf.d
// directory, and the two binaries that prove an installation whose
// configuration is in an argv.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Datadog
	return observability.SimpleDiscover(env, observability.EngineDatadog,
		observability.InstanceSystem, observability.LayoutDebian, l.Main, l.Dirs, l.Evidence)
}

// Parse is the grammar: datadog.yaml first (it decides whether anything ships at
// all), then the EnvironmentFiles (they decide which of its keys lost), then
// conf.d, then the routes, which need both ends to exist.
func (*parser) Parse(scope *observability.Scope, inst *observability.Instance) error {
	r := &run{
		scope:     scope,
		inst:      inst,
		seenFiles: map[string]bool{},
	}
	r.collect()
	return nil
}

// run is one traversal of one host. It holds no state that survives Parse: the
// parser is shared by the registry, so a field on it would make two audits of
// two hosts depend on their order.
type run struct {
	scope *observability.Scope
	inst  *observability.Instance

	agent *agentValues

	env []envFile

	// seenFiles deduplicates by realpath: a conf.d reached twice (the packaged
	// directory and a symlink to it, an include and its target) is one file.
	seenFiles map[string]bool

	// globalFilters is the filter chain datadog.yaml's logs_config declares for
	// every log source, in declaration order.
	globalFilters []string

	// logsEnvSet is true when an EnvironmentFile sets DD_LOGS_ENABLED: the file's
	// switch lost and its value is not readable (names only), so the tri-state
	// becomes unknown.
	logsEnvSet bool

	metricsOutID string
	logsOutID    string

	logsOriginPath     string
	logsOriginRealpath string

	// pendingLogs are the input rows whose route to the logs intake is resolved
	// once every source is known, because the output may be declared in
	// datadog.yaml and the sources in conf.d.
	pendingLogs []pendingRoute

	exhausted bool
}

// pendingRoute is one log input waiting for the logs output to exist.
type pendingRoute struct {
	input   int
	filters []string
}

func (r *run) collect() {
	r.readMain()
	r.readEnvironment()
	r.publishAgent()
	r.readConfD()
	r.finalise()
}

// room reserves one published declaration. A cap of ours is named as ours and
// reported once (AGENTS.md rule 8), and the caller stops appending.
func (r *run) room() bool {
	if r.scope.Declare() {
		return true
	}
	if !r.exhausted {
		r.exhausted = true
		r.scope.DeclarationsExhausted("datadog")
	}
	return false
}

// unparsable rewrites a file's row and files the gap. The whole file publishes
// nothing: half a check configuration is a pipeline nobody declared (§6.27).
func (r *run) unparsable(p string, err error) {
	detail := err.Error()
	r.scope.Rerecord(p, observability.OutcomeUnparsable, detail)
	r.scope.Report(observability.OutcomeUnparsable, fmt.Sprintf(
		"%s was read but is not a configuration this grammar can read, so nothing from it was published: %s",
		observability.RelativePath(p), detail))
}

// realpathOf is the canonical in-root spelling of a path, which is the key that
// deduplicates two names for one file.
func (r *run) realpathOf(p string) string {
	if rp, err := r.scope.RealPath(p); err == nil {
		return rp
	}
	return p
}

func (r *run) originOf(p, realpath string, line int) observability.Origin {
	return observability.Origin{Path: p, Realpath: realpath, Line: line}
}

// readMain walks the entry points the ladder found. datadog.yaml is the grammar;
// everything else in `main` is the package's sibling daemon and is read only far
// enough to say whether it parses.
func (r *run) readMain() {
	for _, p := range r.inst.Main {
		switch path.Base(p) {
		case agentConfigName:
			r.readAgent(p)
		default:
			r.readSibling(p)
		}
	}
}

// readSibling reads a file of the same installation that this grammar does not
// model. It is read rather than ignored because a broken system-probe.yaml is a
// fact about the host, and its row has to say which file we looked at.
func (r *run) readSibling(p string) {
	data, err := r.scope.ReadFile(p)
	if err != nil {
		return
	}
	if _, err := parseYAML(data); err != nil {
		r.unparsable(p, &subsetError{detail: "not valid YAML: " + err.Error()})
		return
	}
	why := "the system-probe daemon's configuration, which declares no file, socket or control surface this model publishes"
	if path.Base(p) != probeConfigName {
		why = "a sibling of datadog.yaml this grammar does not model"
	}
	r.scope.Annotate(p, why)
}

// readAgent parses the file the agent loads, and only decodes: publication comes
// after the EnvironmentFiles, because a `DD_*` variable decides which of these
// values is still in force.
func (r *run) readAgent(p string) {
	if r.seenFiles[r.realpathOf(p)] {
		return
	}
	data, err := r.scope.ReadFile(p)
	if err != nil {
		return
	}
	r.seenFiles[r.realpathOf(p)] = true

	node, err := parseYAML(data)
	if err != nil {
		r.unparsable(p, err)
		return
	}
	m, err := mappingOf(node)
	if err != nil {
		r.unparsable(p, err)
		return
	}
	v, err := decodeAgent(p, r.realpathOf(p), m)
	if err != nil {
		r.unparsable(p, err)
		return
	}
	r.agent = v
}

// publishAgent emits everything datadog.yaml declares, and the overrides that
// decide which of its keys survived.
func (r *run) publishAgent() {
	if v := r.agent; v != nil {
		r.publishEndpoints(v)
		r.publishFilters(v)
		r.publishOutputs(v)
		r.publishProcessAndContainer(v)
		r.inst.ManagedBy = r.managedBy(v)
	}
	r.publishOverrides()
}

// agentValues is datadog.yaml decoded, not published: every field is a pointer
// or a pair so "written" and "absent" stay two different answers.
type agentValues struct {
	path     string
	realpath string
	m        fields

	apiKey     observability.Auth
	apiKeyLine int

	cmdPort, guiPort, expvarPort, dogstatsdPort *int

	apmPresent        bool
	apmEnabled        *bool
	apmReceiverPort   *int
	apmReceiverSocket *string

	logsEnabled         *bool
	logsConfig          bool
	logsForceHTTP       *bool
	logsNoSSL           *bool
	containerCollectAll *bool
	rules               []logRule

	processCollection *bool
	processExpvarPort *int

	remoteConfig  *bool
	remoteUpdates *bool

	confdPath string
}

// logRule is one `processing_rules` entry, reduced to its name: a rule is code,
// and half-parsing one would publish a redaction that may not happen.
type logRule struct {
	kind string
	name *string
}

func decodeAgent(p, realpath string, m fields) (*agentValues, error) {
	v := &agentValues{path: p, realpath: realpath, m: m}
	var err error

	if v.apiKey, err = secretOf(m.node("api_key")); err != nil {
		return nil, err
	}
	v.apiKeyLine = nodeLine(m.node("api_key"))

	if v.cmdPort, err = m.integer("cmd_port"); err != nil {
		return nil, err
	}
	if v.guiPort, err = m.integer("GUI_port"); err != nil {
		return nil, err
	}
	if v.expvarPort, err = m.integer("expvar_port"); err != nil {
		return nil, err
	}
	if v.dogstatsdPort, err = m.integer("dogstatsd_port"); err != nil {
		return nil, err
	}
	if v.logsEnabled, err = m.boolean("logs_enabled"); err != nil {
		return nil, err
	}
	if v.remoteUpdates, err = m.boolean("remote_updates"); err != nil {
		return nil, err
	}
	if v.confdPath, _, err = m.str("confd_path"); err != nil {
		return nil, err
	}

	if apm, present, cerr := m.child("apm_config"); cerr != nil {
		return nil, cerr
	} else if present {
		v.apmPresent = true
		if v.apmEnabled, err = apm.boolean("enabled"); err != nil {
			return nil, err
		}
		if v.apmReceiverPort, err = apm.integer("receiver_port"); err != nil {
			return nil, err
		}
		if s, ok, serr := apm.str("receiver_socket"); serr != nil {
			return nil, serr
		} else if ok && s != "" {
			v.apmReceiverSocket = observability.Ptr(s)
		}
	}

	if lc, present, cerr := m.child("logs_config"); cerr != nil {
		return nil, cerr
	} else if present {
		v.logsConfig = true
		if v.logsForceHTTP, err = lc.boolean("force_use_http"); err != nil {
			return nil, err
		}
		if v.logsNoSSL, err = lc.boolean("logs_no_ssl"); err != nil {
			return nil, err
		}
		if v.containerCollectAll, err = lc.boolean("container_collect_all"); err != nil {
			return nil, err
		}
		if v.rules, err = decodeRules(lc.node("processing_rules")); err != nil {
			return nil, err
		}
	}

	if pc, present, cerr := m.child("process_config"); cerr != nil {
		return nil, cerr
	} else if present {
		if v.processExpvarPort, err = pc.integer("expvar_port"); err != nil {
			return nil, err
		}
		if coll, ok, serr := pc.child("process_collection"); serr != nil {
			return nil, serr
		} else if ok {
			if v.processCollection, err = coll.boolean("enabled"); err != nil {
				return nil, err
			}
		}
	}

	if rc, present, cerr := m.child("remote_configuration"); cerr != nil {
		return nil, cerr
	} else if present {
		if v.remoteConfig, err = rc.boolean("enabled"); err != nil {
			return nil, err
		}
	}

	return v, nil
}

// secretOf classifies a credential as a form and a reference, never as bytes:
// the Datadog configuration is the densest secret store on a host and §6.30
// publishes what material an output carries, not the material.
func secretOf(n *yaml.Node) (observability.Auth, error) {
	if n == nil {
		return observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}, nil
	}
	value, present, err := textOf(n)
	if err != nil {
		return observability.Auth{}, err
	}
	switch {
	case !present || value == "":
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefUnset},
			Present:   observability.Ptr(false),
		}, nil
	case strings.HasPrefix(value, "ENC["):
		// A secret backend reference: material exists, and which backend
		// resolves it is not this collector's to say.
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefUnknown},
			Present:   observability.Ptr(true),
		}, nil
	}
	if name, ok := envReference(value); ok {
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefEnv, Ref: observability.Ptr(name)},
			Present:   observability.Ptr(true),
		}, nil
	}
	return observability.Auth{
		Reference: observability.Reference{Kind: observability.RefLiteral},
		Present:   observability.Ptr(true),
	}, nil
}

// envReference reads the two spellings a configuration uses to point at the
// environment: `${NAME}` and `$NAME`.
func envReference(value string) (string, bool) {
	if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") {
		if name := value[2 : len(value)-1]; envName(name) {
			return name, true
		}
	}
	if strings.HasPrefix(value, "$") && envName(value[1:]) {
		return value[1:], true
	}
	return "", false
}

// envName is the shell spelling of a variable name. It is what makes
// `$1` or `$$` a literal and `$DD_API_KEY` a reference.
func envName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		switch {
		case c == '_', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// decodeRules reads a `processing_rules` list into names. The `pattern` is where
// the customer data is and is never touched.
func decodeRules(n *yaml.Node) ([]logRule, error) {
	items, err := seqOf(n)
	if err != nil {
		return nil, err
	}
	out := make([]logRule, 0, len(items))
	for _, item := range items {
		f, err := mappingOf(item)
		if err != nil {
			return nil, err
		}
		rule := logRule{kind: "unknown"}
		if kind, present, err := f.str("type"); err != nil {
			return nil, err
		} else if present && kind != "" {
			rule.kind = kind
		}
		if name, present, err := f.str("name"); err != nil {
			return nil, err
		} else if present && name != "" {
			rule.name = observability.Ptr(name)
		}
		out = append(out, rule)
	}
	return out, nil
}

// publishEndpoints emits the agent's own control surfaces. A port the file did
// not write is not published, and a key an EnvironmentFile overrides is not
// published either: the file's value lost and the winner is not readable.
func (r *run) publishEndpoints(v *agentValues) {
	type portDecl struct {
		kind string
		key  string
		port *int
	}
	decls := []portDecl{
		{observability.EndpointAPI, "cmd_port", v.cmdPort},
		{observability.EndpointAPI, "GUI_port", v.guiPort},
		{observability.EndpointMetrics, "expvar_port", v.expvarPort},
		{observability.EndpointStatsd, "dogstatsd_port", v.dogstatsdPort},
		// The APM receiver is the trace intake. §6.30's closed list has no
		// trace-intake kind, and `unknown` would lose the fact, so it is
		// published as `api` with the raw declaration naming it.
		{observability.EndpointAPI, "apm_config.receiver_port", v.apmReceiverPort},
		{observability.EndpointMetrics, "process_config.expvar_port", v.processExpvarPort},
	}
	for _, d := range decls {
		if d.port == nil || *d.port <= 0 || r.overridden(d.key) {
			continue
		}
		if !r.room() {
			return
		}
		r.inst.Endpoints = append(r.inst.Endpoints, observability.Endpoint{
			Kind: d.kind,
			Port: d.port,
			Raw:  fmt.Sprintf("%s: %d", d.key, *d.port),
		})
	}

	if v.apmReceiverSocket == nil || r.overridden("apm_config.receiver_socket") {
		return
	}
	if !r.room() {
		return
	}
	r.inst.Endpoints = append(r.inst.Endpoints, observability.Endpoint{
		Kind:   observability.EndpointAPI,
		Socket: observability.Ptr("unix:" + *v.apmReceiverSocket),
		Raw:    "apm_config.receiver_socket: " + *v.apmReceiverSocket,
	})
}

// publishFilters emits datadog.yaml's global processing rules. They are the head
// of every log source's chain, so the ids are allocated before any source.
func (r *run) publishFilters(v *agentValues) {
	r.globalFilters = r.publishRuleChain(v.rules)
}

// publishRuleChain publishes one `processing_rules` list and returns the ids in
// declaration order, which is the one array this model does not sort: a filter
// chain is a sequence.
func (r *run) publishRuleChain(rules []logRule) []string {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		name := rule.kind
		if rule.name != nil {
			name = *rule.name
		}
		id := r.scope.FilterID(name)
		if !r.room() {
			break
		}
		r.inst.Filters = append(r.inst.Filters, observability.Filter{
			ID:   id,
			Kind: rule.kind,
			Name: rule.name,
		})
		out = append(out, id)
	}
	return out
}

// publishOutputs emits the three ways data leaves this agent. Each one needs a
// declaration of its own: an API key for metrics and traces, a log switch for
// logs. The default destination is the vendor's intake, which is off this host.
func (r *run) publishOutputs(v *agentValues) {
	auth, declared := r.effectiveAPIKey()
	if declared {
		r.metricsOutID = r.publishOutput(outputSpec{
			name:   "intake",
			auth:   auth,
			origin: r.originOf(v.path, v.realpath, v.apiKeyLine),
		})
	}
	if v.logsConfig || v.logsEnabled != nil || r.logsEnvSet {
		r.publishLogsOutput()
	}
	if v.apmPresent {
		// No input feeds traces: tracers connect to the receiver, which is an
		// endpoint, and the pipeline beyond it is the agent's.
		r.publishOutput(outputSpec{
			name:    "apm",
			auth:    auth,
			enabled: r.known("apm_config.enabled", v.apmEnabled),
			origin:  r.originOf(v.path, v.realpath, nodeLine(v.m.node("apm_config"))),
		})
	}
}

// outputSpec is one output row, minus the fields every Datadog output shares.
type outputSpec struct {
	name    string
	auth    observability.Auth
	tls     *bool
	enabled *bool
	origin  observability.Origin
}

func (r *run) publishOutput(spec outputSpec) string {
	id := r.scope.OutputID(spec.name)
	if !r.room() {
		return ""
	}
	r.inst.Outputs = append(r.inst.Outputs, observability.Output{
		ID:          id,
		Kind:        observability.OutputNetwork,
		Target:      nil,
		TargetScope: observability.ScopeOffHost,
		Protocol:    observability.Ptr(protocolIntake),
		Auth:        spec.auth,
		TLS:         spec.tls,
		Enabled:     spec.enabled,
		Origin:      spec.origin,
	})
	return id
}

// publishLogsOutput emits the log intake, once. It is called from the main file
// and again from the sources, because either end may declare that logs ship.
func (r *run) publishLogsOutput() string {
	if r.logsOutID != "" {
		return r.logsOutID
	}
	origin := r.originOf(r.logsOriginPath, r.logsOriginRealpath, 0)
	var enabled, tls *bool
	if v := r.agent; v != nil {
		origin = r.originOf(v.path, v.realpath, nodeLine(v.m.node("logs_enabled")))
		enabled = r.known("logs_enabled", v.logsEnabled)
		noSSL := r.known("logs_config.logs_no_ssl", v.logsNoSSL)
		forceHTTP := r.known("logs_config.force_use_http", v.logsForceHTTP)
		switch {
		case noSSL != nil && *noSSL:
			// `logs_no_ssl` is the documented way to send logs unencrypted.
			tls = observability.Ptr(false)
		case forceHTTP != nil && *forceHTTP:
			// `force_use_http` never falls back to raw TCP and sends over
			// HTTPS, which is the declaration that TLS is in force.
			tls = observability.Ptr(true)
		}
	}
	r.logsOutID = r.publishOutput(outputSpec{
		name:    "logs",
		auth:    r.apiKeyForm(),
		tls:     tls,
		enabled: enabled,
		origin:  origin,
	})
	return r.logsOutID
}

// effectiveAPIKey is the key the agent will present, and whether anything
// declared one. The EnvironmentFile outranks the YAML (a documented Datadog
// precedence), and we know the variable's *name*, so the form is `env` even
// though the value is not readable.
func (r *run) effectiveAPIKey() (observability.Auth, bool) {
	if name, _, value := r.envVar("api_key"); name != "" {
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefEnv, Ref: observability.Ptr(name)},
			Present:   observability.Ptr(value),
		}, true
	}
	if v := r.agent; v != nil {
		return v.apiKey, v.apiKey.Kind != observability.RefNone
	}
	return observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}, false
}

// apiKeyForm is the effective key as a form only, for the outputs that ship
// logs or traces.
func (r *run) apiKeyForm() observability.Auth {
	auth, _ := r.effectiveAPIKey()
	return auth
}

// known returns a tri-state a `DD_*` variable may have overridden: an override
// makes the file's value unknown, because the variable's value is not read.
func (r *run) known(key string, value *bool) *bool {
	if r.overridden(key) {
		return nil
	}
	return value
}

// managedBy decides who owns the configuration in force. It is the one place
// where a default the host wrote nothing about must not be published as a fact:
// recent agents enable Remote Configuration by default, so silence is `unknown`.
func (r *run) managedBy(v *agentValues) string {
	if r.envVarPresent("remote_configuration.enabled") || r.envVarPresent("remote_updates") {
		return observability.ManagedUnknown
	}
	if v.remoteConfig != nil || v.remoteUpdates != nil {
		if (v.remoteConfig != nil && *v.remoteConfig) || (v.remoteUpdates != nil && *v.remoteUpdates) {
			return observability.ManagedFleet
		}
		if v.remoteConfig != nil && !*v.remoteConfig {
			return observability.ManagedLocal
		}
	}
	return observability.ManagedUnknown
}

// publishProcessAndContainer publishes the two host-wide sources datadog.yaml
// declares without naming a path.
func (r *run) publishProcessAndContainer(v *agentValues) {
	if v.processCollection != nil && *v.processCollection {
		if id := r.scope.InputID("process-collection"); r.room() {
			r.inst.Inputs = append(r.inst.Inputs, observability.Input{
				ID:      id,
				Kind:    observability.InputUnknown,
				Tags:    []string{},
				Enabled: r.known("process_config.process_collection.enabled", v.processCollection),
				Route:   r.metricsRoute(),
				Origin:  r.originOf(v.path, v.realpath, nodeLine(v.m.node("process_config"))),
			})
		}
	}
	if v.containerCollectAll != nil && *v.containerCollectAll {
		id := r.scope.InputID("container-logs")
		if !r.room() {
			return
		}
		r.inst.Inputs = append(r.inst.Inputs, observability.Input{
			ID:      id,
			Kind:    observability.InputUnknown,
			Tags:    []string{},
			Enabled: r.known("logs_config.container_collect_all", v.containerCollectAll),
			Route:   []observability.Route{},
			Origin:  r.originOf(v.path, v.realpath, nodeLine(v.m.node("logs_config"))),
		})
		r.pendingLogs = append(r.pendingLogs, pendingRoute{input: len(r.inst.Inputs) - 1})
	}
}

// metricsRoute is the edge from a poller to the metrics intake: resolved when
// the intake is declared, unresolved when nothing says where the data goes.
func (r *run) metricsRoute() []observability.Route {
	if r.metricsOutID == "" {
		return []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteUnresolved}}
	}
	return []observability.Route{{To: []string{r.metricsOutID}, Filters: []string{}, Outcome: observability.RouteResolved}}
}

// finalise resolves the log routes and publishes the log intake when only a
// source declared it.
func (r *run) finalise() {
	if len(r.pendingLogs) > 0 {
		r.publishLogsOutput()
	}
	for _, p := range r.pendingLogs {
		in := &r.inst.Inputs[p.input]
		switch {
		case r.logsOutID == "":
			in.Route = []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteUnresolved}}
		case r.logsEnvSet:
			// The switch is in an EnvironmentFile and its value is not read.
			in.Route = []observability.Route{{To: []string{r.logsOutID}, Filters: p.filters, Outcome: observability.RouteUnresolved}}
		case r.logsEnabledFalse():
			in.Route = []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteDropped}}
		case r.logsEnabledTrue():
			in.Route = []observability.Route{{To: []string{r.logsOutID}, Filters: p.filters, Outcome: observability.RouteResolved}}
		default:
			// The file does not say whether log collection is on, and the
			// pipeline's default is not a value the host wrote.
			in.Route = []observability.Route{{To: []string{r.logsOutID}, Filters: p.filters, Outcome: observability.RouteUnresolved}}
		}
	}
}

func (r *run) logsEnabledFalse() bool {
	return r.agent != nil && r.agent.logsEnabled != nil && !*r.agent.logsEnabled
}

func (r *run) logsEnabledTrue() bool {
	return r.agent != nil && r.agent.logsEnabled != nil && *r.agent.logsEnabled
}

// confDirs is the directories the agent reads check configurations from. The
// declared `confd_path` replaces the packaged one: the agent loads what the file
// names, and the packaged directory is annotated when it is not the one in
// force.
func (r *run) confDirs() []string {
	declared := ""
	if r.agent != nil {
		declared = strings.TrimSpace(r.agent.confdPath)
	}
	if declared == "" || !path.IsAbs(declared) {
		if declared != "" {
			for _, d := range r.inst.Dirs {
				r.scope.Annotate(d, fmt.Sprintf(
					"confd_path=%q is relative and this collector does not resolve it against the agent's working directory, which §6.1 keeps out of reach", declared))
			}
		}
		if r.envVarPresent("confd_path") {
			for _, d := range r.inst.Dirs {
				r.scope.Annotate(d, "DD_CONFD_PATH is set in an EnvironmentFile; the directory enumerated here may not be the one in force")
			}
		}
		return r.inst.Dirs
	}

	for _, d := range r.inst.Dirs {
		if d != declared {
			r.scope.Annotate(d, fmt.Sprintf(
				"datadog.yaml sets confd_path=%s; the agent reads that directory, not this packaged one", declared))
		}
	}
	if _, err := r.scope.Stat(declared); err != nil {
		r.scope.RecordError(declared, err)
		return nil
	}
	r.scope.Record(declared, observability.OutcomeRead, "datadog.yaml sets confd_path to this directory")
	return []string{declared}
}

// outcomeOf maps a read error onto §6.13's closed vocabulary.
func outcomeOf(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return observability.OutcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return observability.OutcomeDenied
	default:
		return observability.OutcomeFailed
	}
}
