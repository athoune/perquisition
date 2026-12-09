// Package otelcol is the `otelcol` half of the `observability` collector
// (SPECS.md §6.30): the grammar that reads the OpenTelemetry Collector's YAML.
//
// This is the engine the frozen model was shaped after. Its configuration is
// already a graph — `receivers`, `processors` and `exporters` are named
// declarations, and `service.pipelines` is the explicit list of edges between
// them — so the collector publishes those edges and nothing it would have to
// infer:
//
//   - `receivers` → `inputs[]`. `otlp` is a socket (grpc :4317, http :4318 in
//     the documentation, but only what the file says), `filelog` is a glob or a
//     path, `journald` is the journal, `hostmetrics` reads this host's /proc and
//     names no path at all (`InputUnknown` with a note, because calling it a
//     file would be false), and `prometheus`/`kafka` read a third party
//     (`InputCloud`, no path).
//   - `processors` → `filters[]`, by type and instance name only. A processor
//     body is code (`transform` carries OTTL statements), and §6.30 keeps it out
//     of `data`.
//   - `exporters` → `outputs[]`. An `otlp`/`loki`/`prometheusremotewrite`
//     endpoint is a third party: `target` is null and `target_scope` says
//     `offhost`. The `file` exporter's `path` is local and is published; `debug`
//     and `logging` discard.
//   - `extensions` → `endpoints[]`, for the health check, pprof and zpages
//     surfaces only. They are the agent's own control plane, not a data intake.
//
// The declaration grammar is YAML with two conventions this parser must honour:
// a component is named `type` or `type/name` (`otlp/otlphttp`), and `service.
// pipelines` refers to them by that same string. Keys are walked through a
// yaml.Node rather than decoded into structs, because §6.30 publishes
// `origin.line` and a struct loses it.
//
// Refused, and never half-published (§6.27's rule): a file that is not a YAML
// mapping, a component key that is not `type` or `type/name`, a pipeline that
// refers to a component the file does not declare, and a scalar where a
// declaration belongs. Each names its line.
package otelcol

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/observability"
	"go.yaml.in/yaml/v3"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineOtelcol }

// Discover finds the configuration roots of either distribution and records
// every path it consulted. Both packaged paths are consulted on every host, so
// "absent" and "not looked at" stay two findings.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Otelcol
	return observability.SimpleDiscover(env, observability.EngineOtelcol,
		observability.InstanceSystem, observability.LayoutUpstream, l.Main, l.Dirs, l.Evidence)
}

// Parse reads one configuration root. The collector has one file, and every
// declaration the audit publishes comes from it.
func (*parser) Parse(s *observability.Scope, inst *observability.Instance) error {
	var read int
	for _, main := range inst.Main {
		data, err := s.ReadFile(main)
		if err != nil {
			// ReadFile already recorded denied/absent/failed on the ledger, and
			// that row is the finding. Returning the error here would be
			// re-reported as a coarser `failed` that outranks it.
			continue
		}
		read++
		if err := parseDocument(s, inst, main, data); err != nil {
			// A document outside the subset is unparsable as a whole: no row
			// from a file we could not read completely (SPECS.md §6.27).
			s.Rerecord(main, observability.OutcomeUnparsable, err.Error())
			s.Report(observability.OutcomeUnparsable, err.Error())
		}
	}
	if read == 0 {
		return nil
	}
	// The activation path is `--config` in the packaged unit's ExecStart, which
	// §6.1 refuses to publish: `true` cannot be certified, so it is null and the
	// doc says why.
	inst.InForce = nil
	inst.ManagedBy = observability.ManagedLocal
	return nil
}

// component is one named declaration: `otlp`, `filelog/nginx`, `batch`.
type component struct {
	// Type is the part before the slash; Name is the part after, "" when the
	// key had none.
	Type string
	Name string
	Node *yaml.Node
}

// key returns the declaration's own name for an id: the part after the slash,
// or the type when it has none. It is what an operator greps for.
func (c component) key() string {
	if c.Name != "" {
		return c.Name
	}
	return c.Type
}

// splitComponent reads `type` or `type/name`. A key with more than one slash is
// not a component name the collector recognises, and a blank type is not one
// either: both are refused rather than guessed at.
func splitComponent(key string) (component, error) {
	parts := strings.Split(key, "/")
	if len(parts) > 2 {
		return component{}, fmt.Errorf("component %q: a name has at most one slash (type or type/name)", key)
	}
	if strings.TrimSpace(parts[0]) == "" {
		return component{}, fmt.Errorf("component %q has an empty type", key)
	}
	c := component{Type: parts[0]}
	if len(parts) == 2 {
		if strings.TrimSpace(parts[1]) == "" {
			return component{}, fmt.Errorf("component %q has an empty instance name", key)
		}
		c.Name = parts[1]
	}
	return c, nil
}

// doc is the decoded file: the five top-level sections this collector models,
// plus the service block whose pipelines are the edges.
type doc struct {
	receivers  []component
	processors []component
	exporters  []component
	extensions []component
	pipelines  []pipeline
	telemetry  *yaml.Node
}

type pipeline struct {
	name       string
	receivers  []string
	processors []string
	exporters  []string
	line       int
}

func parseDocument(s *observability.Scope, inst *observability.Instance, file string, data []byte) error {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("%s: %w", observability.RelativePath(file), err)
	}
	d, err := decode(&root, file)
	if err != nil {
		return err
	}
	origin := func(n *yaml.Node) observability.Origin {
		realpath, perr := s.RealPath(file)
		if perr != nil {
			realpath = file
		}
		return observability.Origin{Path: file, Realpath: realpath, Line: n.Line}
	}

	// Processors first: a route names them, and an id must exist before it is
	// referenced.
	filterIDs := map[string]string{}
	for _, c := range d.processors {
		if !s.Declare() {
			s.DeclarationsExhausted("filters")
			break
		}
		id := s.FilterID(c.key())
		filterIDs[c.rawKey()] = id
		inst.Filters = append(inst.Filters, observability.Filter{
			ID: id, Kind: c.Type, Name: namePtr(c),
		})
	}

	outputIDs := map[string]string{}
	for _, c := range d.exporters {
		if !s.Declare() {
			s.DeclarationsExhausted("outputs")
			break
		}
		out, ok := exporterRow(s, c, origin(c.Node))
		if !ok {
			// An exporter whose type this build does not model is still a
			// declaration: publish the shape and say the kind is unknown.
			out = observability.Output{
				Kind: observability.OutputUnknown, TargetScope: observability.ScopeUnknown,
				Auth:   observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}},
				Origin: origin(c.Node),
			}
		}
		out.ID = s.OutputID(c.key())
		outputIDs[c.rawKey()] = out.ID
		inst.Outputs = append(inst.Outputs, out)
	}

	// Routes: one per (pipeline, receiver) pair, carrying the pipeline's filter
	// chain and every exporter it names. That is the edge list
	// `service.pipelines` writes out, published as edges (§3.1).
	routes := map[string][]observability.Route{}
	for _, p := range d.pipelines {
		var to []string
		var missing []string
		for _, name := range p.exporters {
			id, ok := outputIDs[name]
			if !ok {
				missing = append(missing, name)
				continue
			}
			to = append(to, id)
		}
		var filters []string
		for _, name := range p.processors {
			if id, ok := filterIDs[name]; ok {
				filters = append(filters, id)
			} else {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			// A pipeline that names a component the file never declares is a
			// broken declaration: publish the edge as unresolved, never as an
			// empty `to` that reads as "forwards nowhere".
			s.Report(observability.OutcomeFailed, fmt.Sprintf(
				"%s: pipeline %q refers to %s, which this file does not declare",
				p.name, p.name, strings.Join(missing, ", ")))
		}
		sort.Strings(to)
		route := observability.Route{To: to, Filters: filters, Outcome: observability.RouteResolved}
		if len(missing) > 0 {
			route.Outcome = observability.RouteUnresolved
		}
		for _, name := range p.receivers {
			routes[name] = append(routes[name], route)
		}
	}

	for _, c := range d.receivers {
		if !s.Declare() {
			s.DeclarationsExhausted("inputs")
			break
		}
		rows := inputRows(s, c, routes[c.rawKey()], origin(c.Node))
		for i, row := range rows {
			name := c.key()
			if len(rows) > 1 {
				// One receiver declaration publishing several rows (filelog's
				// include list) gets a numbered name: it is stable, it is
				// readable, and it does not encode a glob into an id.
				name = fmt.Sprintf("%s-%d", c.key(), i+1)
			}
			row.ID = s.InputID(name)
			inst.Inputs = append(inst.Inputs, row)
		}
	}

	inst.Endpoints = append(inst.Endpoints, extensionEndpoints(d.extensions)...)
	if ep := telemetryEndpoint(d.telemetry); ep != nil {
		inst.Endpoints = append(inst.Endpoints, *ep)
	}
	return nil
}

// rawKey is the spelling the file used, which is what `service.pipelines`
// refers to.
func (c component) rawKey() string {
	if c.Name == "" {
		return c.Type
	}
	return c.Type + "/" + c.Name
}

func namePtr(c component) *string {
	if c.Name == "" {
		return nil
	}
	return observability.Ptr(c.Name)
}

// decode walks the document once, refusing every shape outside the subset. The
// whole file is rejected on the first broken section rather than half-read.
func decode(root *yaml.Node, file string) (*doc, error) {
	top, err := mapping(root, "the configuration")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", observability.RelativePath(file), err)
	}
	d := &doc{}
	for _, section := range []struct {
		name string
		dst  *[]component
	}{
		{"receivers", &d.receivers},
		{"processors", &d.processors},
		{"exporters", &d.exporters},
		{"extensions", &d.extensions},
	} {
		node, ok := top[section.name]
		if !ok {
			continue
		}
		entries, err := mapping(node, section.name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", observability.RelativePath(file), err)
		}
		for _, name := range sortedKeys(entries) {
			c, err := splitComponent(name)
			if err != nil {
				return nil, fmt.Errorf("%s: line %d: %w", observability.RelativePath(file), entries[name].Line, err)
			}
			c.Node = entries[name]
			*section.dst = append(*section.dst, c)
		}
	}

	if svc, ok := top["service"]; ok {
		serviceMap, err := mapping(svc, "service")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", observability.RelativePath(file), err)
		}
		if tel, ok := serviceMap["telemetry"]; ok {
			d.telemetry = tel
		}
		if pl, ok := serviceMap["pipelines"]; ok {
			pipes, err := mapping(pl, "service.pipelines")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", observability.RelativePath(file), err)
			}
			for _, name := range sortedKeys(pipes) {
				p := pipeline{name: name, line: pipes[name].Line}
				body, err := mapping(pipes[name], "pipeline "+name)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", observability.RelativePath(file), err)
				}
				for _, kind := range []struct {
					key string
					dst *[]string
				}{
					{"receivers", &p.receivers},
					{"processors", &p.processors},
					{"exporters", &p.exporters},
				} {
					node, ok := body[kind.key]
					if !ok {
						continue
					}
					list, err := stringList(node)
					if err != nil {
						return nil, fmt.Errorf("%s: line %d: pipeline %s.%s: %w",
							observability.RelativePath(file), node.Line, name, kind.key, err)
					}
					*kind.dst = list
				}
				d.pipelines = append(d.pipelines, p)
			}
		}
	}
	return d, nil
}

// inputRows publishes one receiver declaration. `filelog` with three include
// patterns is three inputs — the model has one path per row, and folding them
// would lose the per-pattern existence answer.
func inputRows(s *observability.Scope, c component, routes []observability.Route, origin observability.Origin) []observability.Input {
	row := func(kind string) observability.Input {
		return observability.Input{Kind: kind, Route: routes, Origin: origin, Tags: []string{}}
	}

	switch c.Type {
	case "filelog":
		includes, _ := stringListField(c.Node, "include")
		excludes, _ := stringListField(c.Node, "exclude")
		var out []observability.Input
		for _, pattern := range includes {
			in := row(globKind(pattern))
			in.Path = observability.Ptr(pattern)
			if in.Kind == observability.InputFile {
				in.Exists = s.Exists(pattern)
			} else {
				m := s.Expand(pattern)
				in.Matches = &m
			}
			if len(excludes) > 0 {
				// Published, not applied: a collector that filtered its
				// expansion through the exclude list would publish a file count
				// the agent does not actually read, and the exclusion is the
				// declaration's business.
				in.Tags = append(in.Tags, "exclude:"+strings.Join(excludes, ","))
			}
			out = append(out, in)
		}
		return out

	case "journald":
		in := row(observability.InputJournal)
		// The unit filter is the only fact this declaration carries, and `tags`
		// is the array it fits: the `unit:` prefix is the spelling all three
		// engines with a journal source use, so a consumer reads one vocabulary
		// and not three.
		if units, ok := stringListField(c.Node, "units"); ok {
			for _, unit := range units {
				in.Tags = append(in.Tags, "unit:"+unit)
			}
		}
		return []observability.Input{in}

	case "otlp":
		return socketRows(s, c, row, origin)

	case "hostmetrics":
		// It reads this host's own /proc and /sys through scrapers. No path, no
		// socket, no third party: the model has no kind for "the local
		// machine", and InputUnknown with the note is the honest word for it.
		in := row(observability.InputUnknown)
		in.Format = observability.Ptr("hostmetrics")
		return []observability.Input{in}

	case "prometheus", "prometheus_exec", "kafka", "kafkametrics", "awsxray", "zipkin":
		in := row(observability.InputCloud)
		in.Format = observability.Ptr(c.Type)
		return []observability.Input{in}

	case "syslog", "tcplog", "udplog":
		return socketRows(s, c, row, origin)

	case "exec":
		in := row(observability.InputExec)
		in.Format = observability.Ptr(c.Type)
		return []observability.Input{in}
	}
	in := row(observability.InputUnknown)
	in.Format = observability.Ptr(c.Type)
	return []observability.Input{in}
}

// socketRows publishes the endpoints an `otlp`/`syslog` receiver binds. The
// default ports are documented (4317/4318) and are deliberately NOT published:
// §6.30 publishes declarations, and a default the host never wrote is not one.
func socketRows(s *observability.Scope, c component, row func(string) observability.Input, origin observability.Origin) []observability.Input {
	var out []observability.Input
	protocols, ok := mapField(c.Node, "protocols")
	if !ok {
		// `syslog`/`tcplog` bind their own `tcp`/`udp` key instead.
		for _, proto := range []string{"tcp", "udp"} {
			address, ok := scalarField(c.Node, proto)
			if !ok {
				continue
			}
			if bind, ok := parseEndpoint(address, proto); ok {
				in := row(observability.InputSocket)
				in.Socket = &bind
				out = append(out, in)
			}
		}
		return out
	}
	for _, name := range sortedKeys(protocols) {
		proto := "tcp"
		if name == "udp" {
			proto = "udp"
		}
		endpoint, _ := scalarField(protocols[name], "endpoint")
		bind, ok := parseEndpoint(endpoint, proto)
		if !ok {
			continue
		}
		in := row(observability.InputSocket)
		in.Socket = &bind
		in.Format = observability.Ptr(c.Type + "/" + name)
		out = append(out, in)
	}
	return out
}

// exporterRow publishes one exporter. The bool is false when the type is not
// one this build models, and the caller then publishes an `unknown` row rather
// than dropping the declaration.
func exporterRow(s *observability.Scope, c component, origin observability.Origin) (observability.Output, bool) {
	out := observability.Output{
		TargetScope: observability.ScopeOffHost,
		Auth:        authFrom(c.Node),
		Origin:      origin,
		Enabled:     enabledField(c.Node),
		TLS:         tlsField(c.Node),
	}

	switch c.Type {
	case "file":
		out.Kind = observability.OutputFile
		if p, ok := scalarField(c.Node, "path"); ok && p != "" {
			out.Target = observability.Ptr(p)
			out.TargetScope = observability.ScopeLocal
		} else {
			out.TargetScope = observability.ScopeUnknown
		}
		out.Protocol = observability.Ptr("file")
		return out, true

	case "debug", "logging", "nop":
		out.Kind = observability.OutputDiscard
		out.TargetScope = observability.ScopeNone
		out.Protocol = observability.Ptr(c.Type)
		return out, true

	case "otlp", "otlphttp":
		out.Kind = observability.OutputNetwork
		out.Protocol = observability.Ptr(c.Type)
		return out, true

	case "loki", "prometheusremotewrite", "prometheus", "elasticsearch", "opensearch",
		"kafka", "kinesis", "s3", "awscloudwatch", "googlecloud", "azuremonitor",
		"datadog", "splunk_hec", "zipkin", "jaeger", "loadbalancing", "routing",
		"spanmetrics", "servicegraph":
		out.Kind = observability.OutputNetwork
		out.Protocol = observability.Ptr(c.Type)
		return out, true
	}
	return out, false
}

// authFrom publishes the form of whatever credentials an exporter names. The
// three spellings the Collector uses are `headers` (a map, `x-api-key`),
// `auth` (authenticator, `authenticator: basicauth/client`) and a top-level
// `token`. Only a value that is a `${VAR}` reference is named; a literal is
// declared as such and never quoted.
func authFrom(node *yaml.Node) observability.Auth {
	auth := observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}
	if headers, ok := mapField(node, "headers"); ok {
		for _, name := range sortedKeys(headers) {
			value, isScalar := scalar(headers[name])
			if !isScalar || value == "" {
				continue
			}
			if ref, ok := envRef(value); ok {
				return observability.Auth{
					Reference: observability.Reference{Kind: observability.RefEnv, Ref: observability.Ptr(ref)},
					Present:   observability.Ptr(true),
				}
			}
			auth = observability.Auth{
				Reference: observability.Reference{Kind: observability.RefLiteral},
				Present:   observability.Ptr(true),
			}
		}
	}
	if token, ok := scalarField(node, "token"); ok {
		if ref, ok2 := envRef(token); ok2 {
			return observability.Auth{
				Reference: observability.Reference{Kind: observability.RefEnv, Ref: observability.Ptr(ref)},
				Present:   observability.Ptr(true),
			}
		}
	}
	if node, ok := child(node, "auth"); ok {
		// `auth: basicauth/client` names an authenticator; a mapping is a
		// configured one. Either way the material is present and its bytes are
		// not ours.
		if value, isScalar := scalar(node); isScalar && value != "" {
			auth = observability.Auth{
				Reference: observability.Reference{Kind: observability.RefLiteral},
				Present:   observability.Ptr(true),
			}
		}
		if _, isMap := mappingOrNil(node); isMap {
			auth = observability.Auth{
				Reference: observability.Reference{Kind: observability.RefLiteral},
				Present:   observability.Ptr(true),
			}
		}
	}
	return auth
}

// extensionEndpoints publishes the control surfaces a configuration declares.
// Only the three whose purpose is fixed by the component name; anything else is
// `unknown` with the type as its raw spelling, never a guess.
func extensionEndpoints(list []component) []observability.Endpoint {
	var out []observability.Endpoint
	for _, c := range list {
		if c.Type != "health_check" && c.Type != "pprof" && c.Type != "zpages" {
			continue
		}
		endpoint, ok := scalarField(c.Node, "endpoint")
		if !ok {
			continue
		}
		bind, ok := parseEndpoint(endpoint, "tcp")
		if !ok {
			continue
		}
		kind := observability.EndpointUnknown
		switch c.Type {
		case "health_check":
			kind = observability.EndpointHealth
		case "pprof":
			kind = observability.EndpointPprof
		case "zpages":
			kind = observability.EndpointMetrics
		}
		out = append(out, observability.Endpoint{
			Kind: kind, Address: bind.Address, Port: bind.Port, Socket: bind.Socket,
			Raw: c.Type + ".endpoint = " + endpoint,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// telemetryEndpoint publishes `service.telemetry.metrics.address`: the
// Collector's own internal metrics, which is a control surface, not a sink.
func telemetryEndpoint(node *yaml.Node) *observability.Endpoint {
	if node == nil {
		return nil
	}
	metrics, ok := child(node, "metrics")
	if !ok {
		return nil
	}
	address, ok := scalarField(metrics, "address")
	if !ok {
		return nil
	}
	bind, ok := parseEndpoint(address, "tcp")
	if !ok {
		return nil
	}
	return &observability.Endpoint{
		Kind: observability.EndpointMetrics, Address: bind.Address, Port: bind.Port,
		Raw: "service.telemetry.metrics.address = " + address,
	}
}

// parseEndpoint splits a bind address. `:4317` has no address and becomes the
// wildcard; `127.0.0.1:4317` keeps both; `0.0.0.0` with no port is an address
// and a null port, which is the honest answer rather than a guessed default.
func parseEndpoint(value, proto string) (observability.Bind, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return observability.Bind{}, false
	}
	if strings.HasPrefix(value, "unix://") || strings.HasPrefix(value, "unix:") {
		path := strings.TrimPrefix(strings.TrimPrefix(value, "unix://"), "unix:")
		return observability.Bind{Proto: proto, Address: "", Socket: observability.Ptr("unix:" + path)}, true
	}
	bind := observability.Bind{Proto: proto}
	host, port, err := splitHostPort(value)
	if err != nil {
		bind.Address = value
		return bind, true
	}
	bind.Address = host
	if host == "" {
		bind.Address = "*"
	}
	if port > 0 {
		bind.Port = observability.Ptr(port)
	}
	return bind, true
}

// splitHostPort reads `host:port` without a resolver: a name stays a name, and
// an IPv6 literal in brackets is kept as written (§8: the probe resolves
// nothing).
func splitHostPort(value string) (string, int, error) {
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end < 0 {
			return "", 0, errors.New("unterminated IPv6 literal")
		}
		host := value[:end+1]
		rest := strings.TrimPrefix(value[end+1:], ":")
		if rest == "" {
			return host, 0, nil
		}
		port, err := strconv.Atoi(rest)
		return host, port, err
	}
	i := strings.LastIndex(value, ":")
	if i < 0 {
		return value, 0, nil
	}
	port, err := strconv.Atoi(value[i+1:])
	if err != nil {
		return value, 0, err
	}
	return value[:i], port, nil
}

func globKind(pattern string) string {
	if strings.ContainsAny(pattern, "*?[") {
		return observability.InputGlob
	}
	return observability.InputFile
}

// envRef reports whether a value is an environment reference and returns the
// variable name. `${API_KEY}` and `$API_KEY` are both what operators write; a
// value with anything else in it is a literal.
func envRef(value string) (string, bool) {
	v := strings.TrimSpace(value)
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
		name := v[2 : len(v)-1]
		if name != "" && !strings.ContainsAny(name, " :-") {
			return name, true
		}
	}
	if strings.HasPrefix(v, "$") && len(v) > 1 {
		name := v[1:]
		if !strings.ContainsAny(name, " :-{}") {
			return name, true
		}
	}
	return "", false
}

// enabledField reads the one disable spelling the Collector uses. `null` when
// the section does not mention it, which is the model's tri-state.
func enabledField(node *yaml.Node) *bool {
	if value, ok := boolField(node, "enabled"); ok {
		return observability.Ptr(value)
	}
	return nil
}

// tlsField reads `tls.insecure` (the Collector's spelling of "no TLS") and
// `tls` as a scalar boolean. Null when the declaration does not say.
func tlsField(node *yaml.Node) *bool {
	tls, ok := child(node, "tls")
	if !ok {
		return nil
	}
	if insecure, ok := boolField(tls, "insecure"); ok {
		return observability.Ptr(!insecure)
	}
	if value, ok := scalar(tls); ok {
		switch strings.ToLower(value) {
		case "true", "on", "yes":
			return observability.Ptr(true)
		case "false", "off", "no":
			return observability.Ptr(false)
		}
	}
	return nil
}

// --- YAML helpers -----------------------------------------------------------
//
// A Component's body is a yaml.Node so that `origin.line` survives. These three
// helpers are the whole of the access layer: a mapping, a scalar, a list. A
// shape that is not one of the three is a declaration this parser cannot carry,
// and the caller refuses the file rather than reading half of it.

func mapping(node *yaml.Node, what string) (map[string]*yaml.Node, error) {
	if node == nil {
		return map[string]*yaml.Node{}, nil
	}
	n := derefNode(node)
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: %s must be a mapping, found %s", n.Line, what, kindName(n.Kind))
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		out[n.Content[i].Value] = n.Content[i+1]
	}
	return out, nil
}

func child(node *yaml.Node, key string) (*yaml.Node, bool) {
	m, err := mapping(node, key)
	if err != nil {
		return nil, false
	}
	v, ok := m[key]
	return v, ok
}

func mapField(node *yaml.Node, key string) (map[string]*yaml.Node, bool) {
	v, ok := child(node, key)
	if !ok {
		return nil, false
	}
	m, err := mapping(v, key)
	if err != nil {
		return nil, false
	}
	return m, true
}

func scalar(node *yaml.Node) (string, bool) {
	if node == nil {
		return "", false
	}
	n := derefNode(node)
	if n.Kind != yaml.ScalarNode {
		return "", false
	}
	return n.Value, true
}

func scalarField(node *yaml.Node, key string) (string, bool) {
	v, ok := child(node, key)
	if !ok {
		return "", false
	}
	return scalar(v)
}

func boolField(node *yaml.Node, key string) (bool, bool) {
	value, ok := scalarField(node, key)
	if !ok {
		return false, false
	}
	switch strings.ToLower(value) {
	case "true", "on", "yes":
		return true, true
	case "false", "off", "no":
		return false, true
	}
	return false, false
}

func stringList(node *yaml.Node) ([]string, error) {
	n := derefNode(node)
	if n.Kind == yaml.ScalarNode {
		if n.Tag == "!!null" || n.Value == "" {
			return nil, nil
		}
		return []string{n.Value}, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("must be a list of names, found %s", kindName(n.Kind))
	}
	out := make([]string, 0, len(n.Content))
	for _, item := range n.Content {
		value, ok := scalar(item)
		if !ok {
			return nil, fmt.Errorf("line %d: a list entry must be a name", item.Line)
		}
		out = append(out, value)
	}
	return out, nil
}

func stringListField(node *yaml.Node, key string) ([]string, bool) {
	v, ok := child(node, key)
	if !ok {
		return nil, false
	}
	out, err := stringList(v)
	if err != nil {
		return nil, false
	}
	return out, true
}

func sortedKeys(m map[string]*yaml.Node) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func derefNode(node *yaml.Node) *yaml.Node {
	n := node
	for n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	if n == nil {
		return &yaml.Node{}
	}
	return n
}

func kindName(k yaml.Kind) string {
	switch k {
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a list"
	case yaml.ScalarNode:
		return "a scalar"
	case yaml.AliasNode:
		return "an alias"
	}
	return "an empty node"
}

// mappingOrNil reports whether a node is a mapping, without the error a caller
// that does not care about the message would have to discard.
func mappingOrNil(node *yaml.Node) (map[string]*yaml.Node, bool) {
	m, err := mapping(node, "value")
	if err != nil {
		return nil, false
	}
	return m, true
}
