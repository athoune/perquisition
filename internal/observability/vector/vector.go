// Package vector is the `Vector` half of the `observability` collector
// (SPECS.md §6.30): the grammar that reads the TOML (or YAML) whose sources,
// transforms and sinks name each other through `inputs`, and whose `api` is the
// agent's endpoint.
//
// It is a parser registered from init(), so the collector, the model and the
// ladder in keywords.yaml are written once and this package owns everything
// between them.
//
// # What is read, and what is published
//
//   - `[sources.<name>]` is one or more `inputs[]` rows. A `file` source is one
//     row per `include` pattern: a pattern with no glob metacharacter is a
//     `file` input with a Stat in `exists`, a pattern with one is a `glob` input
//     whose `matches` is `s.Expand(pattern)` — Vector's own `**` is the
//     semantics the four ports of §1.4 bound. `journald` is `journal`; a
//     receiving socket (`socket`, `syslog`, `http_server`, `vector`,
//     `datadog_agent`, `statsd`) is `socket` with its bind; `exec` is `exec`
//     with argv0 only (§6.19); `prometheus_scrape` is `cloud` (a provider API:
//     no path, no socket, no address); everything else the file can name is
//     `unknown` with the reason on the file's `sources[]` row. A source this
//     build does not recognise is a row on purpose — §6.30's `unknown` exists so
//     that "we cannot classify this" never reads as "nothing here".
//   - `[transforms.<name>]` is one `filters[]` row: the plugin's own word
//     (`remap`, `filter`, `sample`) and the declaration's name. The body is
//     never parsed, never quoted and never summarised: it is code, and §6.30
//     publishes a name rather than a redaction that may not happen.
//   - `[sinks.<name>]` is one `outputs[]` row. `file` and a unix-mode `socket`
//     are LOCAL destinations and publish a root-relative `target` with
//     `target_scope: local`; `blackhole` is `discard`/`none`; `console` is
//     `unknown`/`none` (stdout is a destination this grammar cannot name, and
//     calling it the network would be a wrong positive); every other sink is a
//     network destination with `target: null` and `target_scope: offhost`. The
//     address is never published — not the endpoint, not the URI, not the host
//     part — because a remote collector's name is a fact about a third party
//     (§6.30's second rule). `protocol` is the sink's own type word (`loki`,
//     `elasticsearch`, `splunk_hec_logs`, `console`, `blackhole`); it is null for
//     a `file` sink, whose destination is the path and whose codec the model has
//     no field for.
//   - `inputs = [...]` is the edge list. `route[].to` is the output each source
//     reaches through its transforms, `route[].filters` is the chain in order,
//     and a source nothing consumes is published as one `dropped` route rather
//     than an empty array that reads as "we did not look".
//   - `[api]` is an `endpoints[]` row of kind `api` **when it declares an
//     address**; Vector's `127.0.0.1:8686` default is not a fact about this host
//     and is not published (§6.25's rule for `sshd`'s `Port`). A sink of type
//     `prometheus_exporter` is a scrape surface: it publishes an endpoint of
//     kind `metrics` and an output with `target_scope: none` (nothing is pushed,
//     a scraper comes and asks). A top-level `[prometheus_exporter]` is accepted
//     for the same reason even though Vector's component is a sink — the bind it
//     writes is a declaration either way.
//   - `auth` is published as a form and a reference, never as bytes:
//     `${VAR}`/`$VAR` is `env` with the name, `SECRET[...]` is `unknown` (the
//     backend is not resolved here), an inline value is `literal` with the value
//     left in the file at `origin`, an empty slot is `unset` with
//     `present: false`. `default_api_key` (datadog), `default_token`/`token`
//     (splunk_hec) and `request.headers.Authorization` are read as the same
//     material.
//
// # The three answers this grammar cannot give, and says so
//
//   - `in_force` is null. Vector's activation list is `--config`/`--config-dir`
//     in the unit's `ExecStart`, which §6.1 refuses to read, so "the file the
//     daemon loads" is unknowable here. A `false` inferred from "not the
//     packaged path" would be the cheap wrong positive §6.30 warns about.
//   - `enabled` is null on every row. Vector has no per-component disable: a
//     component is switched off by removing it from the file, or by an
//     orchestrator that writes the file. `true` would be a claim this grammar
//     cannot support, and `false` would be false.
//   - `managed_by` is `local`. Vector has no fleet-management construct in its
//     configuration language (the Vector Operator and the Helm chart write the
//     same file), so the file we read is the declaration that exists.
//
// # Refusals, and why each one is whole-file
//
// A construct outside this build's subset makes the WHOLE file `unparsable` and
// publishes nothing from it (§6.30, §6.27's rule): a top-level section this
// build cannot place (so a `[weird]` table is not silently dropped), a key
// written twice, a YAML merge key, a YAML timestamp, a second YAML document, a
// `.json` file (a grammar this build does not carry), a truncated read (our own
// `max_config_bytes`, named as such). Half a Vector file is a pipeline that
// does not exist.
//
// What is *not* refused, because the file is readable and the finding is the
// defect itself, is published with a gap instead: a component with no `type`, a
// `file` source with no `include`, an `inputs` entry naming a component the file
// does not declare, a transform cycle. Those rows are published and the
// instance is `unparsable` with the sentence — a broken pipeline is a fact
// about the host, and hiding the intact half of it would lose that.
//
// # What is accepted and not published, because the model has no field for it
//
// `data_dir`, `log_schema`, `timezone`, `schema`, `proxy`, `healthchecks`,
// `acknowledgements`: none of them changes what a component reads or where it
// writes, and none has a field in the frozen model. `exclude = [...]` on a file
// source, `include_units`/`exclude_units` on journald, and a file sink's
// `encoding.codec` are the same case: a real part of the declaration the model
// cannot carry. Each is named on the file's `sources[]` row rather than dropped
// in silence, so a reader knows the published set is the include side.
//
// `secret` backends are accepted and annotated: refusing them would lose every
// declaration of a host that uses `SECRET[...]`, and accepting them silently
// would hide that the reference is unresolved.
//
// # One deployment this build does not read
//
// `vector --config-dir /etc/vector` splits the pipeline into
// `sources/`, `transforms/` and `sinks/` subdirectories whose file *name* is the
// component id and whose body is the bare component. This parser reads the flat
// layout (the packaged `vector.yaml`, and the `*.toml`/`*.yaml` files the
// packaged glob loads); it does not descend, because reading those files with
// this grammar would publish the subdirectory name as a top-level section and
// turn a valid deployment into an `unparsable` file.
package vector

import (
	"errors"
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/observability"
	"github.com/athoune/perquisition/internal/tomlconf"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineVector }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Vector
	return observability.SimpleDiscover(env, observability.EngineVector,
		observability.InstanceSystem, observability.LayoutUpstream, l.Main, l.Dirs, l.Evidence)
}

// Parse reads every file Vector loads for this instance and folds it into rows.
func (*parser) Parse(s *observability.Scope, inst *observability.Instance) error {
	docs := make([]*document, 0, len(inst.Main))
	for _, name := range configFiles(s, inst) {
		d, err := load(s, name)
		if errors.Is(err, observability.ErrBudget) {
			// The scope has recorded the refused path and named the cap.
			return err
		}
		if err != nil || d == nil {
			// A read that failed and a read that was cut are already on the
			// ledger with their reason; nothing is published from them.
			continue
		}
		docs = append(docs, d)
	}
	if len(docs) == 0 {
		return nil
	}
	inst.ManagedBy = observability.ManagedLocal

	pipe := newPipeline()
	accepted := make([]*document, 0, len(docs))
	for _, d := range docs {
		if !pipe.read(s, d) {
			continue
		}
		accepted = append(accepted, d)
	}
	pipe.publish(s, inst)
	// The sentences a reader is owed go on the file's own sources[] row, which
	// is where every other "we saw something and could not carry it" belongs.
	for _, d := range accepted {
		for _, note := range d.notes {
			s.Annotate(d.path, note)
		}
	}
	return nil
}

// document is one configuration file reduced to its declarations.
type document struct {
	// path is the absolute spelling this collector read, which is what
	// origin.path carries before the platform makes it root-relative.
	path string
	// realpath is the canonical in-root path, which is what deduplicates two
	// spellings of one file (a symlink beside the file it points at).
	realpath string
	root     *value
	// notes are sentences this build owes the reader: a declaration it accepted
	// and could not publish, or a limit of ours. They land on sources[] rather
	// than in a log.
	notes []string
}

func (d *document) note(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	for _, prev := range d.notes {
		if prev == msg {
			return
		}
	}
	d.notes = append(d.notes, msg)
}

func (d *document) origin(line int) observability.Origin {
	return observability.Origin{Path: d.path, Realpath: d.realpath, Line: line}
}

// configFiles is every file this instance loads: the ladder's entry points plus
// the `*.toml`/`*.yaml`/`*.yml` files of each ladder directory, read once by
// canonical path. Vector loads those three extensions; a `.json`, a `.example`
// or a directory is not in the set.
func configFiles(s *observability.Scope, inst *observability.Instance) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(name string) {
		real, err := s.RealPath(name)
		if err != nil {
			// A path we cannot resolve is still a path we must try to read: the
			// read decides what the ledger says about it.
			real = name
		}
		if seen[real] {
			return
		}
		seen[real] = true
		out = append(out, name)
	}
	for _, name := range inst.Main {
		add(name)
	}
	for _, dir := range inst.Dirs {
		entries, err := s.ReadDir(dir)
		if err != nil {
			// The ladder already recorded the directory and its outcome.
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !configName(entry.Name()) {
				continue
			}
			add(path.Join(dir, entry.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// configName reports whether Vector loads a file of this name by extension.
func configName(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".toml", ".yaml", ".yml":
		return true
	}
	return false
}

// load reads and parses one file. A nil document with a nil error means the file
// was read but must not be published from: a truncated read, a grammar this
// build does not carry, or a parse error — all of them already on the ledger.
func load(s *observability.Scope, name string) (*document, error) {
	// A truncated read is our cap cutting the file, and ReadFileLimited returns
	// exactly the cap for both a cut file and a file of that exact length. The
	// Stat is what tells them apart, so a file that happens to be exactly
	// max_config_bytes is parsed and a longer one is not published at all
	// (§1.3, AGENTS.md rule 8).
	size := int64(-1)
	if info, err := s.Stat(name); err == nil {
		size = info.Size()
	}
	limit := s.Budget().MaxConfigBytes

	data, err := s.ReadFile(name)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) == limit && size != limit {
		if size < 0 {
			// The file filled the cap and could not be stat'ed, so a tail may
			// have been cut. Publishing the prefix would be publishing half a
			// configuration file; the sentence names the cap and the doubt.
			s.Rerecord(name, observability.OutcomeUnparsable, fmt.Sprintf(
				"the read filled max_config_bytes=%d and the file's size could not be read, so a tail may have been cut (our budget); nothing was published",
				limit))
			return nil, nil
		}
		// ReadFile already recorded the file `unparsable` naming the cap.
		return nil, nil
	}

	var root *value
	switch strings.ToLower(path.Ext(name)) {
	case ".toml":
		body, err := tomlconf.Parse(data)
		if err != nil {
			s.Rerecord(name, observability.OutcomeUnparsable, err.Error())
			return nil, nil
		}
		root, err = fromTOML(body)
		if err != nil {
			s.Rerecord(name, observability.OutcomeUnparsable, err.Error())
			return nil, nil
		}
	case ".yaml", ".yml":
		root, err = fromYAML(data)
		if err != nil {
			s.Rerecord(name, observability.OutcomeUnparsable, err.Error())
			return nil, nil
		}
	default:
		s.Rerecord(name, observability.OutcomeUnparsable, fmt.Sprintf(
			"the %q extension is not a grammar this build carries (TOML and YAML are; Vector also reads JSON, which this build refuses by name)",
			path.Ext(name)))
		return nil, nil
	}

	real, err := s.RealPath(name)
	if err != nil {
		real = name
	}
	return &document{path: name, realpath: real, root: root}, nil
}

// component is one declaration of the pipeline.
type component struct {
	kind     string // source | transform | sink
	name     string
	typeWord string
	inputs   []string
	body     *value
	doc      *document
}

func (c *component) key() string { return c.kind + "/" + c.name }

// pipeline is the whole declaration set of one instance, assembled from every
// file before any row is published: a sink in `sinks.yaml` names a source in
// `sources.toml`, and resolving that needs both.
type pipeline struct {
	components []*component
	byName     map[string]*component
	consumers  map[string][]*component
	// filters and outputs map a declaration name to the id the platform
	// allocated, so a route can name what it feeds.
	filters   map[string]string
	outputs   map[string]string
	endpoints []observability.Endpoint
	// reported keeps the per-run findings unique: a cycle or an ambiguous
	// reference is one fact about the file, not one per input row.
	reported map[string]bool
}

func newPipeline() *pipeline {
	return &pipeline{
		byName:    make(map[string]*component),
		consumers: make(map[string][]*component),
		filters:   make(map[string]string),
		outputs:   make(map[string]string),
		reported:  make(map[string]bool),
	}
}

// report files a finding once. Two runs publish the same issues because the
// sentence is keyed by the finding, not by when it was found.
func (p *pipeline) report(s *observability.Scope, outcome, detail string) {
	if p.reported[detail] {
		return
	}
	p.reported[detail] = true
	s.Report(outcome, detail)
}

// sections maps a TOML section to the kind of component it declares.
var sections = []struct{ section, kind string }{
	{"sources", "source"},
	{"transforms", "transform"},
	{"sinks", "sink"},
}

// read validates one document and folds its declarations into the pipeline. It
// returns false when the file is outside this build's subset, in which case
// nothing from it was added: every refusal is decided before the first
// declaration, because half a file is how a parser invents a pipeline.
func (p *pipeline) read(s *observability.Scope, d *document) bool {
	root := d.root
	if root == nil || root.kind != kindMap {
		s.Rerecord(d.path, observability.OutcomeUnparsable, "the document is not a table of sections")
		return false
	}
	for _, key := range root.names() {
		section := root.at(key)
		switch key {
		case "sources", "transforms", "sinks", "api", "prometheus_exporter":
			if section.kind != kindMap && section.kind != kindNull {
				s.Rerecord(d.path, observability.OutcomeUnparsable, fmt.Sprintf(
					"line %d: %q is not a table of declarations", section.line, key))
				return false
			}
		case "data_dir", "log_schema", "healthchecks", "acknowledgements", "timezone", "schema", "proxy":
			// Accepted and deliberately not published: none of them changes what
			// a component reads or where it writes, and the model has no field
			// for any of them (§6.30's "no default the host never wrote").
		case "secret":
			d.note("a [secret] backend is declared: a SECRET[...] reference is published as `unknown` and never resolved, because resolving it would mean reading a provider this build does not carry")
		case "enrichment_tables":
			d.note("enrichment_tables read material for VRL lookups; this build publishes the pipeline's inputs and outputs, not the tables' own sources")
		case "tests":
			d.note("`tests` are fixtures for `vector test`, not the pipeline in force; they are not published")
		default:
			s.Rerecord(d.path, observability.OutcomeUnparsable, fmt.Sprintf(
				"line %d: the top-level key %q is outside this build's Vector subset", section.line, key))
			return false
		}
	}

	if api := root.at("api"); api != nil {
		p.api(d, api)
	}
	if exporter := root.at("prometheus_exporter"); exporter != nil {
		p.metricsEndpoint(d, exporter, "prometheus_exporter")
	}
	for _, sec := range sections {
		p.collect(s, d, sec.section, sec.kind)
	}
	return true
}

// api publishes the agent's own API when — and only when — the file names the
// address it binds.
func (p *pipeline) api(d *document, v *value) {
	if v.kind != kindMap {
		d.note("the api section is not a table of settings, so no endpoint is published")
		return
	}
	if enabled, ok := v.boolean("enabled"); ok && !enabled {
		if _, has := v.text("address"); has {
			d.note("the api declares an address but is disabled here, so no endpoint is published")
		}
		return
	}
	address, ok := v.text("address")
	if !ok || address == "" {
		d.note("the api is declared without an address: Vector's 127.0.0.1:8686 is a default this host never wrote, so no endpoint is published")
		return
	}
	p.endpoints = append(p.endpoints, endpointOf(observability.EndpointAPI, address,
		fmt.Sprintf("api.address = %q", address)))
}

// metricsEndpoint publishes a Prometheus scrape surface. Vector's component is a
// sink (`type = "prometheus_exporter"`, `address = ...`); a top-level section of
// that name is accepted too, because the bind it writes is a declaration either
// way.
func (p *pipeline) metricsEndpoint(d *document, v *value, label string) {
	if v.kind != kindMap {
		d.note("the %s section is not a table of settings, so no endpoint is published", label)
		return
	}
	if enabled, ok := v.boolean("enabled"); ok && !enabled {
		d.note("%s declares an address but is disabled here, so no endpoint is published", label)
		return
	}
	address, ok := v.text("address")
	if !ok {
		address, ok = v.text("listen")
	}
	if !ok || address == "" {
		d.note("%s is declared without an address: its default bind is not a fact about this host, so no endpoint is published", label)
		return
	}
	p.endpoints = append(p.endpoints, endpointOf(observability.EndpointMetrics, address,
		fmt.Sprintf("%s.address = %q", label, address)))
}

// collect folds one section's declarations into the pipeline. A declaration
// defect is published as a gap rather than a refusal: the file is readable, and
// the pipeline it describes is the finding.
func (p *pipeline) collect(s *observability.Scope, d *document, section, kind string) {
	sec := d.root.at(section)
	if sec == nil || sec.kind != kindMap {
		return
	}
	for _, name := range sec.names() {
		decl := sec.at(name)
		if decl == nil || decl.kind != kindMap {
			line := 0
			if decl != nil {
				line = decl.line
			}
			p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
				"%s:%d: %s %q is not a table of settings", d.path, line, kind, name))
			continue
		}
		typeWord, ok := decl.text("type")
		if !ok || typeWord == "" {
			p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
				"%s:%d: %s %q declares no type, so Vector would refuse the configuration", d.path, decl.line, kind, name))
			continue
		}
		inputs, _ := decl.strings("inputs")
		c := &component{kind: kind, name: name, typeWord: typeWord, inputs: inputs, body: decl, doc: d}
		p.components = append(p.components, c)
		if _, dup := p.byName[c.key()]; dup {
			// Two files declaring the same component id: Vector refuses the
			// configuration, and the first (by file path) is the one the graph
			// follows. Both rows are published, so a reader sees the conflict.
			p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
				"%s:%d: %s %q is declared more than once across this instance's files; Vector refuses two components with one id",
				d.path, decl.line, kind, name))
			continue
		}
		p.byName[c.key()] = c
		if kind == "sink" && typeWord == "prometheus_exporter" {
			p.metricsEndpoint(d, decl, "sinks."+name)
		}
	}
}

// publish allocates every id, then every row. Filters first, then outputs, then
// the edges: a route names an output id, so the output must exist before a
// source is published.
func (p *pipeline) publish(s *observability.Scope, inst *observability.Instance) {
	for _, e := range p.endpoints {
		if !s.Declare() {
			s.DeclarationsExhausted("vector endpoints")
			return
		}
		inst.Endpoints = append(inst.Endpoints, e)
	}

	for _, c := range p.components {
		if c.kind != "transform" {
			continue
		}
		if !s.Declare() {
			s.DeclarationsExhausted("vector transforms")
			return
		}
		id := s.FilterID(c.name)
		p.filters[c.name] = id
		inst.Filters = append(inst.Filters, observability.Filter{
			ID: id, Kind: c.typeWord, Name: observability.Ptr(c.name),
		})
	}

	for _, c := range p.components {
		if c.kind != "sink" {
			continue
		}
		if !s.Declare() {
			s.DeclarationsExhausted("vector sinks")
			return
		}
		id := s.OutputID(c.name)
		p.outputs[c.name] = id
		inst.Outputs = append(inst.Outputs, p.outputRow(c, id))
	}

	p.link(s)
	for _, c := range p.components {
		if c.kind != "source" {
			continue
		}
		routes := p.routes(s, c)
		for _, row := range p.sourceRows(s, c) {
			if !s.Declare() {
				s.DeclarationsExhausted("vector sources")
				return
			}
			inst.Inputs = append(inst.Inputs, observability.Input{
				ID:      s.InputID(c.name),
				Kind:    row.kind,
				Path:    row.path,
				Exists:  row.exists,
				Matches: row.matches,
				Socket:  row.bind,
				Format:  row.format,
				Tags:    tagsOrEmpty(row.tags),
				// Vector has no per-component disable: `enabled` stays null
				// rather than claiming a state the file cannot write.
				Enabled: nil,
				Route:   copyRoutes(routes),
				Origin:  c.doc.origin(c.body.line),
			})
		}
	}
}

// outputRow publishes one sink.
func (p *pipeline) outputRow(c *component, id string) observability.Output {
	out := observability.Output{
		ID:          id,
		Kind:        observability.OutputNetwork,
		TargetScope: observability.ScopeOffHost,
		Protocol:    observability.Ptr(c.typeWord),
		Auth:        authOf(c),
		Origin:      c.doc.origin(c.body.line),
	}
	switch c.typeWord {
	case "file":
		out.Kind = observability.OutputFile
		// A codec is not a transport, and the model has no codec field for an
		// output: the declaration is named on sources[] instead of guessed into
		// `protocol`.
		out.Protocol = nil
		out.TargetScope = observability.ScopeUnknown
		if raw, ok := c.body.text("path"); ok && raw != "" {
			switch {
			case strings.Contains(raw, "{{"):
				c.doc.note("file sink %q writes a templated path: a template is not a path this host wrote, so the target is not published", c.name)
			case path.IsAbs(raw):
				out.Target = observability.Ptr(raw)
				out.TargetScope = observability.ScopeLocal
			default:
				c.doc.note("file sink %q writes the relative path %q: the destination is not absolute, so no target is published", c.name, raw)
			}
		} else {
			c.doc.note("file sink %q declares no path, so no destination is published", c.name)
		}
		if _, ok := c.body.at("encoding").text("codec"); ok {
			c.doc.note("file sink %q declares encoding.codec: the model carries no codec field for an output, so the codec is not published", c.name)
		}
	case "console":
		// stdout is a destination this grammar cannot classify: the supervisor may
		// pipe it to the journal or to a network relay. `unknown`/`none` says the
		// output exists and has no destination, which is exactly what the file says.
		out.Kind = observability.OutputUnknown
		out.TargetScope = observability.ScopeNone
	case "blackhole":
		out.Kind = observability.OutputDiscard
		out.TargetScope = observability.ScopeNone
	case "prometheus_exporter":
		// Nothing is pushed: the sink exposes a scrape surface, published in
		// endpoints[], and has no destination of its own.
		out.TargetScope = observability.ScopeNone
	case "socket":
		out.Protocol = observability.Ptr(c.typeWord)
		if raw, ok := c.body.text("path"); ok && path.IsAbs(raw) {
			out.Target = observability.Ptr("unix:" + raw)
			out.TargetScope = observability.ScopeLocal
		}
	default:
		// Every other sink type leaves the machine (http, loki, elasticsearch,
		// kafka, an object store): the address is not published.
	}
	if tls := c.body.at("tls"); tls != nil && tls.kind == kindMap {
		if enabled, ok := tls.boolean("enabled"); ok {
			out.TLS = observability.Ptr(enabled)
		}
	}
	return out
}

// reference classifies the material a declaration carries. It returns the form
// and the reference — never the value.
func reference(raw string) (string, *string) {
	switch {
	case raw == "":
		// The key is there and says nothing: a declared slot left empty.
		return observability.RefUnset, nil
	case strings.Contains(raw, "SECRET["):
		// A secret backend. Naming the backend would mean reading its own
		// declaration and resolving a provider; the reference is published as
		// unknown instead of being half-read.
		return observability.RefUnknown, nil
	}
	if name, ok := envVar(raw); ok {
		return observability.RefEnv, observability.Ptr(name)
	}
	// Everything else is material written in the file at `origin`: the finding.
	return observability.RefLiteral, nil
}

// envVar returns the variable name of a Vector interpolation, which is
// `${NAME}`, `${NAME:-default}`, `${NAME:?message}` or `$NAME`.
func envVar(raw string) (string, bool) {
	if strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") {
		inner := raw[2 : len(raw)-1]
		if i := strings.IndexAny(inner, ":?"); i >= 0 {
			inner = inner[:i]
		}
		if varName(inner) {
			return inner, true
		}
		return "", false
	}
	if strings.HasPrefix(raw, "$") && varName(raw[1:]) {
		return raw[1:], true
	}
	return "", false
}

func varName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// authOf publishes the material a sink presents, as a form and a reference.
func authOf(c *component) observability.Auth {
	none := observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}
	auth := c.body.at("auth")
	if auth != nil && auth.kind != kindMap && auth.kind != kindNull {
		// A declaration we can see and cannot read (a scalar where Vector takes a
		// table). Publishing `none` would say the sink presents nothing.
		return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}, Present: observability.Ptr(true)}
	}
	if auth != nil && auth.kind == kindMap {
		strategy, _ := auth.text("strategy")
		switch strings.ToLower(strategy) {
		case "basic":
			if raw, ok := auth.text("password"); ok {
				return materialOf(raw)
			}
			return emptyAuth()
		case "bearer":
			if raw, ok := auth.text("token"); ok {
				return materialOf(raw)
			}
			return emptyAuth()
		case "":
			// No strategy: the material itself says which form this is.
			if raw, ok := auth.text("password"); ok {
				return materialOf(raw)
			}
			if raw, ok := auth.text("token"); ok {
				return materialOf(raw)
			}
			return emptyAuth()
		default:
			// A strategy this build does not name (aws, azure_credentials, …).
			// There is material; its form is the thing we cannot state.
			return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}, Present: observability.Ptr(true)}
		}
	}
	// The sinks that name their material outside an `auth` table.
	switch {
	case strings.HasPrefix(c.typeWord, "datadog_"):
		if raw, ok := c.body.text("default_api_key"); ok {
			return materialOf(raw)
		}
	case strings.HasPrefix(c.typeWord, "splunk_hec"):
		if raw, ok := c.body.text("default_token"); ok {
			return materialOf(raw)
		}
		if raw, ok := c.body.text("token"); ok {
			return materialOf(raw)
		}
	}
	if req := c.body.at("request"); req != nil {
		if raw, ok := req.at("headers").text("Authorization"); ok {
			// `Bearer <material>` / `Basic <material>`: the scheme is published
			// as the fact that a header carries material, never the material.
			value := raw
			for _, scheme := range []string{"Bearer ", "Basic "} {
				if len(value) > len(scheme) && strings.EqualFold(value[:len(scheme)], scheme) {
					value = value[len(scheme):]
					break
				}
			}
			return materialOf(value)
		}
	}
	return none
}

// emptyAuth is the declaration that names an auth slot and leaves it empty: the
// form an agent takes when its operator half-configured it.
func emptyAuth() observability.Auth {
	return observability.Auth{
		Reference: observability.Reference{Kind: observability.RefNone},
		Present:   observability.Ptr(false),
	}
}

// materialOf builds an Auth from the *value* of a key, which is never published.
func materialOf(raw string) observability.Auth {
	kind, ref := reference(raw)
	out := observability.Auth{Reference: observability.Reference{Kind: kind, Ref: ref}}
	switch kind {
	case observability.RefUnset:
		out.Present = observability.Ptr(false)
	default:
		out.Present = observability.Ptr(true)
	}
	return out
}

// inputRow is one inputs[] row before it is published: Vector has sources that
// declare no path at all, and a source may declare several.
type inputRow struct {
	kind    string
	path    *string
	exists  *bool
	matches *observability.Matches
	bind    *observability.Bind
	format  *string
	tags    []string
}

// sourceRows turns one source declaration into rows. Every kind that names no
// path is a row, not an omission: §6.30's `journal`, `socket`, `agent`, `cloud`
// and `unknown` are the vocabulary that keeps "waits for a remote agent" and
// "reads nothing" from looking alike.
func (p *pipeline) sourceRows(s *observability.Scope, c *component) []inputRow {
	format := codecOf(c.body)
	switch c.typeWord {
	case "file":
		include, ok := c.body.strings("include")
		if !ok || len(include) == 0 {
			p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
				"%s:%d: source %q (type file) declares no include list this build can read, so Vector would refuse it and nothing is published for it",
				c.doc.path, c.body.line, c.name))
			return nil
		}
		if exclude, ok := c.body.strings("exclude"); ok && len(exclude) > 0 {
			c.doc.note("source %q declares exclude = %d pattern(s): the model has no field for an exclusion, so the include side is published and the exclusions are not", c.name, len(exclude))
		}
		rows := make([]inputRow, 0, len(include))
		for _, pattern := range include {
			if !path.IsAbs(pattern) {
				p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
					"%s: source %q includes the relative pattern %q; Vector requires an absolute path, so it is not published",
					c.doc.path, c.name, pattern))
				continue
			}
			if globMeta(pattern) {
				rows = append(rows, inputRow{
					kind:    observability.InputGlob,
					path:    observability.Ptr(pattern),
					matches: observability.Ptr(s.Expand(pattern)),
					format:  format,
				})
				continue
			}
			rows = append(rows, inputRow{
				kind:   observability.InputFile,
				path:   observability.Ptr(pattern),
				exists: s.Exists(pattern),
				format: format,
			})
		}
		return rows

	case "journald":
		// A journal unit filter is a fact about what is read, and `tags` is the
		// only string array an input carries. The `unit:` prefix is how the three
		// engines that have one agree to spell it (§6.30's `Tags` are labelled
		// facts, not only routing keys — Splunk's `index:`/`sourcetype:` set the
		// precedent).
		var tags []string
		if units, ok := c.body.strings("include_units"); ok {
			for _, unit := range units {
				tags = append(tags, "unit:"+unit)
			}
		}
		if excluded, ok := c.body.strings("exclude_units"); ok && len(excluded) > 0 {
			c.doc.note("source %q excludes %d unit(s) from the journal: excluded units are not published as tags, so only the included ones are named", c.name, len(excluded))
		}
		return []inputRow{{kind: observability.InputJournal, format: format, tags: tags}}

	case "socket", "syslog", "http_server", "vector", "statsd", "datadog_agent":
		if bind, ok := bindOf(c.body); ok {
			return []inputRow{{kind: observability.InputSocket, bind: bind, format: format}}
		}
		c.doc.note("source %q (type %s) declares no bind address this build can read, so no socket is published", c.name, c.typeWord)
		return []inputRow{{kind: observability.InputUnknown, format: format}}

	case "exec":
		if argv, ok := c.body.strings("command"); ok && len(argv) > 0 && argv[0] != "" {
			// argv0 only: the rest of the line is where the token is (§6.19's
			// `command_exe` rule).
			return []inputRow{{kind: observability.InputExec, path: observability.Ptr(argv[0])}}
		}
		if _, ok := c.body.text("command"); ok {
			c.doc.note("source %q runs a shell string: only argv0 is publishable (§6.19) and a shell line has none, so no program is named", c.name)
			return []inputRow{{kind: observability.InputExec}}
		}
		p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
			"%s:%d: source %q (type exec) declares no command, so nothing is published for it", c.doc.path, c.body.line, c.name))
		return nil

	case "prometheus_scrape":
		c.doc.note("source %q scrapes a remote target: it names no path and no socket, and the target address is not published (it is not this host's)", c.name)
		return []inputRow{{kind: observability.InputCloud}}

	case "demo_logs":
		c.doc.note("source %q generates synthetic events: it reads nothing from this host", c.name)
		return []inputRow{{kind: observability.InputUnknown}}

	case "internal_metrics", "internal_logs":
		c.doc.note("source %q is the agent's own telemetry: it reads nothing from this host", c.name)
		return []inputRow{{kind: observability.InputUnknown}}

	case "host_metrics":
		c.doc.note("source %q reads the host's /proc and /sys through the kernel, not through declared paths, which this grammar does not enumerate", c.name)
		return []inputRow{{kind: observability.InputUnknown}}

	case "kubernetes_logs":
		c.doc.note("source %q follows the kubelet's pod log layout, which the file does not spell as a path this build could expand", c.name)
		return []inputRow{{kind: observability.InputUnknown}}

	default:
		c.doc.note("source %q has type %q, which is outside this build's Vector subset: it is published as `unknown` rather than guessed into a path or a socket", c.name, c.typeWord)
		return []inputRow{{kind: observability.InputUnknown, format: format}}
	}
}

// codecOf returns the codec a source declares, if any.
func codecOf(v *value) *string {
	for _, key := range []string{"decoding", "encoding"} {
		if codec, ok := v.at(key).text("codec"); ok && codec != "" {
			return observability.Ptr(codec)
		}
	}
	return nil
}

// bindOf reads a declared bind. `mode` is published verbatim (Vector's own word:
// tcp, udp, unix, unix_stream, unix_datagram) and is left empty when the file
// does not write it — Vector's documented default is tcp, and a default is not a
// fact about this host.
func bindOf(v *value) (*observability.Bind, bool) {
	mode, _ := v.text("mode")
	bind := &observability.Bind{Proto: mode}
	if raw, ok := v.text("path"); ok && raw != "" {
		bind.Socket = observability.Ptr("unix:" + raw)
		return bind, true
	}
	address, ok := v.text("address")
	if !ok || address == "" {
		return nil, false
	}
	if strings.HasPrefix(address, "unix") {
		bind.Socket = observability.Ptr(address)
		return bind, true
	}
	bind.Address, bind.Port, _ = splitAddress(address)
	return bind, true
}

// splitAddress splits a bind address into the parts the model publishes. An
// address it cannot split is kept verbatim with no port: a wrong port is worse
// than a missing one.
func splitAddress(address string) (string, *int, *string) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return address, nil, nil
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return host, nil, nil
	}
	return host, observability.Ptr(port), nil
}

// endpointOf builds one endpoints[] row.
func endpointOf(kind, address, raw string) observability.Endpoint {
	e := observability.Endpoint{Kind: kind, Raw: raw}
	e.Address, e.Port, e.Socket = splitAddress(address)
	return e
}

// link builds the consumer index: for every component name, the transforms and
// sinks that name it as an input.
func (p *pipeline) link(s *observability.Scope) {
	for _, c := range p.components {
		if c.kind == "source" {
			continue
		}
		for _, ref := range c.inputs {
			target, ok := p.resolve(s, ref)
			if !ok {
				p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
					"%s:%d: %s %q names the input %q, which this instance's files do not declare",
					c.doc.path, c.body.line, c.kind, c.name, ref))
				continue
			}
			p.consumers[target.key()] = append(p.consumers[target.key()], c)
		}
	}
	for key, list := range p.consumers {
		sort.Slice(list, func(i, j int) bool { return list[i].key() < list[j].key() })
		p.consumers[key] = list
	}
}

// resolve turns an `inputs` entry into the component it names. Vector accepts
// the bare id (`app`), the namespaced id (`sources.app`) and an output port
// (`app.errors`, `datadog_agent.logs`), so all three are tried, exact match
// first.
func (p *pipeline) resolve(s *observability.Scope, ref string) (*component, bool) {
	kinds := []string{"source", "transform"}
	names := ref
	if i := strings.IndexByte(ref, '.'); i > 0 {
		switch ref[:i] {
		case "sources":
			kinds, names = []string{"source"}, ref[i+1:]
		case "transforms":
			kinds, names = []string{"transform"}, ref[i+1:]
		}
	}

	// An output port is a suffix on the id (`datadog_agent.logs`), so the last
	// segment is tried as a port only when the full id named nothing. A component
	// whose own name contains a dot wins the exact match, which is why the order
	// is exact first.
	candidates := []string{names}
	if i := strings.LastIndexByte(names, '.'); i > 0 {
		candidates = append(candidates, names[:i])
	}
	for _, cand := range candidates {
		var found []*component
		for _, kind := range kinds {
			if c, ok := p.byName[kind+"/"+cand]; ok {
				found = append(found, c)
			}
		}
		switch len(found) {
		case 0:
			continue
		case 1:
			return found[0], true
		default:
			// A source and a transform with one name: Vector requires the
			// namespaced spelling, and the bare form is resolved in declaration
			// order rather than silently. The edge is followed once and the
			// ambiguity is published.
			p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
				"the input id %q is ambiguous: a source and a transform share that name, so Vector requires the namespaced spelling; the source is followed here", cand))
			return found[0], true
		}
	}
	return nil, false
}

// routes follows the edges from one source to the sinks it reaches, one route
// per distinct filter chain. A source nothing forwards is one `dropped` route:
// an empty array would read as "we did not look".
func (p *pipeline) routes(s *observability.Scope, c *component) []observability.Route {
	type arrival struct {
		chain []string
		to    map[string]bool
	}
	order := make([]string, 0, 1)
	arrivals := make(map[string]*arrival)

	var walk func(key string, chain []string, visiting map[string]bool)
	walk = func(key string, chain []string, visiting map[string]bool) {
		for _, next := range p.consumers[key] {
			if next.kind == "transform" {
				if visiting[next.name] {
					p.report(s, observability.OutcomeUnparsable, fmt.Sprintf(
						"%s:%d: transform %q is part of a cycle; Vector refuses it and the chain is followed once",
						next.doc.path, next.body.line, next.name))
					continue
				}
				seen := make(map[string]bool, len(visiting)+1)
				for k := range visiting {
					seen[k] = true
				}
				seen[next.name] = true
				nextChain := append(append([]string{}, chain...), p.filters[next.name])
				walk(next.key(), nextChain, seen)
				continue
			}
			id := p.outputs[next.name]
			if id == "" {
				// The declaration cap stopped allocation; the gap is reported by
				// publish, and a route naming an id that does not exist would be
				// worse than a shorter one.
				continue
			}
			sig := strings.Join(chain, "\x00")
			got := arrivals[sig]
			if got == nil {
				got = &arrival{chain: append([]string{}, chain...), to: make(map[string]bool)}
				arrivals[sig] = got
				order = append(order, sig)
			}
			got.to[id] = true
		}
	}
	walk(c.key(), nil, map[string]bool{c.name: true})

	if len(order) == 0 {
		return []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteDropped}}
	}
	out := make([]observability.Route, 0, len(order))
	for _, sig := range order {
		got := arrivals[sig]
		to := make([]string, 0, len(got.to))
		for id := range got.to {
			to = append(to, id)
		}
		sort.Strings(to)
		out = append(out, observability.Route{
			To:      to,
			Filters: got.chain,
			Outcome: observability.RouteResolved,
		})
	}
	return out
}

// copyRoutes gives every input row its own routes, so the platform's
// normalisation of one row cannot reach another.
func copyRoutes(in []observability.Route) []observability.Route {
	out := make([]observability.Route, len(in))
	for i, r := range in {
		out[i] = observability.Route{
			To:        append([]string{}, r.To...),
			Filters:   append([]string{}, r.Filters...),
			Condition: r.Condition,
			Outcome:   r.Outcome,
		}
	}
	return out
}

// globMeta reports whether a pattern has a glob metacharacter. It is the same
// rule the model's Expand applies; a pattern without one is a literal path and
// gets a Stat instead of an expansion.
func globMeta(pattern string) bool {
	return strings.ContainsAny(pattern, "*?[")
}

// tagsOrEmpty keeps the model's promise that an array is always an array.
func tagsOrEmpty(tags []string) []string {
	if tags == nil {
		return []string{}
	}
	return tags
}
