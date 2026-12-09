// Package filebeat is the Filebeat half of the `observability` collector
// (SPECS.md §6.30): the grammar that reads `/etc/filebeat/filebeat.yml` and the
// module declarations it names — `modules.d/*.yml` through the loader, or the
// inline `filebeat.modules:` list — so a host's audit says what each input
// reads, where the pipeline ships, and which declarations the packages shipped
// switched off.
//
// It is a parser registered from init(), so the collector, the model and the
// ladder in keywords.yaml are written once and this package owns everything
// between them.
//
// # What it publishes
//
// One `inputs[]` row per declared source, because the model's `path` is
// singular and a Filebeat input may list several: a `filestream` with three
// paths reads three things, and folding them into one row would have to drop
// two. `filestream`/`log` paths are `file` or `glob` (a literal is a `Stat`,
// a pattern is the bounded expansion of §6.30); `journald` is `journal`;
// `udp`/`tcp`/`syslog` are `socket` rows carrying the parsed bind;
// `container` is `unknown`, because the files it reads are inside containers
// and are §6.18's; any other type is `unknown` too, with its own word in
// `format` and the gap named — a declaration on this host is published even
// when this build cannot classify it.
//
// One `outputs[]` row per configured `output.*` block. A `file` sink's `path`
// is on this host and is published root-relative; every other sink is an
// address elsewhere, so `target` is null and `target_scope` says `offhost` —
// the audit is not a copy of the operator's vendor relationship (§6.30). A sink
// this build does not classify keeps its row, with `unknown`/`unknown` and its
// own word in `protocol`.
//
// One `filters[]` row per processor, by the processor's own key and its `id`,
// never its body.
//
// # What it refuses, and why
//
//   - A processor body is never parsed. `add_fields` carries the values an
//     operator attached to every event (which may be a customer name or a
//     token), and `script` is code: publishing a redaction a script may not
//     perform is worse than publishing nothing (§6.30's filters rule).
//
//   - `fields:` and `fields_under_root:` values are not published either, for
//     the same reason: the input's `tags` are the label join key the model
//     keeps, and an arbitrary key/value store is not a label list.
//
//   - Credentials are a form and a reference, never bytes. `password` and
//     `api_key` become `literal` (the finding: material written in clear at
//     `origin`), `env` plus the variable name for `${VAR}`, `unset` for a slot
//     declared empty, and `none` when the output declares neither.
//
//     One caveat the model cannot express: Filebeat resolves `${KEY}` from its
//     keystore *before* the environment, with identical syntax, so a `${VAR}`
//     here may be a keystore key rather than an environment variable. The
//     keystore lives in `path.data` (`/var/lib/filebeat/filebeat.keystore` on a
//     package install), not beside the configuration, and it is not read: its
//     values are the secrets the audit exists to avoid carrying. So the row
//     says `env` and names the variable, which is the same reference either way,
//     and never claims the material is in the process environment.
//
//   - No remote address is published, and no URL. A `hosts:` entry may carry
//     userinfo; none of it reaches the JSON.
//
//   - The `output.console` sink is not a `file` and not a `discard`: its events
//     reach the journal of whatever supervised the agent. It is published as
//     `unknown` with `target_scope: none`, which is what the file says.
//
//   - A **shape** this grammar cannot carry makes the whole file `unparsable`
//     and publishes nothing from it: a scalar where a list belongs, a
//     non-mapping where a block belongs, a processor entry with more than one
//     key, a YAML merge key (`<<`) that would import declarations this grammar
//     never saw, invalid YAML. Half a pipeline published as a whole one is the
//     silence the collector exists to avoid (§6.30, §6.27).
//
//   - A **declaration kind** this build does not model is a different thing and
//     takes the other answer. An input type outside the seven read here
//     (`aws-s3`, `http_endpoint`, …) is published as `kind: unknown` with the
//     type word in `format`; a sink outside the five classified (`redis`, …) as
//     an `outputs[]` row with `kind: unknown`, `target_scope: unknown` and the
//     sink word in `protocol`. Both are real declarations on this host and
//     neither is dropped — refusing the file would report a host that reads
//     nothing when its rows were there to publish (§6.18's
//     absence-of-evidence rule). The gap is still named: the detail lands in
//     `sources[].detail` and forces `partial`, so the host never reads as fully
//     seen. Guessing the `kind` or the `target_scope` would be the wrong
//     positive §6.30's vocabulary exists to prevent; `unknown` is the answer it
//     provides.
//
//   - Two whole-file constructs are *named gaps* rather than a refused parse,
//     because publishing nothing would hide the declarations the file does
//     carry: `filebeat.autodiscover` (providers inject inputs at runtime) and
//     `filebeat.config.inputs` (inputs are loaded from other files). Both are
//     reported on the file's source row and force `partial`; the static half
//     is still published, and the detail says it is a half.
//
//   - `filebeat.modules:` (a module declared inline instead of in `modules.d`)
//     is read with the same block reader as a module file, because Filebeat
//     loads it and the `modules` command simply cannot manage it.
//
//   - `monitoring.*` is not published: it ships the agent's own metrics to a
//     second cluster, which is not the telemetry pipeline's destination, and
//     the model's `outputs[]` is that pipeline's (`inputs[]` in, `outputs[]`
//     out).
//
//   - `in_force` stays null. The packaged unit passes `--path.config` and
//     `--path.home` in ExecStart, which §6.1 refuses to read, so this collector
//     cannot certify that the file it read is the one the daemon loads. A
//     `filebeat.config.modules` block means the module files are loaded from
//     files that *are* read here, but the agent's activation is still not ours
//     to certify.
//
//   - A module fileset with no `var.paths` is a row of kind `unknown`: its
//     paths come from the module's `manifest.yml`, which is not in this
//     collector's ladder, and inventing `/var/log/nginx/error.log` from a
//     module name would be exactly the wrong positive §1.3 forbids.
//
//   - `filebeat.config.modules.path` is resolved against `${path.config}` only
//     (the directory of the file that was read, which is what Filebeat's own
//     helper means). A `${path.home}` prefix is a compiled-in location this
//     collector cannot verify, so the declaration is published as
//     `not_attempted` and no module file is read from it.
//
// The sibling products of the Beats family (metricbeat, auditbeat, …) share
// this grammar; only `filebeat` is registered here, and one engine is one
// branch (AGENTS.md).
package filebeat

import (
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/observability"
)

const engineName = observability.EngineFilebeat

// supportedInputTypes is the subset this grammar models. A type outside it is
// still published — see parseInput's default — but the gap is named, because a
// source this build cannot classify must not read as a host that has none.
var supportedInputTypes = []string{
	"filestream", "log", "container", "journald", "udp", "tcp", "syslog",
}

// supportedOutputs is the subset of sinks this grammar classifies. An unknown
// sink is published as `unknown`/`unknown`, never dropped and never guessed:
// whether it is on this host is exactly what the parser cannot answer.
var supportedOutputs = []string{"elasticsearch", "logstash", "kafka", "console", "file"}

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return engineName }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Filebeat
	return observability.SimpleDiscover(env, observability.EngineFilebeat,
		observability.InstanceSystem, observability.LayoutUpstream, l.Main, l.Dirs, l.Evidence)
}

// Parse is the grammar.
func (*parser) Parse(scope *observability.Scope, inst *observability.Instance) error {
	r := &run{scope: scope, inst: inst, real: map[string]string{}}
	r.collect()
	return nil
}

// run is one traversal of one host. It holds no state that survives Parse.
type run struct {
	scope *observability.Scope
	inst  *observability.Instance
	// cfgDir is the directory of the entry point: a relative modules path and
	// `${path.config}` resolve against it.
	cfgDir string
	// outputs are the ids of the published outputs, in declaration order. Every
	// input routes to all of them, because Filebeat has one destination and the
	// file is what says which.
	outputs []string
	// topChain is the top-level `processors:` chain, in declaration order: it
	// applies to every event, so every input's route carries it after its own.
	topChain []string
	// real caches the canonical spelling of a file, which is what `origin`
	// publishes beside the path that was read.
	real map[string]string
	// exhausted says max_declarations stopped us; the cap is reported once.
	exhausted bool
	// gaps are the constructs and kinds this build does not read, filed at the
	// end in file order.
	gaps []gapNote
}

// gapNote is one construct or kind outside this grammar's subset.
type gapNote struct {
	outcome string
	file    string
	line    int
	msg     string
}

func (r *run) collect() {
	// The packaged unit passes --path.config/--path.home on the command line,
	// which §6.1 refuses to publish, so the activation is not ours to certify.
	r.inst.InForce = nil

	var main string
	if len(r.inst.Main) > 0 {
		main = r.inst.Main[0]
		r.cfgDir = path.Dir(main)
	}
	if len(r.inst.Main) > 1 {
		for _, other := range r.inst.Main[1:] {
			r.scope.RecordUnjudged(other, observability.OutcomeNotAttempted,
				"another packaged entry point exists; the ladder's first entry was read")
		}
	}

	doc := &configDoc{managed: observability.ManagedLocal}
	if main != "" {
		data, ok := r.readEntry(main)
		if !ok {
			// A file we could not read completely publishes nothing: the source
			// row already carries the outcome, and half an input list is the
			// silence §6.30 bans (AGENTS.md rule 8, §6.27).
			return
		}
		parsed, err := parseConfig(data)
		if err != nil {
			r.scope.Rerecord(main, observability.OutcomeUnparsable, err.Error())
			return
		}
		doc = parsed
		r.publish(doc, main)
	}

	r.publishModules(doc, main)
	r.flushGaps()
}

// readEntry reads one configuration file and reports whether its content may be
// parsed. The platform owns the read: s.ReadFile bounds it by max_config_bytes,
// records the path, appends it to config_paths[] and, when the read was cut,
// records `unparsable` naming that cap. What ReadFile does not return is whether
// the bytes are the whole file — and a YAML head can be perfectly valid — so the
// file's size is the only thing that decides whether to parse at all. Without
// it, a config over the cap would publish the first 64 KiB as a complete parse,
// which is the same bug in the cheap direction (§1.3, AGENTS.md rule 8).
func (r *run) readEntry(name string) ([]byte, bool) {
	limit := r.scope.Budget().MaxConfigBytes
	size := int64(-1)
	if info, err := r.scope.Stat(name); err == nil {
		size = int64(info.Size())
	}
	data, err := r.scope.ReadFile(name)
	if err != nil {
		return nil, false
	}
	switch {
	case size > limit:
		// The stat and the read cannot normally disagree, but if they do the
		// read may have stopped early without saying so: the row must not read
		// `read` for a file we refuse to parse.
		r.scope.Rerecord(name, observability.OutcomeUnparsable,
			fmt.Sprintf("the file is %d bytes", size))
		return nil, false
	case size < 0 && int64(len(data)) >= limit:
		// No size, and the read filled the cap: we cannot tell a file of exactly
		// max_config_bytes from one that was cut. Publishing either answer would
		// be a guess, so the file is not parsed and the row says why.
		r.scope.Rerecord(name, observability.OutcomeUnparsable, fmt.Sprintf(
			"the file is at least max_config_bytes=%d bytes and its size could not be read (our budget); it was not parsed", limit))
		return nil, false
	}
	return data, true
}

// origin points a human at the declaration. The canonical path is published
// beside the spelling that was read, so two paths to one file compare equal.
func (r *run) origin(file string, line int) observability.Origin {
	real, ok := r.real[file]
	if !ok {
		real = file
		if p, err := r.scope.RealPath(file); err == nil {
			real = p
		}
		r.real[file] = real
	}
	return observability.Origin{Path: file, Realpath: real, Line: line}
}

// room counts one published row and reports the declaration cap once. A parser
// calls it immediately before appending, so a truncated list is always visible
// as a budget flag rather than as a complete one.
func (r *run) room() bool {
	if r.scope.Declare() {
		return true
	}
	if !r.exhausted {
		r.exhausted = true
		r.scope.DeclarationsExhausted("filebeat declarations")
	}
	return false
}

// gap publishes a whole-file construct this build does not read: the file is
// outside the grammar's subset, so the instance says `unparsable` (§6.30).
func (r *run) gap(file string, line int, msg string) {
	r.reportGap(observability.OutcomeUnparsable, file, line, msg)
}

// kindGap publishes a declaration the model can name but this build does not
// model (`inputs[].kind: unknown`, `outputs[].kind: unknown`). The row is real
// and is published; this only says the audit is incomplete, so the host never
// reads as fully seen.
func (r *run) kindGap(file string, line int, msg string) {
	r.reportGap(observability.OutcomeFailed, file, line, msg)
}

// reportGap queues one gap. Gaps are filed at the end, sorted by (file, line),
// so `sources[].detail` reads in the order the file does rather than in the
// order this parser happens to publish outputs, inputs and modules.
func (r *run) reportGap(outcome, file string, line int, msg string) {
	r.gaps = append(r.gaps, gapNote{outcome: outcome, file: file, line: line, msg: msg})
}

// flushGaps files every queued gap twice: on the instance, which is what makes
// the status `partial`, and on the source row, which is what makes it readable
// in `data`.
func (r *run) flushGaps() {
	sort.SliceStable(r.gaps, func(i, j int) bool {
		if r.gaps[i].file != r.gaps[j].file {
			return r.gaps[i].file < r.gaps[j].file
		}
		return r.gaps[i].line < r.gaps[j].line
	})
	for _, g := range r.gaps {
		detail := fmt.Sprintf("line %d: %s", g.line, g.msg)
		r.scope.Report(g.outcome, observability.RelativePath(g.file)+": "+detail)
		r.scope.Annotate(g.file, detail)
	}
}

// publish emits the declarations of one configuration file: outputs first,
// because a route names them by id, then the filters, then the inputs that
// carry both.
func (r *run) publish(doc *configDoc, file string) {
	r.inst.ManagedBy = doc.managed

	r.publishEndpoint(doc, file)
	r.publishOutputs(doc, file)

	for _, f := range doc.processors {
		id := r.scope.FilterID(f.name)
		if !r.room() {
			break
		}
		r.inst.Filters = append(r.inst.Filters, observability.Filter{ID: id, Kind: f.kind, Name: nullable(f.name)})
		r.topChain = append(r.topChain, id)
	}

	for i := range doc.inputs {
		r.publishInput(&doc.inputs[i], file)
	}

	// A module declared inline is read from this file, so its origin — and the
	// note about a fileset whose paths live in the manifest — points here.
	for i := range doc.modules {
		r.publishModule(file, &doc.modules[i])
	}

	switch len(r.outputs) {
	case 0:
		r.scope.Annotate(file, "no output.* is declared: the destination is the agent's default, which is not a fact about this host, so every route is unresolved rather than dropped")
	case 1:
	default:
		r.scope.Annotate(file, fmt.Sprintf(
			"%d output.* blocks are declared; Filebeat refuses to start with more than one, so every route is unresolved", len(r.outputs)))
	}
	r.reportGaps(doc, file)
}

// publishEndpoint publishes the agent's own control surface. Filebeat's only
// one is `http`, which serves its stats; a declared `host` is published and a
// default the host never wrote is not (§6.30, §6.25's rule for sshd's Port).
func (r *run) publishEndpoint(doc *configDoc, file string) {
	http := doc.http
	if http == nil || !http.enabled {
		return
	}
	if http.host == "" {
		r.scope.Annotate(file, fmt.Sprintf(
			"line %d: filebeat http is enabled and declares no host; the bind is the agent's default, which this collector does not publish", http.line))
		return
	}
	if !r.room() {
		return
	}
	address, port := splitHost(http.host)
	r.inst.Endpoints = append(r.inst.Endpoints, observability.Endpoint{
		Kind:    observability.EndpointMetrics,
		Address: address,
		Port:    port,
		Raw:     fmt.Sprintf("http.host: %q", http.host),
	})
}

func (r *run) publishOutputs(doc *configDoc, file string) {
	for i := range doc.outputs {
		o := &doc.outputs[i]
		if !r.room() {
			return
		}
		id := r.scope.OutputID(o.name)
		r.outputs = append(r.outputs, id)
		r.inst.Outputs = append(r.inst.Outputs, observability.Output{
			ID:          id,
			Kind:        o.kind,
			Target:      o.target,
			TargetScope: o.scope,
			Protocol:    o.protocol,
			Auth:        o.auth,
			TLS:         o.tls,
			// An output block's presence *is* Filebeat's enablement: there is no
			// per-output switch to publish null for.
			Enabled: observability.Ptr(true),
			Origin:  r.origin(file, o.line),
		})
		if o.note != "" {
			r.scope.Annotate(file, fmt.Sprintf("line %d: %s", o.line, o.note))
		}
		if o.gap != "" {
			r.kindGap(file, o.line, o.gap)
		}
	}
}

// route is the edge from one input to the pipeline. Filebeat has one output, so
// one route carries every declared id; a file that declares none leaves the
// edge `unresolved`, never `dropped` — the agent would use its default and this
// collector may not name it.
func (r *run) route(chain []string) []observability.Route {
	to := make([]string, len(r.outputs))
	copy(to, r.outputs)
	filters := make([]string, 0, len(chain))
	filters = append(filters, chain...)
	rt := observability.Route{To: to, Filters: filters, Outcome: observability.RouteResolved}
	if len(to) != 1 {
		rt.Outcome = observability.RouteUnresolved
	}
	return []observability.Route{rt}
}

// chain allocates the input's processor rows and returns their ids in chain
// order, followed by the top-level chain every event crosses.
func (r *run) chain(in []declFilter, file string) []string {
	out := make([]string, 0, len(in))
	for _, f := range in {
		id := r.scope.FilterID(f.name)
		if !r.room() {
			break
		}
		r.inst.Filters = append(r.inst.Filters, observability.Filter{ID: id, Kind: f.kind, Name: nullable(f.name)})
		out = append(out, id)
	}
	return append(out, r.topChain...)
}

func (r *run) publishInput(in *declInput, file string) {
	chain := r.chain(in.filters, file)

	var p *string
	var exists *bool
	var matches *observability.Matches
	var socket *observability.Bind
	switch in.kind {
	case observability.InputFile:
		p = observability.Ptr(in.path)
		if !templated(in.path) {
			exists = r.scope.Exists(in.path)
		}
	case observability.InputGlob:
		p = observability.Ptr(in.path)
		m := observability.Matches{Outcome: observability.OutcomeNotAttempted, Paths: []string{}}
		if !templated(in.path) {
			m = r.scope.Expand(in.path)
		}
		matches = &m
	case observability.InputSocket:
		socket = in.bind
	}

	var format *string
	if in.format != "" {
		format = observability.Ptr(in.format)
	}
	tags := in.tags
	if tags == nil {
		tags = []string{}
	}

	if !r.room() {
		return
	}
	r.inst.Inputs = append(r.inst.Inputs, observability.Input{
		ID:      r.scope.InputID(in.name),
		Kind:    in.kind,
		Path:    p,
		Exists:  exists,
		Matches: matches,
		Socket:  socket,
		Format:  format,
		Tags:    tags,
		Enabled: in.enabled,
		Route:   r.route(chain),
		Origin:  r.origin(file, in.line),
	})
	if in.note != "" {
		r.scope.Annotate(file, fmt.Sprintf("line %d: %s", in.line, in.note))
	}
	if in.gap != "" {
		r.kindGap(file, in.line, in.gap)
	}
}

// reportGaps names the constructs that change the input list without being in
// it. They are not a refused parse: the static half is published and the row
// says it is a half.
func (r *run) reportGaps(doc *configDoc, file string) {
	if doc.autodiscover > 0 {
		r.gap(file, doc.autodiscover,
			"filebeat.autodiscover injects inputs from providers at runtime; the inputs published here are the static half of the pipeline, not all of it")
	}
	if doc.configInputs > 0 {
		r.gap(file, doc.configInputs,
			"filebeat.config.inputs loads inputs from other files, which this collector does not read; the inputs published here are the ones filebeat.inputs declares")
	}
}

// publishModules reads the module declarations the loader names, or the ladder's
// modules.d when the file declares no loader.
func (r *run) publishModules(doc *configDoc, main string) {
	var files []string
	seen := map[string]bool{}
	for _, pattern := range r.modulePatterns(doc, main) {
		got, _ := r.scope.Include(pattern)
		for _, f := range got {
			if seen[f] {
				continue
			}
			seen[f] = true
			files = append(files, f)
		}
	}
	sort.Strings(files)
	for _, f := range files {
		r.readModuleFile(f)
	}
}

func (r *run) modulePatterns(doc *configDoc, main string) []string {
	if doc.modulesPath != "" {
		p, ok := r.resolvePath(doc.modulesPath)
		if !ok {
			r.scope.Record(doc.modulesPath, observability.OutcomeNotAttempted, fmt.Sprintf(
				"line %d: the modules path is a template this collector cannot resolve (only ${path.config} is known); no module file was read from it",
				doc.modulesLine))
			return nil
		}
		if info, err := r.scope.Stat(p); err == nil && info.IsDir() {
			p = path.Join(p, "*.yml")
		}
		return []string{p}
	}

	// No declared path: the packaged file uses exactly `${path.config}/modules.d`,
	// and the ladder's `dirs` is that directory. The rows are declarations, and
	// the note says what loads them.
	var out []string
	for _, d := range r.inst.Dirs {
		out = append(out, path.Join(d, "*.yml"))
	}
	if len(out) == 0 {
		return nil
	}
	note := "no module loader is declared (filebeat.config.modules is absent), so nothing loads these files: the modules.d rows below are declarations, not the configuration in force"
	if doc.modulesLine > 0 {
		note = "filebeat.config.modules declares no path, so the ladder's modules.d was read"
	}
	switch {
	case main != "":
		r.scope.Annotate(main, note)
	case len(r.inst.Dirs) > 0:
		r.scope.Annotate(r.inst.Dirs[0], note)
	}
	return out
}

// resolvePath substitutes the one variable this collector can verify:
// `${path.config}` is the directory of the file it just read. `${path.home}` is
// a compiled-in prefix it cannot check, and a relative modules path resolves
// against the config directory, the way Filebeat resolves it.
func (r *run) resolvePath(p string) (string, bool) {
	p = strings.ReplaceAll(p, "${path.config}", r.cfgDir)
	if templated(p) {
		return "", false
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(r.cfgDir, p)
	}
	return p, true
}

func (r *run) readModuleFile(p string) {
	data, ok := r.readEntry(p)
	if !ok {
		return
	}
	mods, err := parseModuleFile(data)
	if err != nil {
		r.scope.Rerecord(p, observability.OutcomeUnparsable, err.Error())
		return
	}
	for i := range mods {
		r.publishModule(p, &mods[i])
	}
}

// publishModule publishes one module block: a row per fileset path, and a row of
// kind `unknown` for a fileset whose paths live in the module's manifest.
func (r *run) publishModule(file string, m *moduleDecl) {
	manifest := 0
	for i := range m.filesets {
		fs := &m.filesets[i]
		enabled := fs.enabled
		if enabled == nil {
			enabled = m.enabled
		}
		name := m.name + "-" + fs.name
		if len(fs.paths) == 0 {
			manifest++
			r.publishInput(&declInput{
				name: name, line: fs.line, kind: observability.InputUnknown,
				tags: []string{}, enabled: enabled,
			}, file)
			continue
		}
		for _, p := range fs.paths {
			kind := observability.InputFile
			if hasGlobMeta(p) {
				kind = observability.InputGlob
			}
			r.publishInput(&declInput{
				name: name, line: fs.line, kind: kind, path: p,
				tags: []string{}, enabled: enabled,
			}, file)
		}
	}
	if manifest > 0 {
		r.scope.Annotate(file, fmt.Sprintf(
			"%d fileset(s) declare no var.paths: their paths come from the module's manifest, which this collector does not read", manifest))
	}
}

// ---- the parsed document ------------------------------------------------

// configDoc is one filebeat.yml reduced to what this grammar publishes. Every
// declaration keeps its line so `origin.line` points a human at it.
type configDoc struct {
	inputs       []declInput
	outputs      []declOutput
	processors   []declFilter
	modulesPath  string
	modulesLine  int
	autodiscover int
	configInputs int
	http         *declHTTP
	managed      string
	// modules are the blocks `filebeat.modules:` declares inline. They are the
	// same shape as a modules.d file, and Filebeat loads them the same way.
	modules []moduleDecl
}

type declInput struct {
	// name is the input's own `id`, or `<module>-<fileset>`. Empty when the
	// file gives none, and the id allocator numbers it.
	name    string
	line    int
	kind    string
	path    string
	bind    *observability.Bind
	format  string
	tags    []string
	enabled *bool
	filters []declFilter
	// note says why this row carries less than the declaration does.
	note string
	// gap is the sentence reported when the declaration is real but outside
	// what this build models: it forces `partial` and lands on the source row.
	gap string
}

type declFilter struct {
	kind string
	name string
}

type declOutput struct {
	name     string
	line     int
	kind     string
	scope    string
	target   *string
	protocol *string
	auth     observability.Auth
	tls      *bool
	note     string
	// gap is the sentence reported when the sink is declared but outside what
	// this build models; it forces `partial`.
	gap string
}

type declHTTP struct {
	enabled bool
	host    string
	line    int
}

type moduleDecl struct {
	name     string
	enabled  *bool
	filesets []filesetDecl
}

type filesetDecl struct {
	name    string
	line    int
	enabled *bool
	paths   []string
}

// parseConfig walks the entry point strictly: anything this grammar cannot
// classify is an error carrying the line, and the caller publishes nothing.
//
// Beats writes its sections as dotted top-level keys (`filebeat.inputs:`,
// `output.elasticsearch:`) as often as nested ones, so every lookup goes through
// dig, which accepts both spellings at every level.
func parseConfig(data []byte) (*configDoc, error) {
	doc := &configDoc{managed: observability.ManagedLocal}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("not valid YAML: %v", err)
	}
	if len(root.Content) == 0 {
		return doc, nil
	}
	top, err := mappingFields(root.Content[0])
	if err != nil {
		return nil, err
	}

	if n, _, err := dig(top, "filebeat", "inputs"); err != nil {
		return nil, err
	} else if n != nil {
		items, err := sequenceOf(n)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			ins, err := parseInput(item)
			if err != nil {
				return nil, err
			}
			doc.inputs = append(doc.inputs, ins...)
		}
	}

	if _, line, err := dig(top, "filebeat", "config", "modules"); err != nil {
		return nil, err
	} else if line > 0 {
		doc.modulesLine = line
	}
	if n, line, err := dig(top, "filebeat", "config", "modules", "path"); err != nil {
		return nil, err
	} else if n != nil {
		p, _, err := text(n)
		if err != nil {
			return nil, err
		}
		doc.modulesPath = p
		doc.modulesLine = line
	}
	if _, line, err := dig(top, "filebeat", "config", "inputs"); err != nil {
		return nil, err
	} else if line > 0 {
		doc.configInputs = line
	}
	if _, line, err := dig(top, "filebeat", "autodiscover"); err != nil {
		return nil, err
	} else if line > 0 {
		doc.autodiscover = line
	}
	// A module may also be declared inline, in `filebeat.modules:`, which the
	// `modules` command cannot manage but Filebeat still loads. Same grammar as
	// a modules.d file, so the same reader.
	if n, _, err := dig(top, "filebeat", "modules"); err != nil {
		return nil, err
	} else if n != nil {
		inline, err := parseModuleBlocks(n)
		if err != nil {
			return nil, err
		}
		doc.modules = append(doc.modules, inline...)
	}

	if n, _, err := dig(top, "management", "enabled"); err != nil {
		return nil, err
	} else if n != nil {
		enabled, err := boolean(n)
		if err != nil {
			return nil, err
		}
		switch {
		case enabled == nil:
			// A template: we cannot tell whether Elastic Fleet owns this agent.
			doc.managed = observability.ManagedUnknown
		case *enabled:
			doc.managed = observability.ManagedFleet
		default:
			doc.managed = observability.ManagedLocal
		}
	}

	if n, line, err := dig(top, "http", "enabled"); err != nil {
		return nil, err
	} else if n != nil {
		enabled, err := boolean(n)
		if err != nil {
			return nil, err
		}
		h := &declHTTP{line: line, enabled: enabled != nil && *enabled}
		if host, _, err := dig(top, "http", "host"); err != nil {
			return nil, err
		} else if host != nil {
			s, _, err := text(host)
			if err != nil {
				return nil, err
			}
			h.host = s
		}
		doc.http = h
	}

	// Processors and outputs are read in document order, so the ids a file gets
	// are the order a human reads it.
	for _, f := range top {
		switch {
		case f.key == "processors":
			fs, err := parseProcessors(f.val)
			if err != nil {
				return nil, err
			}
			doc.processors = append(doc.processors, fs...)
		case f.key == "output":
			sub, err := mappingFields(f.val)
			if err != nil {
				return nil, err
			}
			for _, o := range sub {
				out, err := parseOutput(o)
				if err != nil {
					return nil, err
				}
				doc.outputs = append(doc.outputs, out)
			}
		case strings.HasPrefix(f.key, "output."):
			out, err := parseOutput(field{key: strings.TrimPrefix(f.key, "output."), line: f.line, val: f.val})
			if err != nil {
				return nil, err
			}
			doc.outputs = append(doc.outputs, out)
		}
	}
	return doc, nil
}

func parseInput(n *yaml.Node) ([]declInput, error) {
	fs, err := mappingFields(n)
	if err != nil {
		return nil, err
	}
	typ, ok, err := text(valOf(fs, "type"))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("line %d: an input declares no type", n.Line)
	}
	name, _, err := text(valOf(fs, "id"))
	if err != nil {
		return nil, err
	}
	enabled, err := boolean(valOf(fs, "enabled"))
	if err != nil {
		return nil, err
	}
	tags, err := stringList(valOf(fs, "tags"), "tags")
	if err != nil {
		return nil, err
	}
	sort.Strings(tags)
	if tags == nil {
		tags = []string{}
	}
	filters, err := parseProcessors(valOf(fs, "processors"))
	if err != nil {
		return nil, err
	}
	format, err := formatOf(fs)
	if err != nil {
		return nil, err
	}
	base := declInput{
		name: name, line: n.Line, format: format, tags: tags,
		enabled: enabled, filters: filters,
	}

	switch typ {
	case "filestream", "log":
		paths, err := stringList(valOf(fs, "paths"), "paths")
		if err != nil {
			return nil, err
		}
		if len(paths) == 0 {
			one := base
			one.kind = observability.InputUnknown
			one.note = fmt.Sprintf("this %s input declares no paths, so there is nothing to name as read", typ)
			return []declInput{one}, nil
		}
		out := make([]declInput, 0, len(paths))
		for _, p := range paths {
			one := base
			one.path = p
			one.kind = observability.InputFile
			if hasGlobMeta(p) {
				one.kind = observability.InputGlob
			}
			if templated(p) {
				one.note = fmt.Sprintf(
					"the path %q is an environment template; this collector does not expand it, so existence and matches are not answered", p)
			}
			out = append(out, one)
		}
		return out, nil

	case "journald":
		one := base
		one.kind = observability.InputJournal
		return []declInput{one}, nil

	case "container":
		// The files are inside containers and are §6.18's, so the row names no
		// path and the gap forces `partial`: this build does not read what this
		// declaration feeds.
		one := base
		one.kind = observability.InputUnknown
		one.format = typ
		one.gap = "a container input reads the log files inside containers, which are §6.18's; this collector publishes the declaration and names no path"
		return []declInput{one}, nil

	case "udp", "tcp":
		host, _, err := text(valOf(fs, "host"))
		if err != nil {
			return nil, err
		}
		one := base
		one.kind = observability.InputSocket
		if host == "" {
			one.note = "this socket input declares no host, so no bind is published"
			return []declInput{one}, nil
		}
		b := parseBind(host, typ)
		one.bind = &b
		return []declInput{one}, nil

	case "syslog":
		if base.format == "" {
			// The type *is* the codec declaration: a syslog input that names no
			// format reads syslog frames.
			base.format = "syslog"
		}
		return syslogInputs(fs, base)

	default:
		// A type this build does not model. The declaration is published — its
		// presence is a fact about the host, and dropping it would report a host
		// that reads nothing — with `kind: unknown` and the type word in
		// `format`, which is the only provenance the model can carry for it. The
		// gap is named so the instance is `partial`, never a confident `ok`.
		one := base
		one.kind = observability.InputUnknown
		one.format = typ
		one.gap = fmt.Sprintf("input type %q is not modeled by this build (%s); the declaration is published as an unknown source and its content is not read",
			typ, strings.Join(supportedInputTypes, ", "))
		return []declInput{one}, nil
	}
}

// syslogInputs reads the two spellings of one declaration: Filebeat 8 nests
// `protocol.udp.host`, Filebeat 7 wrote the same thing as the dotted key
// `protocol.udp: {host: …}`. A listener on each protocol is a row of its own,
// because the model's `socket` is one bind.
func syslogInputs(fs []field, base declInput) ([]declInput, error) {
	var binds []observability.Bind
	for _, proto := range []string{"udp", "tcp"} {
		if f := fieldOf(fs, "protocol."+proto); f != nil {
			sub, err := mappingFields(f.val)
			if err != nil {
				return nil, err
			}
			host, _, err := text(valOf(sub, "host"))
			if err != nil {
				return nil, err
			}
			if host != "" {
				binds = append(binds, parseBind(host, proto))
			}
		}
	}
	if f := fieldOf(fs, "protocol"); f != nil {
		if pn := resolve(f.val); pn != nil && pn.Kind == yaml.MappingNode {
			sub, err := mappingFields(f.val)
			if err != nil {
				return nil, err
			}
			for _, proto := range []string{"udp", "tcp"} {
				g := fieldOf(sub, proto)
				if g == nil {
					continue
				}
				b, err := mappingFields(g.val)
				if err != nil {
					return nil, err
				}
				host, _, err := text(valOf(b, "host"))
				if err != nil {
					return nil, err
				}
				if host != "" {
					binds = append(binds, parseBind(host, proto))
				}
			}
		}
	}
	if len(binds) == 0 {
		host, _, err := text(valOf(fs, "host"))
		if err != nil {
			return nil, err
		}
		proto := "udp"
		if s, ok, err := text(valOf(fs, "protocol")); err != nil {
			return nil, err
		} else if ok {
			proto = strings.ToLower(s)
		}
		if host != "" {
			binds = append(binds, parseBind(host, proto))
		}
	}
	if len(binds) == 0 {
		one := base
		one.kind = observability.InputSocket
		one.note = "this syslog input declares no protocol host, so no bind is published"
		return []declInput{one}, nil
	}
	out := make([]declInput, 0, len(binds))
	for _, b := range binds {
		one := base
		one.kind = observability.InputSocket
		bind := b
		one.bind = &bind
		out = append(out, one)
	}
	return out, nil
}

// parseBind splits what the declaration writes. A host with no port keeps a null
// port rather than an invented one; a unix socket is published as
// `unix:/path` with `unix` as the scheme, because a unix-domain bind has neither
// tcp nor udp (model.go's Bind.Proto); a template is published as written with a
// null port.
func parseBind(host, proto string) observability.Bind {
	b := observability.Bind{Proto: proto, Address: host}
	switch {
	case strings.HasPrefix(host, "unix://"):
		b.Address = ""
		b.Proto = "unix"
		b.Socket = observability.Ptr("unix:" + strings.TrimPrefix(host, "unix://"))
		return b
	case strings.HasPrefix(host, "/"):
		b.Address = ""
		b.Proto = "unix"
		b.Socket = observability.Ptr("unix:" + host)
		return b
	case templated(host):
		return b
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return b
	}
	b.Address = h
	if n, err := strconv.Atoi(p); err == nil {
		b.Port = observability.Ptr(n)
	}
	return b
}

// splitHost reads the `http.host` declaration of the agent's own endpoint.
func splitHost(host string) (string, *int) {
	if templated(host) {
		return host, nil
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return host, nil
	}
	if n, err := strconv.Atoi(p); err == nil {
		return h, observability.Ptr(n)
	}
	return h, nil
}

// formatOf names the codec, never its configuration. `format` is the explicit
// spelling; `multiline` and a filestream `parsers: [{ndjson: …}]` entry name one
// too, and the parser's own key is the codec's name.
func formatOf(fs []field) (string, error) {
	if s, ok, err := text(valOf(fs, "format")); err != nil {
		return "", err
	} else if ok {
		return s, nil
	}
	if f := fieldOf(fs, "multiline"); f != nil && !isNull(resolve(f.val)) {
		return "multiline", nil
	}
	if f := fieldOf(fs, "parsers"); f != nil {
		list, err := sequenceOf(f.val)
		if err != nil {
			return "", err
		}
		for _, item := range list {
			sub, err := mappingFields(item)
			if err != nil || len(sub) != 1 {
				continue
			}
			return sub[0].key, nil
		}
	}
	return "", nil
}

// parseProcessors publishes a name, never a body: a filter is code, and half a
// body is a redaction that may not happen (§6.30).
func parseProcessors(n *yaml.Node) ([]declFilter, error) {
	n = resolve(n)
	if n == nil || isNull(n) {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("line %d: processors is not a sequence", n.Line)
	}
	out := make([]declFilter, 0, len(n.Content))
	for _, item := range n.Content {
		fs, err := mappingFields(item)
		if err != nil {
			return nil, err
		}
		if len(fs) != 1 {
			return nil, fmt.Errorf("line %d: a processor must have exactly one key (the plugin), found %d", item.Line, len(fs))
		}
		f := fs[0]
		name := ""
		if sub, err := mappingFields(f.val); err == nil {
			if id := fieldOf(sub, "id"); id != nil {
				if v, ok, err := text(id.val); err == nil && ok {
					name = v
				}
			}
		}
		out = append(out, declFilter{kind: f.key, name: name})
	}
	return out, nil
}

func parseOutput(f field) (declOutput, error) {
	o := declOutput{name: f.key, line: f.line, kind: observability.OutputNetwork, scope: observability.ScopeOffHost}
	// A block that is not a mapping is a shape this grammar cannot carry: the
	// whole file is refused by the caller.
	fs, err := mappingFields(f.val)
	if err != nil {
		return o, err
	}

	switch f.key {
	case "console":
		// The events reach the journal of whatever supervised the agent: not a
		// file this collector names, and not a discard either.
		o.kind = observability.OutputUnknown
		o.scope = observability.ScopeNone
		o.protocol = observability.Ptr("console")
		return o, nil

	case "file":
		o.kind = observability.OutputFile
		o.scope = observability.ScopeUnknown
		p, ok, err := text(valOf(fs, "path"))
		if err != nil {
			return o, err
		}
		switch {
		case !ok:
			o.note = "filebeat output.file declares no path, so no destination is published"
		case templated(p):
			o.note = fmt.Sprintf("the file output path %q is an environment template; this collector does not expand it", p)
		case strings.HasPrefix(p, "/"):
			o.scope = observability.ScopeLocal
			o.target = observability.Ptr(observability.RelativePath(p))
		default:
			o.note = fmt.Sprintf("the file output path %q is relative to the agent's working directory, which this collector cannot resolve", p)
		}
		return o, nil

	case "elasticsearch", "logstash", "kafka":
	default:
		// A sink this build does not classify. The declaration is published —
		// telemetry is declared to leave this host, and dropping the row would
		// hide that — with the sink's own word as `protocol` and both kinds
		// `unknown`, because whether it is on this host is exactly the question
		// the parser cannot answer. The gap forces `partial`.
		o.kind = observability.OutputUnknown
		o.scope = observability.ScopeUnknown
		o.protocol = observability.Ptr(f.key)
		o.gap = fmt.Sprintf("output.%s is not modeled by this build (%s); the sink is published as unknown, and whether it is on this host is not classified",
			f.key, strings.Join(supportedOutputs, ", "))
		return o, nil
	}

	o.protocol = observability.Ptr(f.key)
	auth, err := authOf(fs)
	if err != nil {
		return o, err
	}
	o.auth = auth
	tls, err := tlsOf(fs)
	if err != nil {
		return o, err
	}
	o.tls = tls

	hosts, err := stringList(valOf(fs, "hosts"), "hosts")
	if err != nil {
		return o, err
	}
	if len(hosts) == 0 {
		// Nothing names a destination: the agent's default (localhost, or the
		// cloud id) is not a fact about this host (§6.30).
		o.scope = observability.ScopeUnknown
		o.note = "this output declares no hosts, so the destination is the agent's default, which this collector does not publish"
	}
	return o, nil
}

// authOf reduces the material an output presents to a form and a reference.
// `password` is the slot Filebeat's outputs share; `api_key` is the Elasticsearch
// spelling of the same material, and only one of the two is written.
func authOf(fs []field) (observability.Auth, error) {
	for _, key := range []string{"password", "api_key"} {
		f := fieldOf(fs, key)
		if f == nil {
			continue
		}
		value, present, err := text(f.val)
		if err != nil {
			return observability.Auth{}, err
		}
		if !present {
			return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnset}, Present: observability.Ptr(false)}, nil
		}
		ref := referenceOf(value)
		var set *bool
		switch ref.Kind {
		case observability.RefEnv, observability.RefLiteral:
			set = observability.Ptr(true)
		default:
			set = observability.Ptr(false)
		}
		return observability.Auth{Reference: ref, Present: set}, nil
	}
	return observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}, nil
}

// referenceOf names the material without carrying it. The value itself never
// leaves this function.
func referenceOf(value string) observability.Reference {
	if value == "" {
		return observability.Reference{Kind: observability.RefUnset}
	}
	if name, ok := envReference(value); ok {
		return observability.Reference{Kind: observability.RefEnv, Ref: observability.Ptr(name)}
	}
	return observability.Reference{Kind: observability.RefLiteral}
}

// envReference extracts the variable name from `${VAR}` or `${VAR:default}`,
// including the embedded spelling a URL would use. Only the name is returned.
func envReference(value string) (string, bool) {
	start := strings.Index(value, "${")
	if start < 0 {
		return "", false
	}
	rest := value[start+2:]
	end := strings.IndexByte(rest, '}')
	if end < 0 {
		end = len(rest)
	}
	inner := rest[:end]
	if i := strings.IndexByte(inner, ':'); i >= 0 {
		inner = inner[:i]
	}
	if inner == "" {
		return "", false
	}
	return inner, true
}

// tlsOf answers the tri-state. `ssl.enabled` is the explicit switch (nested or
// dotted, the two spellings a Beats file accepts); `protocol: https` is an
// explicit enablement and `protocol: http` an explicit refusal of it.
func tlsOf(fs []field) (*bool, error) {
	if f := fieldOf(fs, "ssl"); f != nil {
		if n := resolve(f.val); n != nil && n.Kind == yaml.ScalarNode && !isNull(n) {
			return boolean(f.val)
		}
		sub, err := mappingFields(f.val)
		if err != nil {
			return nil, err
		}
		if e := fieldOf(sub, "enabled"); e != nil {
			return boolean(e.val)
		}
	}
	if f := fieldOf(fs, "ssl.enabled"); f != nil {
		return boolean(f.val)
	}
	if s, ok, err := text(valOf(fs, "protocol")); err != nil {
		return nil, err
	} else if ok {
		switch strings.ToLower(s) {
		case "https":
			return observability.Ptr(true), nil
		case "http":
			return observability.Ptr(false), nil
		}
	}
	return nil, nil
}

// parseModuleFile reads a `modules.d/*.yml`: a list of `- module: <name>` blocks
// whose other keys are the filesets the module ships.
func parseModuleFile(data []byte) ([]moduleDecl, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("not valid YAML: %v", err)
	}
	if len(root.Content) == 0 {
		return nil, nil
	}
	mods, err := parseModuleBlocks(root.Content[0])
	if err != nil {
		return nil, fmt.Errorf("a module file must be a list of `- module: <name>` blocks: %w", err)
	}
	return mods, nil
}

// parseModuleBlocks is the one reader for the two places a module can be
// declared: a `modules.d/*.yml` file, and the inline `filebeat.modules:` list of
// filebeat.yml. Both are the same list of `- module: <name>` blocks.
func parseModuleBlocks(n *yaml.Node) ([]moduleDecl, error) {
	items, err := sequenceOf(n)
	if err != nil {
		return nil, err
	}
	out := make([]moduleDecl, 0, len(items))
	for _, item := range items {
		fs, err := mappingFields(item)
		if err != nil {
			return nil, err
		}
		var m moduleDecl
		var filesetFields []field
		for _, f := range fs {
			switch f.key {
			case "module":
				name, _, err := text(f.val)
				if err != nil {
					return nil, err
				}
				m.name = name
			case "enabled":
				b, err := boolean(f.val)
				if err != nil {
					return nil, err
				}
				m.enabled = b
			default:
				filesetFields = append(filesetFields, f)
			}
		}
		if m.name == "" {
			return nil, fmt.Errorf("line %d: a module block declares no module name", item.Line)
		}
		for _, f := range filesetFields {
			fset, err := parseFileset(f)
			if err != nil {
				return nil, err
			}
			m.filesets = append(m.filesets, fset)
		}
		out = append(out, m)
	}
	return out, nil
}

func parseFileset(f field) (filesetDecl, error) {
	fset := filesetDecl{name: f.key, line: f.line}
	fs, err := mappingFields(f.val)
	if err != nil {
		return fset, err
	}
	for _, sub := range fs {
		switch sub.key {
		case "enabled":
			b, err := boolean(sub.val)
			if err != nil {
				return fset, err
			}
			fset.enabled = b
		case "var.paths":
			paths, err := stringList(sub.val, "var.paths")
			if err != nil {
				return fset, err
			}
			fset.paths = append(fset.paths, paths...)
		case "var":
			v, err := mappingFields(sub.val)
			if err != nil {
				return fset, err
			}
			paths, err := stringList(valOf(v, "paths"), "var.paths")
			if err != nil {
				return fset, err
			}
			fset.paths = append(fset.paths, paths...)
		}
	}
	return fset, nil
}

// ---- the YAML reader ----------------------------------------------------

// field is one key/value pair of a mapping, with the key's line: a declaration
// is always reported where a human can find it.
type field struct {
	key  string
	line int
	val  *yaml.Node
}

// mappingFields reads a mapping node. It refuses a merge key: `<<` would import
// declarations this grammar never walked, and half an input is what §6.30 bans.
func mappingFields(n *yaml.Node) ([]field, error) {
	n = resolve(n)
	if n == nil || isNull(n) {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: expected a mapping, found %s", n.Line, kindName(n))
	}
	out := make([]field, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := resolve(n.Content[i]), resolve(n.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("line %d: a mapping key is not a scalar", n.Line)
		}
		if k.Value == "<<" {
			return nil, fmt.Errorf("line %d: a YAML merge key (<<) would import declarations this grammar did not read", k.Line)
		}
		out = append(out, field{key: k.Value, line: k.Line, val: v})
	}
	return out, nil
}

func fieldOf(fs []field, key string) *field {
	for i := range fs {
		if fs[i].key == key {
			return &fs[i]
		}
	}
	return nil
}

// dig resolves a dotted key against a mapping, accepting the nested spelling and
// the dotted one at every level: Beats writes `filebeat.inputs:` and
// `filebeat: {inputs: …}` for the same declaration. A nil node with no error
// means the key is absent; the line is the line of the key that answered.
func dig(fs []field, parts ...string) (*yaml.Node, int, error) {
	for i := len(parts); i >= 1; i-- {
		f := fieldOf(fs, strings.Join(parts[:i], "."))
		if f == nil {
			continue
		}
		if i == len(parts) {
			return f.val, f.line, nil
		}
		sub, err := mappingFields(f.val)
		if err != nil {
			return nil, f.line, err
		}
		v, line, err := dig(sub, parts[i:]...)
		if err != nil {
			return nil, f.line, err
		}
		if v == nil {
			return nil, f.line, nil
		}
		return v, line, nil
	}
	return nil, 0, nil
}

func valOf(fs []field, key string) *yaml.Node {
	if f := fieldOf(fs, key); f != nil {
		return f.val
	}
	return nil
}

// text returns a scalar's value. present is false for an absent key and for an
// explicitly null one; a template is returned verbatim, because it is what the
// file declares and the caller decides whether it can be used.
func text(n *yaml.Node) (string, bool, error) {
	n = resolve(n)
	if n == nil || isNull(n) {
		return "", false, nil
	}
	if n.Kind != yaml.ScalarNode {
		return "", false, fmt.Errorf("line %d: expected a scalar, found %s", n.Line, kindName(n))
	}
	return n.Value, true, nil
}

// boolean reads the tri-state switch. A template is nil — we cannot tell — and
// never an error: an environment-substituted flag is a construct the engine
// reads, not one this grammar can resolve (§6.30's undefaulted rule).
func boolean(n *yaml.Node) (*bool, error) {
	s, ok, err := text(n)
	if err != nil || !ok {
		return nil, err
	}
	if templated(s) {
		return nil, nil
	}
	switch strings.ToLower(s) {
	case "true":
		return observability.Ptr(true), nil
	case "false":
		return observability.Ptr(false), nil
	}
	return nil, fmt.Errorf("line %d: %q is not a boolean", resolve(n).Line, s)
}

func stringList(n *yaml.Node, what string) ([]string, error) {
	n = resolve(n)
	if n == nil || isNull(n) {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("line %d: %s is not a sequence", n.Line, what)
	}
	out := make([]string, 0, len(n.Content))
	for _, item := range n.Content {
		s, present, err := text(item)
		if err != nil {
			return nil, err
		}
		if !present {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func sequenceOf(n *yaml.Node) ([]*yaml.Node, error) {
	n = resolve(n)
	if n == nil || isNull(n) {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("line %d: expected a sequence, found %s", n.Line, kindName(n))
	}
	return n.Content, nil
}

func resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func isNull(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

func kindName(n *yaml.Node) string {
	switch n.Kind {
	case yaml.DocumentNode:
		return "a document"
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a sequence"
	case yaml.ScalarNode:
		return "a scalar"
	case yaml.AliasNode:
		return "an alias"
	}
	return "nothing"
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

func templated(s string) bool { return strings.Contains(s, "${") }
