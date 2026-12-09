// Package telegraf is the Telegraf grammar of the `observability` collector
// (SPECS.md §6.30): InfluxData's plugin host, whose entire configuration is one
// TOML document — an `[agent]` table and `[[inputs.*]]`, `[[processors.*]]`,
// `[[outputs.*]]` arrays of tables.
//
// # What this build reads, and in which order
//
// The packaged unit starts the daemon as
//
//	telegraf -config /etc/telegraf/telegraf.conf \
//	         -config-directory /etc/telegraf/telegraf.d
//
// (scripts/telegraf.service), so the entry point is read first and the
// directory after it, `.conf` files only, in the lexical order the daemon's own
// directory walk produces. The merge is not an overwrite: arrays of tables
// accumulate, so a second `[[inputs.cpu]]` in telegraf.d is a second input the
// daemon runs. It gets its own row here (`input:cpu#2`, allocated in load
// order), because dropping it would publish a pipeline with one CPU collector
// where the host runs two. Scalar tables do merge last-file-wins, and
// overlapping `[agent]` settings are what the daemon itself calls undefined
// behaviour — nothing in `[agent]` is an exposure, so this parser publishes none
// of it and claims no merge of it.
//
// The directory is read one level deep, through the scope's bounded Include
// (`telegraf.d/*.conf`). The daemon's own walk descends into subdirectories, so
// a nested `telegraf.d/sub/x.conf` is loaded by the host and not by this build:
// that is an under-report on a host which nests its files, and it is stated here
// rather than silently normalised.
//
// # What it publishes
//
//   - `inputs.file`, `inputs.tail` and `inputs.logparser` publish one row per
//     `files` entry: `glob` with the bounded expansion when the entry is a
//     pattern, `file` with a Stat (never a read) when it is a literal. The
//     codec comes from `data_format`, and from the plugin's own word (`grok`)
//     for logparser.
//   - `inputs.socket_listener` and `inputs.statsd` publish `kind: socket` and
//     the bind their `service_address` spells. No address in the file means no
//     bind in `data`: the plugin's own `:8125`/`:8094` is a default, and a
//     default the host did not write is not a fact about the host (§6.30).
//   - `inputs.exec` publishes `kind: exec` with no path. A `commands` entry is a
//     command line, and the rest of that line is where the token is (§6.19's
//     argv0 rule); the file row in `sources[]` carries the note.
//   - `inputs.journald` is `journal`; an input that polls a remote target
//     (`urls`, `url`, `agents`, `servers`, `brokers`: prometheus, jolokia2_agent,
//     snmp, kafka_consumer…) is `cloud` with no address at all.
//   - Anything else is `unknown` with the plugin named in the row id
//     (`input:cpu`). A gatherer that reads the kernel, a local API or its own
//     counters names no path in this file, and inventing `/proc/stat` for it
//     would be a fact the host never wrote.
//   - `outputs.file` publishes one row per `files` entry, `target` set and
//     `target_scope: local`: a path in this tree is a fact about this host.
//     The one entry that is not a path is the plugin's own `stdout` word, which
//     keeps the file kind, loses the target, and says `target_scope: none`.
//   - Every other remote sink (`influxdb`, `influxdb_v2`, `elasticsearch`,
//     `kafka`, `loki`, `opentelemetry`, `nats`, `http`, `graphite`…) publishes
//     one row per declaration with `target: null`, `target_scope: offhost` and
//     the plugin name as `protocol`. The addresses are not published: the audit
//     is not a copy of the operator's vendor relationship (§6.30).
//   - `outputs.prometheus_client` is not an output: its `listen` is an
//     `endpoints[]` row of kind `metrics`. `outputs.health` is both a `discard`
//     output (the data reaches nobody) and an `endpoints[]` row of kind
//     `health`. Neither publishes the plugin's default port when `listen` /
//     `service_address` is absent.
//   - `[[processors.*]]` are `filters[]` rows, by plugin name and `alias` only:
//     a processor is code, and half-parsing one would publish a redaction that
//     may not happen. The chain is published on every input's route, because
//     Telegraf's pipeline is a global fan-out: every input feeds every output
//     (`agent/agent.go`: "Metrics on the channel are written to all outputs"),
//     and processors run between them in the order Telegraf sorts them —
//     `order`, then file load order, then position in the file. This parser
//     reproduces that stable sort rather than the file's line order, because
//     the chain is a sequence and a wrong one would be a wrong positive. An
//     input with no output declared is `dropped`: the daemon refuses to run
//     without an output, so nothing is forwarded.
//
// # What it refuses, and why
//
//   - **`in_force` is null.** `--config`, `--config-directory`,
//     `$TELEGRAF_OPTS` and `EnvironmentFile=-/etc/default/telegraf` live in
//     ExecStart, which §6.1 refuses to read. The daemon's documented defaults
//     are exactly the two paths above, so a file found there is one the
//     packaged unit loads — but when no flag is passed, `$TELEGRAF_CONFIG_PATH`
//     and `~/.telegraf/telegraf.conf` are consulted *before* the system paths
//     and win outright. "The packaged file is in force" is true of the package,
//     not of this host's argv, so the answer stays null rather than true.
//   - **A command line is not published.** An `inputs.exec` argv names a
//     program and the arguments that carry its credentials; only the kind
//     survives.
//   - **A remote address is not published**, in any field. A local file sink or
//     a `unix://` socket keeps its path (that is this host); an `http://`,
//     `tcp://` or bare `host:port` destination keeps its shape and loses its
//     address.
//   - **A secret is a form and a reference.** `token`, `password`,
//     `credentials`, `api_key` and `username` are published as `literal` (the
//     material is in clear at `origin` — the finding), as `env` with the
//     variable's name for a `${VAR}` value (Telegraf's documented substitution)
//     or for a whole-value `@NAME` (which names a variable rather than carrying
//     material, and which this build does not expand), as `unset` for a declared
//     empty slot, and as `unknown` for anything this parser cannot name —
//     including `@{store:key}`, which is Telegraf's *secret store* reference and
//     not an environment variable. A seed-file option (`nkey_seed`) is a `file`
//     reference with the path and no bytes. The bytes are never published.
//   - **No default the host did not write**: no `:9273` without `listen`, no
//     `:8080` without `service_address`, no `:8125` on a statsd input that
//     declares none, no implicit TLS inferred from a port.
//   - **A plugin whose destination is a DSN is `unknown`.** `data_source_name`
//     on the SQL outputs is one typo away from publishing a password, and a
//     DSN is not a URL whose scheme tells local from off-host. The row keeps
//     the plugin name, withholds the target, and publishes `auth: unknown` —
//     never `none`, which would say the declaration carries no material.
//   - **No `route[].condition`.** Telegraf's `namepass`, `namedrop`, `tagpass`
//     and `tagdrop` are metric filters on one plugin, not edges: every input
//     still feeds every output. Publishing one as a condition would invent a
//     routing rule the engine does not have.
//   - **No `overrides[]` row.** A `${VAR}` is a substitution inside the
//     declaration, already published through `auth`; `$TELEGRAF_CONFIG_PATH`
//     and `$TELEGRAF_OPTS` are an environment and an argv this collector cannot
//     see, and publishing one as an override would claim it is set.
//   - **Input `tags` are empty and `[global_tags]` is not published.** Both are
//     label tables attached to metrics, not routing keys: nothing in this
//     pipeline routes by tag, and a `key=value` flattening would be a spelling
//     the model never defined.
//   - **`enabled` is null on every row.** Telegraf has no per-declaration
//     disabled state in the file — presence is enablement, and the filter keys
//     that drop metrics (`namepass`, `namedrop`) are runtime selection, not an
//     activation flag.
//   - **The TOML reader's refusals are the whole file's.** A date literal, a
//     redefinition, an inline table across lines: `internal/tomlconf` returns
//     an error, the file is published as `unparsable` with the line named, and
//     not one declaration from it appears. Half a configuration file is how a
//     collector invents a plugin the host never declared.
//   - **A truncated read publishes nothing either.** `ReadFile` stops at
//     `max_config_bytes` and records `unparsable` naming *our* cap; the tail is
//     not parsed, so the declarations it held are missing rather than guessed.
package telegraf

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

// minConfNameLen is the shortest `.conf` name the daemon loads: its directory
// walk skips any name shorter than six bytes (config.WalkDirectory), which is
// what keeps a file called exactly `.conf` out. `path.Match` would accept that
// name, so the filter is spelled here rather than assumed.
const minConfNameLen = 6

// The notes this parser puts on a file's `sources[]` row. They exist because a
// declaration it publishes is deliberately smaller than the file: the reader
// must be able to see that a command line, or a plugin default, is withheld on
// purpose and not lost.
const (
	noteExec = "inputs.exec: only the kind is published; a commands entry is a command line, and an argv is where a token lives (§6.19)"

	noteDocker = "inputs.docker: the plugin reads the local Docker API, which is neither a path nor a socket the file declares; published as unknown"

	noteInternal = "inputs.internal: the plugin reports Telegraf's own metrics; it reads no source this collector can name"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineTelegraf }

// Discover finds this engine's configuration roots and records every path it
// consulted, including the absent ones.
//
// The layout is null on purpose: the Debian package, the RPM and the upstream
// tarball all install `/etc/telegraf/telegraf.conf` and `/etc/telegraf/
// telegraf.d`, so there is no packaging to report and naming one would be a
// guess about which archive produced this tree.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.Telegraf
	return observability.SimpleDiscover(env, observability.EngineTelegraf,
		observability.InstanceSystem, "", l.Main, l.Dirs, l.Evidence)
}

// Parse is the grammar. It reads every file of the instance, validates each one
// whole, and only then publishes rows: a file this build cannot read in full
// contributes nothing (see the package comment).
func (*parser) Parse(s *observability.Scope, inst *observability.Instance) error {
	files := configFiles(s, inst)

	var docs []*document
	for _, name := range files {
		data, err := s.ReadFile(name)
		if err != nil {
			if errors.Is(err, observability.ErrBudget) {
				return err
			}
			// ReadFile already recorded denied/failed on the ledger; the rest of
			// the ladder still answers.
			continue
		}
		if truncatedAt(s, name, data) {
			// ReadFile recorded `unparsable` with max_config_bytes named. The
			// tail was not read, so nothing here may be published from it.
			continue
		}
		body, err := tomlconf.Parse(data)
		if err != nil {
			s.Rerecord(name, observability.OutcomeUnparsable, err.Error())
			continue
		}
		doc, err := readDocument(s, name, body)
		if err != nil {
			s.Rerecord(name, observability.OutcomeUnparsable, err.Error())
			continue
		}
		docs = append(docs, doc)
	}

	// Telegraf has no documented fleet-managed configuration: the file is the
	// operator's, whatever writes it. `in_force` stays nil — the activation path
	// is an argv this collector refuses to read (package comment).
	inst.ManagedBy = observability.ManagedLocal

	e := &emitter{s: s, inst: inst, docs: docs}
	outputIDs := e.outputs()
	filterIDs := e.filters()
	e.inputs(outputIDs, filterIDs)

	for _, doc := range docs {
		for _, note := range doc.notes {
			s.Annotate(doc.path, note)
		}
	}
	return nil
}

// configFiles is the file list in the daemon's load order: the entry points
// first, then each directory's `.conf` files, lexically. A path reached twice
// is read once.
func configFiles(s *observability.Scope, inst *observability.Instance) []string {
	var files []string
	seen := make(map[string]bool)
	add := func(p string) {
		if seen[p] {
			return
		}
		seen[p] = true
		files = append(files, p)
	}

	for _, p := range inst.Main {
		add(p)
	}
	for _, dir := range inst.Dirs {
		matches, err := s.Include(path.Join(dir, "*.conf"))
		if err != nil && !errors.Is(err, observability.ErrBudget) {
			// Include has already recorded the refusal on the directory itself;
			// it is a gap in sources[], not a reason to drop the main file.
			continue
		}
		for _, m := range matches {
			if len(path.Base(m)) < minConfNameLen {
				continue
			}
			add(m)
		}
	}
	return files
}

// truncatedAt reports whether ReadFile cut this file at max_config_bytes.
// ReadFile truncates to exactly the cap, so a read that returned fewer bytes
// than the cap is complete; at the cap, only a Stat can tell a file that is
// exactly that large from one that is larger.
func truncatedAt(s *observability.Scope, name string, data []byte) bool {
	max := s.Budget().MaxConfigBytes
	if max <= 0 || int64(len(data)) < max {
		return false
	}
	info, err := s.Stat(name)
	if err != nil {
		return false
	}
	return info.Size() > int64(len(data))
}

// document is one validated file: its plugin elements in declaration order.
type document struct {
	path       string
	realpath   string
	inputs     []plugin
	processors []plugin
	outputs    []plugin
	// notes are the explanations collected while building rows; the parser
	// appends them to this file's sources[] row once, deduplicated.
	notes []string
}

// plugin is one `[[family.name]]` element.
type plugin struct {
	family string
	name   string
	body   tomlconf.Body
	line   int
}

func (d *document) note(msg string) {
	for _, n := range d.notes {
		if n == msg {
			return
		}
	}
	d.notes = append(d.notes, msg)
}

// readDocument turns one parsed file into plugin elements and validates every
// key this grammar reads. A shape it cannot use fails the whole file: publishing
// the rest would be a half-read configuration (SPECS.md §6.27's rule).
func readDocument(s *observability.Scope, name string, body tomlconf.Body) (*document, error) {
	doc := &document{path: name}
	var err error
	if doc.inputs, err = plugins(body, "inputs"); err != nil {
		return nil, err
	}
	if doc.processors, err = plugins(body, "processors"); err != nil {
		return nil, err
	}
	if doc.outputs, err = plugins(body, "outputs"); err != nil {
		return nil, err
	}
	if err := validateDocument(doc); err != nil {
		return nil, err
	}
	if real, err := s.RealPath(name); err == nil {
		doc.realpath = real
	} else {
		doc.realpath = name
	}
	return doc, nil
}

// plugins collects one family's elements in file order. The keys are visited
// through a sorted list because a map has no order (AGENTS.md rule 5), and the
// result is then ordered by declaration line, which is the order the daemon
// sees them in. The line is total: two elements cannot share one.
func plugins(root tomlconf.Body, family string) ([]plugin, error) {
	occs, ok := root[family]
	if !ok {
		return nil, nil
	}
	var out []plugin
	for _, occ := range occs {
		if occ.Kind != tomlconf.KindTable {
			return nil, fmt.Errorf("line %d: %s is a value, not a table", occ.Line, family)
		}
		names := make([]string, 0, len(occ.Table))
		for name := range occ.Table {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, elem := range occ.Table[name] {
				if elem.Kind != tomlconf.KindTable {
					return nil, fmt.Errorf("line %d: %s.%s is a value, not a plugin table", elem.Line, family, name)
				}
				out = append(out, plugin{family: family, name: name, body: elem.Table, line: elem.Line})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out, nil
}

// validateDocument checks the keys the emitters read, before one row is
// published. It is a shape check, not a plugin schema: Telegraf's own options
// are far larger than this parser's subset, and refusing an option it does not
// read would refuse a host its configuration for a reason that changes no
// published field.
func validateDocument(doc *document) error {
	for _, p := range doc.inputs {
		if err := validateInput(p); err != nil {
			return err
		}
	}
	for _, p := range doc.processors {
		if err := wantString(p, "alias"); err != nil {
			return err
		}
		if err := wantInt(p, "order"); err != nil {
			return err
		}
	}
	for _, p := range doc.outputs {
		if err := validateOutput(p); err != nil {
			return err
		}
	}
	return nil
}

func validateInput(p plugin) error {
	switch p.name {
	case "file", "tail", "logparser":
		return wantStrings(p, "files")
	case "socket_listener", "statsd":
		return wantString(p, "service_address")
	case "exec", "journald", "docker", "internal":
		return nil
	}
	if k := firstPresent(p.body, "service_address", "server"); k != "" {
		if err := wantString(p, k); err != nil {
			return err
		}
	}
	for _, k := range inputRemoteKeys {
		if err := wantAddress(p, k); err != nil {
			return err
		}
	}
	return nil
}

func validateOutput(p plugin) error {
	switch p.name {
	case "prometheus_client":
		return wantString(p, "listen")
	case "health":
		return wantString(p, "service_address")
	case "file":
		return wantStrings(p, "files")
	}
	keys := outputAddressKeys[p.name]
	if len(keys) == 0 {
		keys = outputAddressFallback
	}
	for _, k := range keys {
		if err := wantAddress(p, k); err != nil {
			return err
		}
	}
	for _, k := range []string{"token", "password", "username", "tls_ca", "tls_cert", "tls_key"} {
		if err := wantString(p, k); err != nil {
			return err
		}
	}
	return nil
}

// keyAt returns the kind and line of the first occurrence of key.
func keyAt(body tomlconf.Body, key string) (tomlconf.Kind, int, bool) {
	occs, ok := body[key]
	if !ok || len(occs) == 0 {
		return 0, 0, false
	}
	return occs[0].Kind, occs[0].Line, true
}

func errShape(p plugin, key string, line int, want string) error {
	return fmt.Errorf("line %d: %s.%s.%s must be %s", line, p.family, p.name, key, want)
}

// wantString accepts an absent key or a string. A key written with another kind
// is refused rather than coerced: reading `port = 24224` as "24224" publishes a
// value the file did not write (internal/tomlconf's own rule).
func wantString(p plugin, key string) error {
	kind, line, ok := keyAt(p.body, key)
	if !ok {
		return nil
	}
	if kind != tomlconf.KindString {
		return errShape(p, key, line, "a string")
	}
	return nil
}

func wantInt(p plugin, key string) error {
	kind, line, ok := keyAt(p.body, key)
	if !ok {
		return nil
	}
	if kind != tomlconf.KindInteger {
		return errShape(p, key, line, "an integer")
	}
	return nil
}

func wantStrings(p plugin, key string) error {
	kind, line, ok := keyAt(p.body, key)
	if !ok {
		return nil
	}
	if kind != tomlconf.KindArray {
		return errShape(p, key, line, "an array of strings")
	}
	if _, ok := p.body.Strings(key); !ok {
		return errShape(p, key, line, "an array of strings")
	}
	return nil
}

// wantAddress accepts the two shapes an address key takes: a scalar (a singular
// `url`, a `service_address`) or a list (`urls`, `brokers`, `agents`).
func wantAddress(p plugin, key string) error {
	kind, line, ok := keyAt(p.body, key)
	if !ok {
		return nil
	}
	switch kind {
	case tomlconf.KindString:
		return nil
	case tomlconf.KindArray:
		if _, ok := p.body.Strings(key); ok {
			return nil
		}
	}
	return errShape(p, key, line, "a string or an array of strings")
}

// stringArray and stringScalar read a key validation has already accepted, and
// report absence as such. The error is returned for completeness; the emitters
// treat any shape they cannot use as absent, which validation has ruled out.
func stringArray(body tomlconf.Body, key string) ([]string, bool, error) {
	if _, _, ok := keyAt(body, key); !ok {
		return nil, false, nil
	}
	vals, ok := body.Strings(key)
	if !ok {
		return nil, true, fmt.Errorf("%s is not an array of strings", key)
	}
	return vals, true, nil
}

func stringScalar(body tomlconf.Body, key string) (string, bool, error) {
	if _, _, ok := keyAt(body, key); !ok {
		return "", false, nil
	}
	v, ok := body.String(key)
	if !ok {
		return "", true, fmt.Errorf("%s is not a string", key)
	}
	return v, true, nil
}

// firstPresent returns the first of keys the declaration writes, in the order
// given. The order matters: a plugin that spells its bind `server` and its
// remote peers `servers` must not have one read as the other.
func firstPresent(body tomlconf.Body, keys ...string) string {
	for _, k := range keys {
		if _, _, ok := keyAt(body, k); ok {
			return k
		}
	}
	return ""
}

// emitter publishes one instance's rows, counting every one against
// max_declarations and stopping once with the cap named.
type emitter struct {
	s    *observability.Scope
	inst *observability.Instance
	docs []*document
	// stopped is set once the declaration budget is gone: the cap is ours, and
	// repeating its report per row would bury the one sentence that says so.
	stopped bool
}

func (e *emitter) ok(what string) bool {
	if e.stopped {
		return false
	}
	if e.s.Declare() {
		return true
	}
	e.s.DeclarationsExhausted(what)
	e.stopped = true
	return false
}

// outputAddressKeys is the key each output plugin spells its destination with.
// A plugin absent from this table is still read through the fallback list: a
// key named `urls`, `brokers` or `servers` is a destination whatever the plugin
// is, and looking for the address a declaration writes is not a guess about the
// plugin's purpose.
var outputAddressKeys = map[string][]string{
	"influxdb":      {"urls"},
	"influxdb_v2":   {"urls"},
	"elasticsearch": {"urls"},
	// loki spells its destination `domain`, not `urls`; http spells it `url`.
	"loki":          {"domain"},
	"kafka":         {"brokers"},
	"nats":          {"servers"},
	"opentelemetry": {"service_address"},
	"http":          {"url"},
}

var outputAddressFallback = []string{"urls", "url", "servers", "brokers", "service_address", "endpoints", "agents"}

// inputRemoteKeys are the keys an input uses to name a target it polls. A
// plugin that writes one is `cloud`: it reads a third party, not this host.
var inputRemoteKeys = []string{"urls", "url", "agents", "servers", "brokers", "endpoints"}

type outputDecl struct {
	kind     string
	target   *string
	scope    string
	protocol *string
	auth     observability.Auth
	tls      *bool
}

type inputDecl struct {
	kind    string
	path    *string
	exists  *bool
	matches *observability.Matches
	socket  *observability.Bind
	format  *string
}

func origin(doc *document, line int) observability.Origin {
	return observability.Origin{Path: doc.path, Realpath: doc.realpath, Line: line}
}

// outputs publishes the endpoints the file exposes and the sinks it feeds, in
// declaration order, and returns the destination ids the routes name.
func (e *emitter) outputs() []string {
	var ids []string
	for _, doc := range e.docs {
		for _, p := range doc.outputs {
			if p.name == "prometheus_client" {
				e.endpoint(doc, p, "listen", observability.EndpointMetrics)
				continue
			}
			if p.name == "health" {
				e.endpoint(doc, p, "service_address", observability.EndpointHealth)
			}
			for _, d := range outputRows(doc, p) {
				if !e.ok("outputs") {
					return ids
				}
				id := e.s.OutputID(p.name)
				e.inst.Outputs = append(e.inst.Outputs, observability.Output{
					ID:          id,
					Kind:        d.kind,
					Target:      d.target,
					TargetScope: d.scope,
					Protocol:    d.protocol,
					Auth:        d.auth,
					TLS:         d.tls,
					Enabled:     nil,
					Origin:      origin(doc, p.line),
				})
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// endpoint publishes one declared control surface. An absent address publishes
// no row and a note: the plugin's default port is a default, and §6.30 forbids
// publishing it as this host's declaration.
func (e *emitter) endpoint(doc *document, p plugin, key, kind string) {
	raw, ok, _ := stringScalar(p.body, key)
	if !ok || strings.TrimSpace(raw) == "" {
		doc.note("outputs." + p.name + " declares no " + key +
			": the plugin's own default port is not published (SPECS.md §6.30)")
		return
	}
	if !e.ok("endpoints") {
		return
	}
	address, port, socket := parseListen(raw)
	e.inst.Endpoints = append(e.inst.Endpoints, observability.Endpoint{
		Kind:    kind,
		Address: address,
		Port:    port,
		Socket:  socket,
		TLS:     tlsDeclared(p.body),
		Raw:     key + " = " + strconv.Quote(raw),
	})
}

// outputRows classifies one output declaration. One row per declaration for a
// remote sink, because the addresses are not published and N rows would differ
// in no field; one row per path for a file sink, because the path is the fact.
func outputRows(doc *document, p plugin) []outputDecl {
	protocol := observability.Ptr(p.name)
	none := observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}

	switch p.name {
	case "file":
		files, _, _ := stringArray(p.body, "files")
		if len(files) == 0 {
			doc.note("outputs.file declares no files: a file sink that names no destination is published with target_scope unknown")
			return []outputDecl{{kind: observability.OutputFile, scope: observability.ScopeUnknown, auth: none}}
		}
		out := make([]outputDecl, 0, len(files))
		for _, f := range files {
			// `files` accepts the word `stdout` as a specially handled file
			// (the plugin's own README). It is a console, not a path this host
			// has, so it keeps the file kind and loses the target.
			if f = strings.TrimSpace(f); f == "stdout" {
				out = append(out, outputDecl{kind: observability.OutputFile, scope: observability.ScopeNone, auth: none})
				continue
			}
			target, scope := fileTarget(f)
			out = append(out, outputDecl{kind: observability.OutputFile, target: target, scope: scope, auth: none})
		}
		return out
	case "discard":
		return []outputDecl{{kind: observability.OutputDiscard, scope: observability.ScopeNone, auth: none}}
	case "stdout":
		// There is no console kind in the closed vocabulary. Saying `unknown`
		// with scope `none` is honest: the data reaches the terminal, and no
		// destination on this host or elsewhere is named.
		return []outputDecl{{kind: observability.OutputUnknown, scope: observability.ScopeNone, protocol: protocol, auth: none}}
	case "health":
		// The health output receives metrics, checks thresholds, and forwards
		// none: the endpoint above says what it exposes, this row says the data
		// reaches nobody.
		return []outputDecl{{kind: observability.OutputDiscard, scope: observability.ScopeNone, auth: none}}
	}

	addresses := outputAddresses(p)
	auth := authOf(p.body)
	tls := tlsOf(p.body, addresses)

	if len(addresses) == 0 {
		doc.note("outputs." + p.name + " names no destination in the file; published with target_scope unknown")
		return []outputDecl{{
			kind: observability.OutputUnknown, scope: observability.ScopeUnknown,
			protocol: protocol, auth: auth, tls: tls,
		}}
	}

	var out []outputDecl
	var offhost, unknown bool
	for _, raw := range addresses {
		target, scope := destination(raw)
		switch scope {
		case observability.ScopeLocal:
			out = append(out, outputDecl{
				kind: observability.OutputNetwork, target: target, scope: scope,
				protocol: protocol, auth: auth, tls: tls,
			})
		case observability.ScopeOffHost:
			offhost = true
		default:
			unknown = true
		}
	}
	if offhost {
		out = append(out, outputDecl{
			kind: observability.OutputNetwork, scope: observability.ScopeOffHost,
			protocol: protocol, auth: auth, tls: tls,
		})
	}
	if unknown {
		out = append(out, outputDecl{
			kind: observability.OutputNetwork, scope: observability.ScopeUnknown,
			protocol: protocol, auth: auth, tls: tls,
		})
	}
	return out
}

// outputAddresses reads the destination list of one output declaration, under
// the key its plugin uses and then, for a plugin this build does not know,
// under the generic keys in order.
func outputAddresses(p plugin) []string {
	keys := outputAddressKeys[p.name]
	if len(keys) == 0 {
		keys = outputAddressFallback
	}
	for _, k := range keys {
		if vals, ok, err := stringArray(p.body, k); ok && err == nil {
			return nonEmpty(vals)
		}
		if v, ok, _ := stringScalar(p.body, k); ok {
			if v = strings.TrimSpace(v); v != "" {
				return []string{v}
			}
			return nil
		}
	}
	return nil
}

func nonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// destination classifies one output address. A local path and a unix socket keep
// their target because they are on this host; every other scheme, and a bare
// host:port, is off-host and its address is withheld. A template is `unknown`:
// the declaration does not say, and the model has a value for that.
func destination(raw string) (*string, string) {
	s := strings.TrimSpace(raw)
	if s == "" || isTemplate(s) {
		return nil, observability.ScopeUnknown
	}
	if scheme, rest, ok := splitScheme(s); ok {
		switch strings.ToLower(scheme) {
		case "unix":
			sock := "unix:" + absolute(rest)
			return &sock, observability.ScopeLocal
		case "file":
			p := observability.RelativePath(absolute(rest))
			return &p, observability.ScopeLocal
		}
		return nil, observability.ScopeOffHost
	}
	if path.IsAbs(s) {
		p := observability.RelativePath(s)
		return &p, observability.ScopeLocal
	}
	return nil, observability.ScopeOffHost
}

// fileTarget classifies an `outputs.file` entry, which is a path by definition:
// a relative one is still local, unlike a bare `host:port` on another plugin.
func fileTarget(raw string) (*string, string) {
	s := strings.TrimSpace(raw)
	if s == "" || isTemplate(s) {
		return nil, observability.ScopeUnknown
	}
	if scheme, rest, ok := splitScheme(s); ok {
		switch strings.ToLower(scheme) {
		case "unix":
			sock := "unix:" + absolute(rest)
			return &sock, observability.ScopeLocal
		case "file":
			p := observability.RelativePath(absolute(rest))
			return &p, observability.ScopeLocal
		}
		return nil, observability.ScopeOffHost
	}
	p := observability.RelativePath(s)
	return &p, observability.ScopeLocal
}

// isTemplate reports a value whose material this build cannot see: a `${VAR}`
// substitution, an `@NAME` variable, a `@{store:key}` secret reference.
func isTemplate(s string) bool {
	return strings.Contains(s, "${") || strings.HasPrefix(s, "@")
}

func splitScheme(s string) (string, string, bool) {
	i := strings.Index(s, "://")
	if i <= 0 {
		return "", "", false
	}
	for _, r := range s[:i] {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '+' || r == '-' || r == '.' {
			continue
		}
		return "", "", false
	}
	return s[:i], s[i+3:], true
}

// absolute gives a scheme's rest the leading slash a URL form may omit
// (`unix://run/x.sock` is the socket `/run/x.sock`, written with one slash
// fewer).
func absolute(p string) string {
	if strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + p
}

// credentialKeys are the slots an output presents, strongest first. `token` and
// `password` are §6.30's names; `credentials` is NATS' inline JWT/seed pair, and
// `api_key`/`apikey` are the same fact under the names the SaaS outputs give it.
// `username` comes last because it is not a secret, and is published only when
// nothing stronger is written.
var credentialKeys = []string{"token", "password", "credentials", "api_key", "apikey", "api_token", "username"}

// fileCredentialKeys name a local file the output reads its material from. The
// path is the published reference; the bytes inside it are never read.
var fileCredentialKeys = []string{"nkey_seed"}

// authOf publishes the material an output presents, as a form.
func authOf(body tomlconf.Body) observability.Auth {
	// A DSN is the address and the credentials in one string. This parser will
	// not split it (a typo would publish a password), so it must not answer
	// `none` either: `unknown` is the honest form.
	if _, ok, _ := stringScalar(body, "data_source_name"); ok {
		return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}}
	}
	for _, key := range credentialKeys {
		v, ok, err := stringScalar(body, key)
		if err != nil {
			return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}}
		}
		if ok {
			return reference(v)
		}
	}
	for _, key := range fileCredentialKeys {
		v, ok, err := stringScalar(body, key)
		if err != nil {
			return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}}
		}
		if !ok {
			continue
		}
		if v = strings.TrimSpace(v); v == "" {
			return observability.Auth{
				Reference: observability.Reference{Kind: observability.RefUnset},
				Present:   observability.Ptr(false),
			}
		}
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefFile, Ref: &v},
			Present:   observability.Ptr(true),
		}
	}
	return observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}
}

// reference maps one credential value onto the closed vocabulary. The value
// itself is never returned: only the form, and the variable's name for an
// environment reference.
func reference(v string) observability.Auth {
	if v == "" {
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefUnset},
			Present:   observability.Ptr(false),
		}
	}
	if isSecretStore(v) {
		// `@{store:key}` names material held by a `[[secretstores.*]]` this
		// parser does not read. Calling it `env` would be a wrong reference.
		return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}}
	}
	if name := envName(v); name != "" {
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefEnv, Ref: &name},
			Present:   observability.Ptr(true),
		}
	}
	if isTemplate(v) {
		// A template embedded in a larger value names material this build
		// cannot isolate (an Authorization header, a DSN).
		return observability.Auth{Reference: observability.Reference{Kind: observability.RefUnknown}}
	}
	return observability.Auth{
		Reference: observability.Reference{Kind: observability.RefLiteral},
		Present:   observability.Ptr(true),
	}
}

// isSecretStore matches Telegraf's secret-store reference, `@{store:key}`.
func isSecretStore(v string) bool {
	return strings.HasPrefix(v, "@{") && strings.HasSuffix(v, "}") && strings.Contains(v, ":")
}

// envName returns the variable a value names, or "" when it names none. The
// whole value must be the reference: `${VAR}` is Telegraf's documented
// substitution. A whole-value `@NAME` is read the same way because it names a
// variable rather than carrying material; it is not expanded here either.
// `${A}${B}` is not one variable and is not named here.
func envName(v string) string {
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
		if n := v[2 : len(v)-1]; isVarName(n) {
			return n
		}
		return ""
	}
	if strings.HasPrefix(v, "@") && !strings.HasPrefix(v, "@{") {
		if n := v[1:]; isVarName(n) {
			return n
		}
	}
	return ""
}

func isVarName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

// tlsOf answers the tri-state TLS question: a declaration that writes TLS
// material, or an https/tls scheme, says yes; http says no; anything else says
// nothing (null), which is not "no TLS".
func tlsOf(body tomlconf.Body, addresses []string) *bool {
	for _, key := range []string{"tls_ca", "tls_cert", "tls_key"} {
		if v, ok, _ := stringScalar(body, key); ok && strings.TrimSpace(v) != "" {
			return observability.Ptr(true)
		}
	}
	if v, ok := body.Bool("insecure_skip_verify"); ok && v {
		return observability.Ptr(true)
	}
	for _, raw := range addresses {
		scheme, _, ok := splitScheme(strings.TrimSpace(raw))
		if !ok {
			continue
		}
		switch strings.ToLower(scheme) {
		case "https", "tls", "ssl":
			return observability.Ptr(true)
		case "http":
			return observability.Ptr(false)
		}
	}
	return nil
}

// tlsDeclared is the endpoint's version of the same question. An endpoint has
// no scheme to read, so only the plugin's own TLS keys answer.
func tlsDeclared(body tomlconf.Body) bool {
	for _, key := range []string{"tls_ca", "tls_cert", "tls_key"} {
		if v, ok, _ := stringScalar(body, key); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// filters publishes the processor stage and returns the chain in the order
// Telegraf runs it: a stable sort by the `order` option over the file load and
// file position order (config.LoadAll's `sort.Stable`).
func (e *emitter) filters() []string {
	type ordered struct {
		p     plugin
		order int64
	}
	var procs []ordered
	for _, doc := range e.docs {
		for _, p := range doc.processors {
			order, _ := p.body.Int("order")
			procs = append(procs, ordered{p: p, order: order})
		}
	}
	sort.SliceStable(procs, func(i, j int) bool { return procs[i].order < procs[j].order })

	var ids []string
	for _, pr := range procs {
		if !e.ok("filters") {
			return ids
		}
		id := e.s.FilterID(pr.p.name)
		f := observability.Filter{ID: id, Kind: pr.p.name}
		if alias, ok := pr.p.body.String("alias"); ok && alias != "" {
			f.Name = observability.Ptr(alias)
		}
		e.inst.Filters = append(e.inst.Filters, f)
		ids = append(ids, id)
	}
	return ids
}

// inputs publishes one row per declaration of what the agent reads. Every input
// feeds every output — Telegraf has no edge list — so each route carries the
// whole output set and the whole processor chain.
func (e *emitter) inputs(outputIDs, filterIDs []string) {
	for _, doc := range e.docs {
		for _, p := range doc.inputs {
			decls, note := inputRows(e.s, p)
			if note != "" {
				doc.note(note)
			}
			for _, d := range decls {
				if !e.ok("inputs") {
					return
				}
				id := e.s.InputID(p.name)
				e.inst.Inputs = append(e.inst.Inputs, observability.Input{
					ID:      id,
					Kind:    d.kind,
					Path:    d.path,
					Exists:  d.exists,
					Matches: d.matches,
					Socket:  d.socket,
					Format:  d.format,
					Tags:    []string{},
					Enabled: nil,
					Route:   []observability.Route{route(outputIDs, filterIDs)},
					Origin:  origin(doc, p.line),
				})
			}
		}
	}
}

func route(outputIDs, filterIDs []string) observability.Route {
	r := observability.Route{
		To:      append([]string{}, outputIDs...),
		Filters: append([]string{}, filterIDs...),
	}
	if len(outputIDs) > 0 {
		r.Outcome = observability.RouteResolved
	} else {
		// Telegraf refuses to start without an output, so an input declared
		// beside no output forwards nothing. `dropped` says that; an empty
		// `resolved` would say the declaration routes and we lost the target.
		r.Outcome = observability.RouteDropped
	}
	return r
}

// inputRows classifies one input declaration and, when the file names paths,
// publishes one row per path. The second return value is a note for the file.
func inputRows(s *observability.Scope, p plugin) ([]inputDecl, string) {
	switch p.name {
	case "file", "tail", "logparser":
		files, _, _ := stringArray(p.body, "files")
		if len(files) == 0 {
			return []inputDecl{{kind: observability.InputUnknown}},
				"inputs." + p.name + " declares no files: the declaration names no source, so it is published as unknown"
		}
		out := make([]inputDecl, 0, len(files))
		format := formatOf(p)
		var templated bool
		for _, f := range files {
			d := inputDecl{path: observability.Ptr(f), format: format}
			switch {
			case isTemplate(f):
				// A substituted path is published as declared and never
				// resolved: a Stat or an expansion of the literal text would
				// answer a question about a path the file did not write.
				templated = true
				if hasGlob(f) {
					d.kind = observability.InputGlob
				} else {
					d.kind = observability.InputFile
				}
			case hasGlob(f) && path.IsAbs(f):
				d.kind = observability.InputGlob
				m := s.Expand(f)
				d.matches = &m
			case hasGlob(f):
				// A pattern this tree cannot resolve keeps its kind; `matches`
				// stays null rather than claiming an empty expansion.
				d.kind = observability.InputGlob
			default:
				d.kind = observability.InputFile
				if path.IsAbs(f) {
					d.exists = s.Exists(f)
				}
			}
			out = append(out, d)
		}
		note := ""
		if templated {
			note = "inputs." + p.name + " declares a templated path; it is published as written and not resolved, so exists/matches are null"
		}
		return out, note

	case "exec":
		// The commands are not published at all, not even a count: the row says
		// a program runs, the file row says the argv is withheld.
		return []inputDecl{{kind: observability.InputExec, format: formatOf(p)}}, noteExec

	case "journald":
		return []inputDecl{{kind: observability.InputJournal}}, ""

	case "docker":
		return []inputDecl{{kind: observability.InputUnknown}}, noteDocker

	case "internal":
		return []inputDecl{{kind: observability.InputUnknown}}, noteInternal

	case "socket_listener", "statsd":
		return socketRow(p, "service_address")
	}

	if k := firstPresent(p.body, "service_address", "server"); k != "" {
		return socketRow(p, k)
	}
	if firstPresent(p.body, inputRemoteKeys...) != "" {
		return []inputDecl{{kind: observability.InputCloud, format: formatOf(p)}}, ""
	}
	return []inputDecl{{kind: observability.InputUnknown}}, ""
}

// socketRow publishes a bind this file declares. An absent or empty address is
// a socket input with no bind in `data`, plus the sentence that says why: the
// plugin's own default is not this host's declaration.
func socketRow(p plugin, key string) ([]inputDecl, string) {
	raw, ok, _ := stringScalar(p.body, key)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		return []inputDecl{{kind: observability.InputSocket, format: formatOf(p)}},
			"inputs." + p.name + " declares no " + key +
				": the plugin's own default address is not published (SPECS.md §6.30)"
	}
	return []inputDecl{{
		kind:   observability.InputSocket,
		socket: parseBind(raw),
		format: formatOf(p),
	}}, ""
}

// formatOf is the codec the declaration names. logparser is its own parser, and
// `grok` is the language it is configured in; every other plugin that reads a
// stream spells it `data_format`.
func formatOf(p plugin) *string {
	if p.name == "logparser" {
		return observability.Ptr("grok")
	}
	if v, ok := p.body.String("data_format"); ok && v != "" {
		return observability.Ptr(v)
	}
	return nil
}

func hasGlob(s string) bool { return strings.ContainsAny(s, "*?[") }

// parseBind reads a Telegraf service address: `udp://:8125`,
// `tcp://127.0.0.1:8094`, `tcp4://:8094`, `unix:///run/telegraf.sock`, or a
// bare `host:port`. A form without a scheme keeps an empty proto rather than
// assuming tcp: the transport is then not in the file.
func parseBind(raw string) *observability.Bind {
	s := strings.TrimSpace(raw)
	proto := ""
	if scheme, rest, ok := splitScheme(s); ok {
		proto = normaliseProto(scheme)
		s = rest
	}
	if proto == "unix" {
		sock := "unix:" + absolute(s)
		return &observability.Bind{Proto: proto, Socket: &sock}
	}
	b := &observability.Bind{Proto: proto}
	host, portPart, err := net.SplitHostPort(s)
	if err != nil {
		b.Address = normaliseHost(s)
		return b
	}
	b.Address = normaliseHost(host)
	if n, err := strconv.Atoi(portPart); err == nil {
		b.Port = observability.Ptr(n)
	}
	return b
}

// normaliseProto maps the address-family spellings Telegraf accepts onto the
// model's two transports: `tcp4`, `tcp6` and `tcp` are one proto, and the
// address says which family. Anything else keeps its own word.
func normaliseProto(scheme string) string {
	switch strings.ToLower(scheme) {
	case "tcp", "tcp4", "tcp6":
		return "tcp"
	case "udp", "udp4", "udp6":
		return "udp"
	case "unix":
		return "unix"
	}
	return strings.ToLower(scheme)
}

// parseListen reads an endpoint's address. It has no proto field: the kind of
// the endpoint says what answers there.
func parseListen(raw string) (string, *int, *string) {
	s := strings.TrimSpace(raw)
	if scheme, rest, ok := splitScheme(s); ok {
		if strings.EqualFold(scheme, "unix") {
			sock := "unix:" + absolute(rest)
			return "", nil, &sock
		}
		s = rest
	}
	host, portPart, err := net.SplitHostPort(s)
	if err != nil {
		return normaliseHost(s), nil, nil
	}
	var port *int
	if n, err := strconv.Atoi(portPart); err == nil {
		port = observability.Ptr(n)
	}
	return normaliseHost(host), port, nil
}

// normaliseHost publishes the wildcard the engine's own spellings mean, and
// leaves a literal address alone: "*" and "0.0.0.0" are two declarations on a
// dual-stack host (§6.30's endpoint rule).
func normaliseHost(host string) string {
	host = strings.Trim(host, "[]")
	switch host {
	case "", "0.0.0.0", "::":
		return "*"
	}
	return host
}
