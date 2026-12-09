// Package fluentbit is the `fluent-bit` half of the `observability` collector
// (SPECS.md §6.30): the grammar of Fluent Bit's own configuration file.
//
// The format is not INI and not YAML: a section header in brackets, then one
// declaration per line as `Key Value`, with no `=` and no quoting contract —
// everything after the first run of spaces is the value, which is why a path
// with a space in it is written quoted, and why this parser strips the quotes
// instead of pretending it can split on spaces. A line with only a key is a flag
// and keeps an empty value; the callers read it the way the daemon does.
//
// What it publishes:
//
//   - `[INPUT]` → `inputs[]`, one row per `Path` line (Fluent Bit repeats the
//     key where Vector writes a list, and the model answers `exists` per path).
//     `Name systemd` is the journal, `forward`/`tcp`/`udp`/`syslog` are sockets
//     on their declared `Port`, `exec` runs a program (argv0 only), and anything
//     else this build does not model is `InputUnknown` with the plugin name as
//     its format rather than a `file` row it does not deserve.
//   - `[FILTER]` → `filters[]`, name only. A `lua` filter is a script and a
//     `record_modifier` carries values; §6.30 keeps both out of `data`.
//   - `[OUTPUT]` → `outputs[]`. `es`/`loki`/`forward`/`kafka`/… name a `Host`,
//     which is a third party: `target` is null and `target_scope` is `offhost`.
//     `file` writes on this host and is published; `null`/`stdout` discard.
//   - `[SERVICE] HTTP_Server/HTTP_Listen/HTTP_Port` → one `endpoints[]` row of
//     kind `api`, and only when `HTTP_Server` is `On`: a build with the HTTP
//     server off binds nothing, and publishing the address anyway would be a
//     listener the host never had.
//
// Routing is by tag, and the tags are wildcards (`Match kube.*`). The edge this
// collector publishes is *input tag → every output whose `Match` accepts it,
// through every filter whose `Match` accepts it*: exactly what the declarations
// say, and what makes "this input reaches no output" a computable finding. The
// routing pass runs once, after every file — including the `@INCLUDE`d ones — has
// been read, because an input declared in the entry point may target an output
// declared in an included file. `Match_Regex` is a pattern this build does not
// evaluate, so an edge that depends on one is `unresolved`, never empty.
//
// `@INCLUDE` is followed, bounded by `max_include_depth`, with a cycle detected
// on the canonical path. Its target is resolved against the directory of the
// file that wrote it, never against the process's cwd.
//
// Refused, whole file, with the line named: a declaration before any section
// header, a section header with no name or no closing bracket, and an `@INCLUDE`
// cycle. A `[SERVICE]` with `HTTP_Server` absent is not a refusal — it simply
// declares no endpoint.
package fluentbit

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/observability"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineFluentBit }

// Discover finds the packaged configuration root. `conf.d` is a convention some
// packagings use and `@INCLUDE` is the documented one; both are consulted, so a
// host whose configuration lives only in a `conf.d` directory is not published
// as one without.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.FluentBit
	return observability.SimpleDiscover(env, observability.EngineFluentBit,
		observability.InstanceSystem, observability.LayoutUnknown, l.Main, l.Dirs, l.Evidence)
}

// Parse reads the entry point and every file it includes, then publishes once.
func (*parser) Parse(s *observability.Scope, inst *observability.Instance) error {
	r := &run{
		s: s, inst: inst,
		seen:        map[string]bool{},
		filterMatch: map[string]routeMatch{},
		outputMatch: map[string]routeMatch{},
	}
	if len(inst.Main) == 0 {
		// A `conf.d` with no entry point: read its files the way the daemon's
		// own include would.
		for _, dir := range inst.Dirs {
			files, err := s.Include(path.Join(dir, "*.conf"))
			if err != nil {
				return err
			}
			for _, f := range files {
				if err := r.read(f, 0); err != nil {
					return err
				}
			}
		}
	} else {
		for _, main := range inst.Main {
			if err := r.read(main, 0); err != nil {
				return err
			}
		}
	}
	r.publish()
	// Activation is `-c` in the packaged unit's ExecStart (§6.1), so `in_force`
	// cannot be certified and stays null.
	inst.InForce = nil
	inst.ManagedBy = observability.ManagedLocal
	return nil
}

// run is one instance's parse. The state a grammar needs but the model does not
// carry — the include chain, and the routing each filter and output declared —
// lives here rather than on Instance, because Instance is the frozen contract.
type run struct {
	s    *observability.Scope
	inst *observability.Instance

	seen    map[string]bool
	section []section

	filterMatch map[string]routeMatch
	outputMatch map[string]routeMatch
}

// section is one `[NAME]` block, its declarations in file order.
type section struct {
	name     string
	line     int
	file     string
	realpath string
	keys     []entry
}

// entry is one `Key Value` line. `key` is kept as written and matched
// case-insensitively, which is what the daemon does.
type entry struct {
	key   string
	value string
	line  int
}

func (s section) get(name string) (string, bool) {
	for _, e := range s.keys {
		if strings.EqualFold(e.key, name) {
			return e.value, true
		}
	}
	return "", false
}

// getAll returns every occurrence: `Path` is repeated, not a list.
func (s section) getAll(name string) []string {
	var out []string
	for _, e := range s.keys {
		if strings.EqualFold(e.key, name) {
			out = append(out, e.value)
		}
	}
	return out
}

func (s section) has(name string) bool {
	for _, e := range s.keys {
		if strings.EqualFold(e.key, name) {
			return true
		}
	}
	return false
}

// read parses one file and everything it includes. depth is the include chain
// length, bounded by max_include_depth.
func (r *run) read(file string, depth int) error {
	if depth > r.s.Budget().MaxIncludeDepth {
		r.s.Report(observability.OutcomeFailed, fmt.Sprintf(
			"%s: include chain deeper than max_include_depth=%d (our budget)",
			observability.RelativePath(file), r.s.Budget().MaxIncludeDepth))
		return nil
	}
	canonical, err := r.s.RealPath(file)
	if err != nil {
		canonical = file
	}
	if r.seen[canonical] {
		// Two findings in one: the row says the file cannot be read whole, and
		// the instance carries the reason. The function returns nil because the
		// gap is already on the ledger; an error here would be reported as a
		// second, coarser `failed` and would outrank `unparsable`.
		detail := "@INCLUDE cycle: this file is already in the chain"
		r.s.Rerecord(file, observability.OutcomeUnparsable, detail)
		r.s.Report(observability.OutcomeUnparsable,
			fmt.Sprintf("%s: %s", observability.RelativePath(file), detail))
		return nil
	}
	r.seen[canonical] = true

	data, err := r.s.ReadFile(file)
	if err != nil {
		// ReadFile already recorded denied/absent/failed. Only a budget stop is
		// returned: it is the one case that must abort the whole run's reading.
		if errors.Is(err, observability.ErrBudget) {
			return err
		}
		return nil
	}
	sections, includes, err := parseFile(data)
	if err != nil {
		// The whole file, never half of it (§6.27), and the reason names the
		// line. Nil return: an error would be re-reported as a coarser `failed`
		// that outranks it.
		detail := err.Error()
		r.s.Rerecord(file, observability.OutcomeUnparsable, detail)
		r.s.Report(observability.OutcomeUnparsable,
			fmt.Sprintf("%s: %s", observability.RelativePath(file), detail))
		return nil
	}
	realpath := canonical
	for i := range sections {
		sections[i].file = file
		sections[i].realpath = realpath
	}
	r.section = append(r.section, sections...)

	for _, inc := range includes {
		target := inc
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(file), target)
		}
		files, ferr := r.s.Include(target)
		if ferr != nil {
			return ferr
		}
		if len(files) == 0 {
			r.s.RecordUnjudged(target, observability.OutcomeAbsent, "named by @INCLUDE")
		}
		for _, f := range files {
			if err := r.read(f, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// parseFile reads one document into sections and the @INCLUDE targets it names,
// in file order. Everything it cannot carry is an error with a line.
func parseFile(data []byte) ([]section, []string, error) {
	var sections []section
	var includes []string
	var cur *section
	for i, raw := range strings.Split(string(data), "\n") {
		line := i + 1
		text := strings.TrimSpace(raw)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if strings.HasPrefix(text, "@INCLUDE") {
			target := strings.TrimSpace(strings.TrimPrefix(text, "@INCLUDE"))
			target = strings.Trim(target, `"`)
			if target == "" {
				return nil, nil, fmt.Errorf("line %d: @INCLUDE names no file", line)
			}
			includes = append(includes, target)
			continue
		}
		if strings.HasPrefix(text, "@") {
			// Another directive (@SET, @UNSET, @INCLUDE with a glob this branch
			// already handled): it declares no input and no output.
			continue
		}
		if strings.HasPrefix(text, "[") {
			end := strings.Index(text, "]")
			if end < 0 {
				return nil, nil, fmt.Errorf("line %d: section header is not closed", line)
			}
			name := strings.TrimSpace(text[1:end])
			if name == "" {
				return nil, nil, fmt.Errorf("line %d: empty section header", line)
			}
			sections = append(sections, section{name: strings.ToUpper(name), line: line})
			cur = &sections[len(sections)-1]
			continue
		}
		if cur == nil {
			return nil, nil, fmt.Errorf("line %d: %q appears before any section header", line, text)
		}
		key, value := splitKeyValue(text)
		if key == "" {
			return nil, nil, fmt.Errorf("line %d: no key", line)
		}
		cur.keys = append(cur.keys, entry{key: key, value: value, line: line})
	}
	return sections, includes, nil
}

// splitKeyValue cuts a declaration at the first run of spaces and strips the
// quotes the daemon accepts around a value.
func splitKeyValue(text string) (string, string) {
	i := strings.IndexAny(text, " \t")
	if i < 0 {
		return text, ""
	}
	return text[:i], strings.Trim(strings.TrimSpace(text[i:]), `"'`)
}

// publish turns every section into rows, then routes once.
func (r *run) publish() {
	for _, sec := range r.section {
		switch sec.name {
		case "SERVICE":
			r.publishService(sec)
		case "INPUT":
			r.publishInput(sec)
		case "FILTER":
			r.publishFilter(sec)
		case "OUTPUT":
			r.publishOutput(sec)
		case "PARSER", "MULTILINE_PARSER", "CUSTOM":
			// Definitions the daemon references from elsewhere: no declaration
			// of what is read or where it goes. The row says so rather than
			// leaving the file looking unread.
			r.s.RecordUnjudged(sec.file, observability.OutcomeNotAttempted,
				"holds a "+sec.name+" definition, not an observability declaration")
		}
	}
	r.route()
}

func (r *run) publishService(sec section) {
	if parsers, ok := sec.get("Parsers_File"); ok && parsers != "" {
		// The value is written relative to the configuration file that names it
		// (`Parsers_File parsers.conf`), so it is resolved against that file's
		// directory before it is published: a bare `parsers.conf` in the ledger
		// names no directory a human could open.
		target := parsers
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(sec.file), target)
		}
		r.s.RecordUnjudged(target, observability.OutcomeNotAttempted,
			"a parser definition, not an observability declaration")
	}
	on, ok := sec.get("HTTP_Server")
	if !ok || !isOn(on) {
		return
	}
	address, _ := sec.get("HTTP_Listen")
	portText, _ := sec.get("HTTP_Port")
	ep := observability.Endpoint{Kind: observability.EndpointAPI, Address: address}
	if port, err := strconv.Atoi(portText); err == nil {
		ep.Port = observability.Ptr(port)
	}
	if ep.Address == "" {
		ep.Address = "*"
	}
	ep.Raw = fmt.Sprintf("HTTP_Server %s / HTTP_Listen %s / HTTP_Port %s", on, address, portText)
	r.inst.Endpoints = append(r.inst.Endpoints, ep)
}

func isOn(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "on", "true", "yes", "1":
		return true
	}
	return false
}

func (r *run) publishInput(sec section) {
	name, _ := sec.get("Name")
	tag, _ := sec.get("Tag")
	format, hasFormat := sec.get("Parser")

	row := func(kind, idName string) *observability.Input {
		if !r.s.Declare() {
			r.s.DeclarationsExhausted("inputs")
			return nil
		}
		in := observability.Input{
			ID: r.s.InputID(idName), Kind: kind, Tags: []string{}, Origin: originOf(sec),
		}
		if tag != "" {
			in.Tags = append(in.Tags, tag)
		}
		if hasFormat && format != "" {
			in.Format = observability.Ptr(format)
		}
		r.inst.Inputs = append(r.inst.Inputs, in)
		return &r.inst.Inputs[len(r.inst.Inputs)-1]
	}

	switch strings.ToLower(name) {
	case "tail":
		paths := sec.getAll("Path")
		if len(paths) == 0 {
			if in := row(observability.InputUnknown, "tail"); in != nil {
				in.Format = observability.Ptr("tail")
			}
			return
		}
		for i, p := range paths {
			idName := "tail"
			if len(paths) > 1 {
				idName = fmt.Sprintf("tail-%d", i+1)
			}
			in := row(kindOf(p), idName)
			if in == nil {
				return
			}
			in.Path = observability.Ptr(p)
			if in.Kind == observability.InputFile {
				in.Exists = r.s.Exists(p)
			} else {
				m := r.s.Expand(p)
				in.Matches = &m
			}
		}
	case "systemd":
		// `Systemd_Filter _SYSTEMD_UNIT=sshd.service` is the unit filter, and it
		// is repeatable. The unit names ride in `tags` under the `unit:` prefix,
		// which is how the engines with a journal source agree to spell it; a
		// filter on any other field is published verbatim under
		// `systemd_filter:` rather than dropped.
		var tags []string
		for _, filter := range sec.getAll("Systemd_Filter") {
			if name, ok := systemdUnit(filter); ok {
				tags = append(tags, "unit:"+name)
				continue
			}
			tags = append(tags, "systemd_filter:"+filter)
		}
		if in := row(observability.InputJournal, "systemd"); in != nil {
			in.Tags = append(in.Tags, tags...)
		}
	case "forward", "tcp", "udp", "syslog":
		in := row(observability.InputSocket, strings.ToLower(name))
		if in == nil {
			return
		}
		bind := observability.Bind{Proto: "tcp", Address: "*"}
		if strings.EqualFold(name, "udp") {
			bind.Proto = "udp"
		}
		if listen, ok := sec.get("Listen"); ok && listen != "" {
			bind.Address = listen
		}
		if portText, ok := sec.get("Port"); ok {
			if port, err := strconv.Atoi(portText); err == nil {
				bind.Port = observability.Ptr(port)
			}
		}
		in.Socket = &bind
	case "exec":
		row(observability.InputExec, "exec")
	case "prometheus_scrape":
		row(observability.InputCloud, "prometheus_scrape")
	case "docker", "kubernetes", "containerd", "podman":
		// The files are inside containers: §6.18's interior, not this tree.
		if in := row(observability.InputUnknown, strings.ToLower(name)); in != nil {
			in.Format = observability.Ptr(name)
		}
	case "":
		r.s.Report(observability.OutcomeFailed, fmt.Sprintf(
			"line %d: an [INPUT] without Name cannot be classified", sec.line))
		if in := row(observability.InputUnknown, "input"); in != nil {
			in.Format = observability.Ptr("unknown")
		}
	default:
		if in := row(observability.InputUnknown, name); in != nil {
			in.Format = observability.Ptr(name)
		}
	}
}

func (r *run) publishFilter(sec section) {
	name, ok := sec.get("Name")
	if !ok || name == "" {
		r.s.Report(observability.OutcomeFailed, fmt.Sprintf("line %d: a [FILTER] without Name", sec.line))
		return
	}
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("filters")
		return
	}
	id := r.s.FilterID(name)
	r.inst.Filters = append(r.inst.Filters, observability.Filter{ID: id, Kind: name})
	r.filterMatch[id] = routeMatch{patterns: sec.getAll("Match"), regex: sec.has("Match_Regex")}
}

func (r *run) publishOutput(sec section) {
	name, hasName := sec.get("Name")
	if !hasName || name == "" {
		r.s.Report(observability.OutcomeFailed, fmt.Sprintf("line %d: an [OUTPUT] without Name", sec.line))
		return
	}
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("outputs")
		return
	}
	out := observability.Output{
		ID:          r.s.OutputID(name),
		TargetScope: observability.ScopeOffHost,
		Origin:      originOf(sec),
		Auth:        authOf(sec),
		TLS:         tlsOf(sec),
		Protocol:    observability.Ptr(name),
	}
	switch strings.ToLower(name) {
	case "file":
		out.Kind = observability.OutputFile
		out.TargetScope = observability.ScopeUnknown
		for _, key := range []string{"File", "Path"} {
			if p, ok := sec.get(key); ok && p != "" {
				out.Target = observability.Ptr(p)
				out.TargetScope = observability.ScopeLocal
				break
			}
		}
	case "null", "stdout":
		out.Kind = observability.OutputDiscard
		out.TargetScope = observability.ScopeNone
	default:
		// Everything else the plugin list names is a network sink. The `Host` it
		// points at is a third party and is deliberately not read into `data`.
		out.Kind = observability.OutputNetwork
	}
	r.inst.Outputs = append(r.inst.Outputs, out)
	r.outputMatch[out.ID] = routeMatch{patterns: sec.getAll("Match"), regex: sec.has("Match_Regex")}
}

func originOf(sec section) observability.Origin {
	return observability.Origin{Path: sec.file, Realpath: sec.realpath, Line: sec.line}
}

// authOf reads the credential spellings Fluent Bit documents for its outputs.
// `HTTP_Passwd` is frequently a `${VAR}` the daemon expands; that is published as
// the variable name, and a literal value as a form — never as bytes.
func authOf(sec section) observability.Auth {
	none := observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}
	for _, key := range []string{"HTTP_Passwd", "API_Key", "Password", "Token", "AWS_Secret_Access_Key"} {
		value, ok := sec.get(key)
		if !ok {
			continue
		}
		if value == "" {
			return observability.Auth{
				Reference: observability.Reference{Kind: observability.RefUnset},
				Present:   observability.Ptr(false),
			}
		}
		if ref, ok := envRef(value); ok {
			return observability.Auth{
				Reference: observability.Reference{Kind: observability.RefEnv, Ref: observability.Ptr(ref)},
				Present:   observability.Ptr(true),
			}
		}
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefLiteral},
			Present:   observability.Ptr(true),
		}
	}
	return none
}

func tlsOf(sec section) *bool {
	for _, key := range []string{"tls", "TLS"} {
		if value, ok := sec.get(key); ok {
			if isOn(value) {
				return observability.Ptr(true)
			}
			return observability.Ptr(false)
		}
	}
	return nil
}

// routeMatch is what a filter or an output accepts. `patterns` are the tag globs;
// `regex` says the declaration also uses `Match_Regex`, which this build does not
// evaluate.
type routeMatch struct {
	patterns []string
	regex    bool
}

// accepts reports whether a tag matches, and whether the answer depends on a
// regex this build does not evaluate. `Match` takes a space-separated list of
// globs; no `Match` at all accepts everything, which is the daemon's behaviour
// for a plugin that names none.
func (m routeMatch) accepts(tag string) (ok bool, unknown bool) {
	if m.regex {
		unknown = true
	}
	if len(m.patterns) == 0 {
		return !m.regex, unknown
	}
	for _, group := range m.patterns {
		for _, pattern := range strings.Fields(group) {
			if tagGlob(pattern, tag) {
				return true, unknown
			}
		}
	}
	return false, unknown
}

// route attaches the edges: every input to the outputs that accept its tag,
// through the filters that accept it, in declaration order.
func (r *run) route() {
	for i := range r.inst.Inputs {
		in := &r.inst.Inputs[i]
		tag := ""
		if len(in.Tags) > 0 {
			tag = in.Tags[0]
		}
		if tag == "" {
			// Without a tag, the daemon routes by another mechanism this
			// collector does not read: the edge is unresolved, not "reaches
			// nothing".
			in.Route = []observability.Route{{Outcome: observability.RouteUnresolved, To: []string{}, Filters: []string{}}}
			continue
		}
		var chain, to []string
		unresolved := false
		for _, f := range r.inst.Filters {
			ok, unknown := r.filterMatch[f.ID].accepts(tag)
			unresolved = unresolved || unknown
			if ok {
				chain = append(chain, f.ID)
			}
		}
		for _, o := range r.inst.Outputs {
			ok, unknown := r.outputMatch[o.ID].accepts(tag)
			unresolved = unresolved || unknown
			if ok {
				to = append(to, o.ID)
			}
		}
		route := observability.Route{To: to, Filters: chain, Outcome: observability.RouteResolved}
		if len(to) == 0 {
			route.Outcome = observability.RouteDropped
		}
		if unresolved {
			route.Outcome = observability.RouteUnresolved
		}
		in.Route = append(in.Route, route)
	}
}

// tagGlob matches one tag pattern, where `*` stands for any run of characters —
// Fluent Bit's own wildcard, not a shell glob.
func tagGlob(pattern, tag string) bool {
	if pattern == "*" {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == tag
	}
	if !strings.HasPrefix(tag, parts[0]) {
		return false
	}
	tag = tag[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(tag, part)
		if i < 0 {
			return false
		}
		tag = tag[i+len(part):]
	}
	return strings.HasSuffix(tag, parts[len(parts)-1])
}

// systemdUnit extracts the unit name from a `Systemd_Filter` value. The daemon
// accepts any journal field there; only `_SYSTEMD_UNIT=` and `UNIT=` name a
// unit, and anything else is published verbatim by the caller.
func systemdUnit(filter string) (string, bool) {
	for _, prefix := range []string{"_SYSTEMD_UNIT=", "UNIT="} {
		if strings.HasPrefix(strings.TrimSpace(filter), prefix) {
			unit := strings.TrimPrefix(strings.TrimSpace(filter), prefix)
			if unit != "" {
				return unit, true
			}
		}
	}
	return "", false
}

func kindOf(p string) string {
	if strings.ContainsAny(p, "*?[") {
		return observability.InputGlob
	}
	return observability.InputFile
}

func envRef(value string) (string, bool) {
	v := strings.TrimSpace(value)
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
		name := v[2 : len(v)-1]
		if name != "" && !strings.ContainsAny(name, " :-") {
			return name, true
		}
	}
	return "", false
}
