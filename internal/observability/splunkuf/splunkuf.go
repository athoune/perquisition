// Package splunkuf is the `splunk-uf` half of the `observability` collector
// (SPECS.md §6.30): the grammar of the Splunk Universal Forwarder's
// configuration.
//
// This is the one agent in the set whose declaration *is* the path: a stanza is
// named `monitor:///var/log/auth.log`, so the file it reads is the stanza's own
// name and `disabled = 0|1` is a per-stanza tri-state. Nothing has to be inferred
// from a plugin name.
//
// What it publishes:
//
//   - `[monitor://<path>]` → one `inputs[]` row. A path with a glob is a `glob`
//     (bounded expansion); a literal one is a `file` (a Stat). A path that is not
//     absolute is relative to `$SPLUNK_HOME`, which this collector does not
//     resolve: it is published verbatim with `exists: null` and a note, never
//     against the probe's own cwd.
//   - `[fschange:<dir>]` → `InputUnknown` with format `fschange`: file integrity
//     monitoring watches a directory, not a file, and the model has no kind for
//     it. `[script://…]` → `InputExec` (argv0 only). `[tcp://:9997]`,
//     `[splunktcp://:9997]`, `[udp://:514]`, `[splunktcp-ssl://…]` → `InputSocket`
//     on the port the stanza name carries.
//   - `[tcpout:<group>]` → one `outputs[]` row per group. `server = a:9997,
//     b:9997` names indexers: third parties, so `target` stays null and
//     `target_scope` is `offhost`. `[tcpout]` itself carries `defaultGroup` and
//     declares no destination of its own.
//   - `[httpout:<name>]` → an output too (the HEC sink), disabled in practice
//     and published with `enabled: false` when the file says so.
//
// Two directories are read, and the distinction matters on a real deployment:
// `etc/system/local` is what the operator wrote, and `etc/apps/*/local` is what a
// deployment server pushed. Both are declarations in force. `etc/apps/*/default`
// is what the app *ships*, which is frequently `disabled = 1` — that is the
// disabled declaration this engine publishes rather than dropping (§6.30's
// tri-state `enabled`).
//
// `sslPassword` is Splunk's own encrypted blob. It is published as a `literal`
// form, never as bytes: the audit asks whether the transport is authenticated,
// not what the secret is.
//
// Refused, whole file, with the line named: a line before any stanza, a stanza
// header that is not closed, and a `key = value` line with no `=`.
package splunkuf

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/observability"
)

type parser struct{}

func init() { observability.Register(&parser{}) }

// Engine is the id published in agents[].engine.
func (*parser) Engine() string { return observability.EngineSplunkUF }

// Discover finds the Universal Forwarder's configuration root. The binary is the
// evidence that survives a `-c` in argv: an installed forwarder whose
// configuration is passed on the command line is a row, not an absence.
func (*parser) Discover(env *observability.Env) []*observability.Instance {
	l := env.Cfg.SplunkUF
	return observability.SimpleDiscover(env, observability.EngineSplunkUF,
		observability.InstanceSystem, observability.LayoutUpstream, l.Main, l.Dirs, l.Evidence)
}

// Parse reads the two operator files and every app declaration beside them.
func (*parser) Parse(s *observability.Scope, inst *observability.Instance) error {
	r := &run{s: s, inst: inst}
	for _, main := range inst.Main {
		if err := r.read(main); err != nil {
			return err
		}
	}
	// `etc/apps/<app>/local/*.conf` is what a deployment server pushed;
	// `<app>/default/*.conf` is what the app ships. Both are read, and the
	// second is where `disabled = 1` lives in practice.
	for _, dir := range inst.Dirs {
		if path.Base(dir) != "apps" {
			continue
		}
		appDirs, derr := s.ReadDir(dir)
		if derr != nil {
			s.RecordError(dir, derr)
			continue
		}
		var names []string
		for _, de := range appDirs {
			if de.IsDir() {
				names = append(names, path.Join(dir, de.Name()))
			}
		}
		sort.Strings(names)
		for _, app := range names {
			for _, tier := range []string{"local", "default"} {
				files, ferr := s.Include(path.Join(app, tier, "*.conf"))
				if ferr != nil {
					return ferr
				}
				for _, f := range files {
					if err := r.read(f); err != nil {
						return err
					}
				}
			}
		}
	}
	r.publish()
	// Activation is the packaged unit's arguments, which §6.1 refuses to read.
	inst.InForce = nil
	inst.ManagedBy = observability.ManagedLocal
	if len(inst.Dirs) > 0 {
		// A forwarder that reads `etc/apps` is deployment-managed in practice:
		// the file on disk is not the whole truth, and saying `local` would
		// overstate what this parse can certify.
		inst.ManagedBy = observability.ManagedFleet
	}
	return nil
}

// run is one instance's parse: the stanzas of every file it read, in file order.
type run struct {
	s    *observability.Scope
	inst *observability.Instance
	all  []stanza
}

// stanza is one `[name]` block with its `key = value` declarations.
type stanza struct {
	name     string
	line     int
	file     string
	realpath string
	keys     map[string]string
	order    []string
}

func (st stanza) get(key string) (string, bool) {
	v, ok := st.keys[key]
	return v, ok
}

// read parses one file. Everything it cannot carry is refused with a line.
func (r *run) read(file string) error {
	data, err := r.s.ReadFile(file)
	if err != nil {
		if errors.Is(err, observability.ErrBudget) {
			return err
		}
		return nil
	}
	stanzas, err := parseFile(data)
	if err != nil {
		// The whole file, never half of it, and the reason names the line. Nil
		// return: an error would be re-reported as a coarser `failed` that
		// outranks `unparsable`.
		detail := err.Error()
		r.s.Rerecord(file, observability.OutcomeUnparsable, detail)
		r.s.Report(observability.OutcomeUnparsable,
			fmt.Sprintf("%s: %s", observability.RelativePath(file), detail))
		return nil
	}
	realpath, rerr := r.s.RealPath(file)
	if rerr != nil {
		realpath = file
	}
	for i := range stanzas {
		stanzas[i].file = file
		stanzas[i].realpath = realpath
	}
	r.all = append(r.all, stanzas...)
	return nil
}

// parseFile reads one `.conf` document. Splunk's format is a real INI: `[name]`
// headers, `key = value` lines, `#` comments, and a trailing backslash that
// continues the value on the next line.
func parseFile(data []byte) ([]stanza, error) {
	var out []stanza
	var cur *stanza
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		line := i + 1
		text := strings.TrimSpace(lines[i])
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		// A trailing backslash joins the next line: Splunk's only continuation.
		for strings.HasSuffix(text, "\\") && i+1 < len(lines) {
			i++
			text = strings.TrimSuffix(text, "\\") + " " + strings.TrimSpace(lines[i])
		}
		if strings.HasPrefix(text, "[") {
			end := strings.Index(text, "]")
			if end < 0 {
				return nil, fmt.Errorf("line %d: stanza header is not closed", line)
			}
			name := strings.TrimSpace(text[1:end])
			if name == "" {
				return nil, fmt.Errorf("line %d: empty stanza name", line)
			}
			out = append(out, stanza{name: name, line: line, keys: map[string]string{}})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("line %d: %q appears before any stanza header", line, text)
		}
		eq := strings.Index(text, "=")
		if eq < 0 {
			return nil, fmt.Errorf("line %d: %q has no =", line, text)
		}
		key := strings.TrimSpace(text[:eq])
		value := strings.TrimSpace(text[eq+1:])
		if key == "" {
			return nil, fmt.Errorf("line %d: no key before =", line)
		}
		if _, seen := cur.keys[key]; !seen {
			cur.order = append(cur.order, key)
		}
		cur.keys[key] = value
	}
	return out, nil
}

// publish turns the stanzas into rows, then routes.
func (r *run) publish() {
	var outputs []string
	for _, st := range r.all {
		switch {
		case strings.HasPrefix(st.name, "monitor://"):
			r.publishMonitor(st)
		case strings.HasPrefix(st.name, "fschange:"), strings.HasPrefix(st.name, "fschange://"):
			r.publishUnknownInput(st, "fschange")
		case strings.HasPrefix(st.name, "script://"):
			r.publishSimpleInput(st, observability.InputExec, "script")
		case strings.HasPrefix(st.name, "tcp://"), strings.HasPrefix(st.name, "udp://"),
			strings.HasPrefix(st.name, "splunktcp://"), strings.HasPrefix(st.name, "splunktcp-ssl://"):
			r.publishSocketInput(st)
		case strings.HasPrefix(st.name, "tcpout:"):
			if id, ok := r.publishTCPOut(st); ok {
				outputs = append(outputs, id)
			}
		case strings.HasPrefix(st.name, "tcpout-server://"):
			if id, ok := r.publishTCPServer(st); ok {
				outputs = append(outputs, id)
			}
		case strings.HasPrefix(st.name, "httpout:"):
			if id, ok := r.publishHTTPOut(st); ok {
				outputs = append(outputs, id)
			}
		case st.name == "tcpout", st.name == "httpout", st.name == "default",
			st.name == "general", st.name == "queue", st.name == "indexer_discovery",
			st.name == "splunktcp", st.name == "splunktcp-ssl",
			st.name == "deployment-client", st.name == "license", st.name == "proxyConfig":
			// Settings stanzas: they configure the daemon, not a source or a
			// destination. `default` is where a disabled default lives, which is
			// not a declaration anybody can act on.
		default:
			r.publishUnknownInput(st, stanzaScheme(st.name))
		}
	}
	// Splunk has no tag routing: every enabled forwarder output receives what
	// every input produces. The edge is therefore the whole set, and an input
	// with no output at all is `dropped` — which on this agent means the
	// telemetry is buffered and lost, the finding the forwarder's own docs
	// describe.
	for i := range r.inst.Inputs {
		in := &r.inst.Inputs[i]
		route := observability.Route{To: append([]string{}, outputs...), Filters: []string{}}
		if len(outputs) == 0 {
			route.Outcome = observability.RouteDropped
		} else {
			route.Outcome = observability.RouteResolved
		}
		in.Route = []observability.Route{route}
	}
	sort.Slice(r.inst.Outputs, func(i, j int) bool { return r.inst.Outputs[i].ID < r.inst.Outputs[j].ID })
}

func stanzaScheme(name string) string {
	if i := strings.Index(name, "://"); i > 0 {
		return name[:i]
	}
	if i := strings.Index(name, ":"); i > 0 {
		return name[:i]
	}
	return "unknown"
}

func (r *run) publishMonitor(st stanza) {
	// `monitor:///var/log/x` carries an absolute path after the scheme;
	// `monitor://relative/y` is relative to $SPLUNK_HOME, which is not ours.
	p := strings.TrimPrefix(st.name, "monitor://")
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("inputs")
		return
	}
	enabled := enabledOf(st)
	// A disabled monitor is still a declaration: it is published below with
	// its tri-state, and it still names the path its owner meant to ship.
	// Nothing is filtered here.
	in := observability.Input{
		ID:      r.s.InputID(monitorName(p)),
		Kind:    kindOf(p),
		Path:    observability.Ptr(p),
		Tags:    tagsOf(st),
		Enabled: enabled,
		Origin:  originOf(st),
	}
	if strings.HasPrefix(p, "/") {
		if in.Kind == observability.InputFile {
			in.Exists = r.s.Exists(p)
		} else {
			m := r.s.Expand(p)
			in.Matches = &m
		}
	}
	// else: relative to $SPLUNK_HOME. Published verbatim, and `exists` stays
	// null because the base directory is not a fact this collector has.
	r.inst.Inputs = append(r.inst.Inputs, in)
}

func (r *run) publishSocketInput(st stanza) {
	scheme := stanzaScheme(st.name)
	rest := strings.TrimPrefix(st.name, scheme+"://")
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("inputs")
		return
	}
	bind := observability.Bind{Proto: "tcp", Address: "*"}
	if scheme == "udp" {
		bind.Proto = "udp"
	}
	rest = strings.TrimPrefix(rest, "//")
	if host, port, ok := splitHostPort(rest); ok {
		if host != "" {
			bind.Address = host
		}
		if port > 0 {
			bind.Port = observability.Ptr(port)
		}
	}
	in := observability.Input{
		ID:      r.s.InputID(scheme),
		Kind:    observability.InputSocket,
		Socket:  &bind,
		Tags:    tagsOf(st),
		Enabled: enabledOf(st),
		Origin:  originOf(st),
	}
	r.inst.Inputs = append(r.inst.Inputs, in)
}

func (r *run) publishSimpleInput(st stanza, kind, name string) {
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("inputs")
		return
	}
	r.inst.Inputs = append(r.inst.Inputs, observability.Input{
		ID: r.s.InputID(name), Kind: kind, Tags: tagsOf(st),
		Enabled: enabledOf(st), Origin: originOf(st),
		Format: observability.Ptr(name),
	})
}

func (r *run) publishUnknownInput(st stanza, scheme string) {
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("inputs")
		return
	}
	r.inst.Inputs = append(r.inst.Inputs, observability.Input{
		ID: r.s.InputID(scheme), Kind: observability.InputUnknown, Tags: tagsOf(st),
		Enabled: enabledOf(st), Origin: originOf(st),
		Format: observability.Ptr(scheme),
	})
}

// publishTCPOut publishes one `[tcpout:<group>]`. The servers it lists are
// indexers: third parties, so the destination is not published. Returns the id
// only for a group that is enabled.
func (r *run) publishTCPOut(st stanza) (string, bool) {
	group := strings.TrimPrefix(st.name, "tcpout:")
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("outputs")
		return "", false
	}
	out := observability.Output{
		ID:          r.s.OutputID(group),
		Kind:        observability.OutputNetwork,
		TargetScope: observability.ScopeOffHost,
		Protocol:    observability.Ptr("splunktcp"),
		Auth:        sslAuthOf(st),
		TLS:         tlsOf(st),
		Enabled:     enabledOf(st),
		Origin:      originOf(st),
	}
	r.inst.Outputs = append(r.inst.Outputs, out)
	return out.ID, enabledOf(st) == nil || *enabledOf(st)
}

func (r *run) publishTCPServer(st stanza) (string, bool) {
	server := strings.TrimPrefix(st.name, "tcpout-server://")
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("outputs")
		return "", false
	}
	out := observability.Output{
		ID:          r.s.OutputID("server-" + server),
		Kind:        observability.OutputNetwork,
		TargetScope: observability.ScopeOffHost,
		Protocol:    observability.Ptr("splunktcp"),
		Auth:        sslAuthOf(st),
		TLS:         tlsOf(st),
		Origin:      originOf(st),
	}
	r.inst.Outputs = append(r.inst.Outputs, out)
	return out.ID, true
}

func (r *run) publishHTTPOut(st stanza) (string, bool) {
	name := strings.TrimPrefix(st.name, "httpout:")
	if !r.s.Declare() {
		r.s.DeclarationsExhausted("outputs")
		return "", false
	}
	// `url` names a third party and is not published; the protocol is.
	out := observability.Output{
		ID:          r.s.OutputID("http-" + name),
		Kind:        observability.OutputNetwork,
		TargetScope: observability.ScopeOffHost,
		Protocol:    observability.Ptr("splunk_hec"),
		Auth:        sslAuthOf(st),
		TLS:         tlsOf(st),
		Enabled:     enabledOf(st),
		Origin:      originOf(st),
	}
	r.inst.Outputs = append(r.inst.Outputs, out)
	return out.ID, enabledOf(st) == nil || *enabledOf(st)
}

// enabledOf reads `disabled`, the forwarder's own spelling, as the tri-state the
// model asks for. Absent is null: the packaged default is not a declaration.
func enabledOf(st stanza) *bool {
	value, ok := st.get("disabled")
	if !ok {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0", "false", "no":
		return observability.Ptr(true)
	case "1", "true", "yes":
		return observability.Ptr(false)
	}
	return nil
}

// sslAuthOf publishes the transport's credential as a form. Splunk stores
// `sslPassword` as its own encrypted blob, which is why it is a `literal` and
// never a value: the audit asks whether the transport is authenticated.
func sslAuthOf(st stanza) observability.Auth {
	for _, key := range []string{"sslPassword", "password", "token"} {
		value, ok := st.get(key)
		if !ok {
			continue
		}
		if value == "" {
			return observability.Auth{
				Reference: observability.Reference{Kind: observability.RefUnset},
				Present:   observability.Ptr(false),
			}
		}
		return observability.Auth{
			Reference: observability.Reference{Kind: observability.RefLiteral},
			Present:   observability.Ptr(true),
		}
	}
	return observability.Auth{Reference: observability.Reference{Kind: observability.RefNone}}
}

func tlsOf(st stanza) *bool {
	for _, key := range []string{"useSSL", "sslVerifyServerCert"} {
		if value, ok := st.get(key); ok {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "true", "1", "yes":
				return observability.Ptr(true)
			case "false", "0", "no":
				return observability.Ptr(false)
			}
		}
	}
	return nil
}

// tagsOf publishes the selection keys a stanza carries. They are labels the
// operator wrote and the only extra structure this grammar offers.
func tagsOf(st stanza) []string {
	var out []string
	for _, key := range []string{"index", "sourcetype", "host", "blacklist", "whitelist"} {
		if value, ok := st.get(key); ok && value != "" {
			out = append(out, key+":"+value)
		}
	}
	return out
}

func originOf(st stanza) observability.Origin {
	return observability.Origin{Path: st.file, Realpath: st.realpath, Line: st.line}
}

// monitorName makes an id out of a monitor path without encoding slashes: the
// base name, which is what an operator says out loud.
func monitorName(p string) string {
	base := path.Base(p)
	if base == "." || base == "/" {
		return "monitor"
	}
	return "monitor-" + base
}

func kindOf(p string) string {
	if strings.ContainsAny(p, "*?[") {
		return observability.InputGlob
	}
	return observability.InputFile
}

func splitHostPort(value string) (string, int, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0, false
	}
	i := strings.LastIndex(value, ":")
	if i < 0 {
		if port, err := strconv.Atoi(value); err == nil {
			return "", port, true
		}
		return value, 0, false
	}
	host := strings.Trim(value[:i], "[]")
	port, err := strconv.Atoi(value[i+1:])
	if err != nil {
		return host, 0, false
	}
	return host, port, true
}
