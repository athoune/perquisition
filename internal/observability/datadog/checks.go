package datadog

import (
	"fmt"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/observability"
)

// The file names a `<check>.d` directory holds. The agent's loader decides
// enablement from these, and nothing else in the file does:
//
//	conf.yaml          loaded; presence is the enablement
//	conf.yaml.default  loaded unless a regular configuration of the same check
//	                   carries instances; the extension `.default` is the switch
//	conf.yaml.example  never loaded (not `.yaml`)
//	auto_conf.yaml     the Autodiscovery template: `%%host%%`-style placeholders
//	                   the agent resolves at discovery time
//	metrics.yaml       metric metadata, not a check configuration
const (
	fileRegular = iota
	fileDefault
	fileExample
	fileTemplate
	fileMetadata
	fileIgnored
)

func classifyCheckFile(name string) int {
	lower := strings.ToLower(name)
	switch {
	case lower == "auto_conf.yaml" || lower == "auto_conf.yml":
		return fileTemplate
	case lower == "metrics.yaml" || lower == "metrics.yml":
		return fileMetadata
	case strings.HasSuffix(lower, ".default"):
		return fileDefault
	case strings.HasSuffix(lower, ".example"):
		return fileExample
	case strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"):
		return fileRegular
	}
	return fileIgnored
}

// checkDir is one `<check>.d` directory as the file provider sees it.
type checkDir struct {
	dir   string
	check string

	regular  []string
	defaults []string
	examples []string
	// notLoaded counts the templates and metric files the directory holds: they
	// are published on the directory's row, not as rows of their own.
	notLoaded int
}

// readConfD walks the directories the agent reads check configurations from.
func (r *run) readConfD() {
	for _, dir := range r.confDirs() {
		real := r.realpathOf(dir)
		if r.seenFiles[real] {
			continue
		}
		r.seenFiles[real] = true

		entries, err := r.scope.ReadDir(dir)
		if err != nil {
			r.scope.RecordError(dir, err)
			continue
		}
		for _, entry := range entries {
			full := path.Join(dir, entry.Name())
			if entry.IsDir() {
				cd := r.listCheckDir(full, entry.Name())
				if cd == nil {
					continue
				}
				r.readCheckDir(cd)
				continue
			}
			// The older layout: `conf.d/<check>.yaml` next to the directories.
			if kind := classifyCheckFile(entry.Name()); kind != fileIgnored {
				name := strings.TrimSuffix(strings.TrimSuffix(entry.Name(), ".default"), ".example")
				name = strings.TrimSuffix(strings.TrimSuffix(name, ".yaml"), ".yml")
				cd := &checkDir{dir: dir, check: name}
				switch kind {
				case fileRegular:
					cd.regular = append(cd.regular, full)
				case fileDefault:
					cd.defaults = append(cd.defaults, full)
				case fileExample:
					cd.examples = append(cd.examples, full)
				default:
					continue
				}
				r.readCheckDir(cd)
			}
		}
	}
}

// listCheckDir classifies the files of one `<check>.d` directory. The directory
// name has to end in `.d`: the agent's loader skips every other directory, and a
// parser that enumerated them would publish checks the daemon never reads.
func (r *run) listCheckDir(dir, name string) *checkDir {
	if !strings.HasSuffix(name, ".d") {
		return nil
	}
	entries, err := r.scope.ReadDir(dir)
	if err != nil {
		r.scope.RecordError(dir, err)
		return nil
	}
	r.scope.Record(dir, observability.OutcomeRead, "")
	cd := &checkDir{
		dir:   dir,
		check: strings.TrimSuffix(name, ".d"),
	}
	for _, entry := range entries {
		if entry.IsDir() {
			// The loader supports one level of nesting; a directory inside is
			// not read by the agent either, and is not a declaration.
			continue
		}
		full := path.Join(dir, entry.Name())
		switch classifyCheckFile(entry.Name()) {
		case fileRegular:
			cd.regular = append(cd.regular, full)
		case fileDefault:
			cd.defaults = append(cd.defaults, full)
		case fileExample:
			cd.examples = append(cd.examples, full)
		case fileTemplate, fileMetadata:
			cd.notLoaded++
		}
	}
	return cd
}

// readCheckDir publishes one check. The regular configurations come first
// because their logs-only status decides whether a `.default` beside them runs:
// the loader registers a check name only for a configuration that carries
// instances, so a logs-only `conf.yaml` does not shadow `conf.yaml.default`.
func (r *run) readCheckDir(cd *checkDir) {
	shadowed := false
	for _, p := range cd.regular {
		cc := r.readCheckFile(cd.check, p, observability.Ptr(true))
		if cc == nil {
			continue
		}
		r.publishCheck(cc)
		if !cc.logsOnly {
			shadowed = true
		}
	}
	for _, p := range cd.defaults {
		enabled := !shadowed
		cc := r.readCheckFile(cd.check, p, observability.Ptr(enabled))
		if cc == nil {
			continue
		}
		r.publishCheck(cc)
	}
	for _, p := range cd.examples {
		r.publishExample(cd.check, p)
	}

	if cd.notLoaded > 0 {
		r.scope.Annotate(cd.dir, fmt.Sprintf(
			"%d file(s) the agent does not load as a check configuration were skipped: an Autodiscovery template or metric metadata",
			cd.notLoaded))
	}
}

// readCheckFile parses one check configuration. A file outside the grammar's
// subset publishes nothing and is named as unparsable: half a check is a poller
// and a log source nobody declared.
func (r *run) readCheckFile(check, p string, enabled *bool) *checkConfig {
	real := r.realpathOf(p)
	// Two checks can legitimately share one file (a symlinked configuration),
	// and the agent loads it for both; one check naming the same file twice
	// cannot, and is read once.
	key := check + "\x00" + real
	if r.seenFiles[key] {
		return nil
	}
	data, err := r.scope.ReadFile(p)
	if err != nil {
		return nil
	}
	r.seenFiles[key] = true

	node, err := parseYAML(data)
	if err != nil {
		r.unparsable(p, err)
		return nil
	}
	if node == nil {
		// The agent logs "empty file" and skips it: an enabled check is not
		// what an empty file declares.
		r.scope.Annotate(p, "the file is empty; the agent logs `empty file` and skips it")
		r.publishEmpty(check, p, real)
		return nil
	}
	cc, err := decodeCheck(node, check, p, real, enabled)
	if err != nil {
		r.unparsable(p, err)
		return nil
	}
	return cc
}

// checkConfig is one check configuration decoded, not published.
type checkConfig struct {
	check    string
	path     string
	realpath string
	enabled  *bool

	instances []instanceDecl
	logs      []logDecl

	// rootLine is the line the document opens on, for the row of a configuration
	// that declares nothing.
	rootLine int

	// logsOnly is the loader's own predicate: logs, no instances, no metric
	// configuration. It is what decides whether a `.default` beside this file
	// still runs.
	logsOnly bool
	// declared is true when the file names at least one instance or log source.
	declared bool
}

type instanceDecl struct {
	line int
	kind string
	bind *observability.Bind
	tags []string
}

type logDecl struct {
	line  int
	kind  string
	path  *string
	bind  *observability.Bind
	tags  []string
	rules []logRule
}

func decodeCheck(node *yaml.Node, check, p, real string, enabled *bool) (*checkConfig, error) {
	m, err := mappingOf(node)
	if err != nil {
		return nil, err
	}
	cc := &checkConfig{check: check, path: p, realpath: real, enabled: enabled, rootLine: nodeLine(node)}

	items, err := seqOf(m.node("instances"))
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		in, err := decodeInstance(item)
		if err != nil {
			return nil, err
		}
		cc.instances = append(cc.instances, in)
	}

	entries, err := seqOf(m.node("logs"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		lg, err := decodeLog(entry)
		if err != nil {
			return nil, err
		}
		cc.logs = append(cc.logs, lg)
	}

	cc.logsOnly = len(cc.logs) > 0 && len(cc.instances) == 0 && !m.has("metrics")
	cc.declared = len(cc.instances) > 0 || len(cc.logs) > 0
	return cc, nil
}

// decodeInstance reads one poller. It publishes no option of the instance: an
// instance's `host`, `port`, `url` and credentials are how it authenticates to a
// service, and a remote address is exactly what §6.30 forbids.
func decodeInstance(n *yaml.Node) (instanceDecl, error) {
	in := instanceDecl{line: nodeLine(n), kind: observability.InputUnknown}
	f, err := mappingOf(n)
	if err != nil {
		return instanceDecl{}, err
	}
	if in.tags, err = stringList(f.node("tags")); err != nil {
		return instanceDecl{}, err
	}
	bind, ok, err := socketOf(f)
	if err != nil {
		return instanceDecl{}, err
	}
	switch {
	case ok:
		in.kind = observability.InputSocket
		in.bind = bind
	case pollsService(f):
		// A metrics poller of a service. The closed kind list has no `poller`,
		// and `cloud` is the one value that says "this reads a service, not a
		// path and not a socket" — the address itself is never published.
		in.kind = observability.InputCloud
	}
	return in, nil
}

// pollsService reports whether an instance names something it talks to. An
// instance that names nothing (the disk check's `use_mount: false`) stays
// `unknown`: it configures an internal collector, and calling that a cloud
// provider would be a wrong positive of exactly the kind §6.30 forbids.
func pollsService(f fields) bool {
	for _, key := range sortedKeys(f) {
		lower := strings.ToLower(key)
		switch lower {
		case "host", "hostname", "server", "address", "port", "url",
			"endpoint", "jmx_url", "openmetrics_endpoint", "urls":
			return true
		}
		if strings.HasSuffix(lower, "_url") || strings.HasSuffix(lower, "_endpoint") {
			return true
		}
		if s, ok := maybeText(f[key]); ok && strings.Contains(s, "://") {
			return true
		}
	}
	return false
}

// socketOf finds the unix socket an instance polls, if it names one. It is a
// local fact — the docker check reading the daemon's socket is a bind on this
// host — where the instance's other endpoints are a third party's address.
func socketOf(f fields) (*observability.Bind, bool, error) {
	for _, key := range []string{"socket", "socket_path"} {
		n, ok := f[key]
		if !ok {
			continue
		}
		s, present, err := textOf(n)
		if err != nil {
			return nil, false, err
		}
		if present && strings.HasPrefix(s, "/") {
			return &observability.Bind{Socket: observability.Ptr("unix:" + s)}, true, nil
		}
	}
	for _, key := range sortedKeys(f) {
		s, ok := maybeText(f[key])
		if !ok {
			continue
		}
		if rest, found := strings.CutPrefix(s, "unix://"); found && rest != "" {
			return &observability.Bind{Socket: observability.Ptr("unix:" + rest)}, true, nil
		}
	}
	return nil, false, nil
}

// decodeLog reads one `logs:` entry. The type is the source mechanism, and it is
// what decides the kind: a file is a file (or a glob), journald is the journal,
// a tcp/udp entry is a socket this agent binds, and anything else is published
// as `unknown` — a row on purpose, never a guessed kind. `format` stays null for
// all of them: this entry names where the log comes from, and the codec (json,
// syslog, multiline) lives in `logs_config` settings this build does not model.
func decodeLog(n *yaml.Node) (logDecl, error) {
	lg := logDecl{line: nodeLine(n), kind: observability.InputUnknown}
	f, err := mappingOf(n)
	if err != nil {
		return logDecl{}, err
	}
	if lg.tags, err = stringList(f.node("tags")); err != nil {
		return logDecl{}, err
	}
	if lg.rules, err = decodeRules(f.node("processing_rules")); err != nil {
		return logDecl{}, err
	}
	typ, _, err := f.str("type")
	if err != nil {
		return logDecl{}, err
	}

	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "file":
		p, present, err := f.str("path")
		if err != nil {
			return logDecl{}, err
		}
		if !present || !path.IsAbs(p) {
			// A file source without an absolute path names nothing this
			// collector can stat honestly, so it stays `unknown`.
			return lg, nil
		}
		lg.path = observability.Ptr(p)
		if hasGlobMeta(p) {
			lg.kind = observability.InputGlob
		} else {
			lg.kind = observability.InputFile
		}
	case "journald", "journal":
		lg.kind = observability.InputJournal
	case "tcp", "udp":
		port, err := f.integer("port")
		if err != nil {
			return logDecl{}, err
		}
		if port == nil || *port <= 0 {
			return lg, nil
		}
		lg.kind = observability.InputSocket
		lg.bind = &observability.Bind{Proto: strings.ToLower(typ), Port: port}
	case "windows_event", "docker", "container":
		// Declarations of a source this host cannot answer for: the Windows
		// event log, and container logs the runtime's metadata names, not the
		// file.
		return lg, nil
	}
	return lg, nil
}

// publishCheck emits the rows of one check configuration.
func (r *run) publishCheck(cc *checkConfig) {
	origin := func(line int) observability.Origin {
		return observability.Origin{Path: cc.path, Realpath: cc.realpath, Line: line}
	}
	metrics := r.metricsRoute()

	for _, in := range cc.instances {
		id := r.scope.InputID(cc.check)
		if !r.room() {
			return
		}
		r.inst.Inputs = append(r.inst.Inputs, observability.Input{
			ID:      id,
			Kind:    in.kind,
			Socket:  in.bind,
			Tags:    in.tags,
			Enabled: cc.enabled,
			Route:   append([]observability.Route{}, metrics...),
			Origin:  origin(in.line),
		})
	}

	for _, lg := range cc.logs {
		route := r.publishLog(cc, lg)
		if route < 0 {
			return
		}
		r.pendingLogs = append(r.pendingLogs, pendingRoute{input: route, filters: r.logChain(cc, lg)})
	}

	if cc.declared {
		return
	}
	// A configuration that carries neither an instance nor a log source is a
	// declaration that polls nothing and collects nothing.
	id := r.scope.InputID(cc.check)
	if !r.room() {
		return
	}
	r.inst.Inputs = append(r.inst.Inputs, observability.Input{
		ID:      id,
		Kind:    observability.InputUnknown,
		Tags:    []string{},
		Enabled: cc.enabled,
		Route:   []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteDropped}},
		Origin:  origin(cc.rootLine),
	})
}

// publishLog emits one log source and returns the index of the row it appended,
// or -1 when the declaration budget stopped it.
func (r *run) publishLog(cc *checkConfig, lg logDecl) int {
	if r.logsOriginPath == "" {
		r.logsOriginPath = cc.path
		r.logsOriginRealpath = cc.realpath
	}
	id := r.scope.InputID(cc.check + "-logs")
	if !r.room() {
		return -1
	}
	in := observability.Input{
		ID:      id,
		Kind:    lg.kind,
		Path:    lg.path,
		Socket:  lg.bind,
		Tags:    lg.tags,
		Enabled: r.logSourceEnabled(cc.enabled),
		Route:   []observability.Route{},
		Origin:  observability.Origin{Path: cc.path, Realpath: cc.realpath, Line: lg.line},
	}
	switch lg.kind {
	case observability.InputFile, observability.InputGlob:
		if lg.path != nil {
			if lg.kind == observability.InputGlob {
				m := r.scope.Expand(*lg.path)
				in.Matches = &m
			} else {
				// A Stat and never a read: this is a declaration audit, not a
				// log reader (§6.30).
				in.Exists = r.scope.Exists(*lg.path)
			}
		}
	}
	r.inst.Inputs = append(r.inst.Inputs, in)
	return len(r.inst.Inputs) - 1
}

// logChain is the filter chain one log source goes through: the global
// processing rules first, then the source's own, in declaration order.
func (r *run) logChain(cc *checkConfig, lg logDecl) []string {
	chain := make([]string, 0, len(r.globalFilters)+len(lg.rules))
	chain = append(chain, r.globalFilters...)
	if len(lg.rules) == 0 || (cc.enabled != nil && !*cc.enabled) {
		// A rule of a configuration nothing loads cannot redact anything.
		return chain
	}
	chain = append(chain, r.publishRuleChain(lg.rules)...)
	return chain
}

// logSourceEnabled is the tri-state of one log source. A configuration nothing
// loads is `false`; otherwise the agent's own `logs_enabled` switch decides, and
// when the file does not write it the answer is null — the pipeline's documented
// default is not a value this host wrote.
func (r *run) logSourceEnabled(fileEnabled *bool) *bool {
	if fileEnabled != nil && !*fileEnabled {
		return observability.Ptr(false)
	}
	if r.agent == nil {
		return nil
	}
	return r.known("logs_enabled", r.agent.logsEnabled)
}

// publishEmpty publishes the row an empty configuration file deserves: the file
// is there, the agent skips it, and nothing polls.
func (r *run) publishEmpty(check, p, real string) {
	id := r.scope.InputID(check)
	if !r.room() {
		return
	}
	r.inst.Inputs = append(r.inst.Inputs, observability.Input{
		ID:      id,
		Kind:    observability.InputUnknown,
		Tags:    []string{},
		Enabled: observability.Ptr(false),
		Route:   []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteDropped}},
		Origin:  observability.Origin{Path: p, Realpath: real},
	})
}

// publishExample publishes the row the `.example` deserves, and it is the
// finding this engine exists for: the check is installed, and nothing loads it.
// The file is not read: its extension is enough, its body is a template whose
// placeholder addresses are not declarations of this host.
func (r *run) publishExample(check, p string) {
	id := r.scope.InputID(check + "-example")
	if !r.room() {
		return
	}
	r.inst.Inputs = append(r.inst.Inputs, observability.Input{
		ID:      id,
		Kind:    observability.InputUnknown,
		Tags:    []string{},
		Enabled: observability.Ptr(false),
		Route:   []observability.Route{{To: []string{}, Filters: []string{}, Outcome: observability.RouteDropped}},
		Origin:  observability.Origin{Path: p, Realpath: r.realpathOf(p)},
	})
}

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }
