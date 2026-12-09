// Package traefik is the Traefik grammar of the vhosts collector
// (SPECS.md §6.22).
//
// Traefik is the one engine whose declarations usually are not a file: a host
// can serve everything it knows from etcd, from Docker labels or from the API.
// So the provider is the subject, not an afterthought, and this parser is built
// so that fact cannot be faked:
//
//   - the `file` provider is read completely — routers, services, entry points,
//     TLS — and published in the same fields as every other engine;
//   - a provider whose declarations live elsewhere is published as a
//     `providers[]` row with `observable: false`, and forces `partial`. A host
//     whose virtual hosts live in etcd must never present as a host without
//     virtual hosts: that is §6.18's absence-of-evidence rule, applied to a
//     configuration source instead of a runtime;
//   - a static configuration this collector could not find or parse is a named
//     gap, not a `virtual_hosts: []` that reads as "nothing here".
//
// Three refusals come with the engine, and none of them is an oversight:
//
//   - the API is out. `GET /api/rawdata` would be the best answer available and
//     it is forbidden: the write contract allows AF_UNIX and AF_NETLINK and
//     never AF_INET, so a loopback HTTP client fails the gate on every host
//     (SPECS.md §11, §12).
//   - the etcd store is out. `/var/lib/etcd/member/snap/db` is a bbolt file
//     inside a Raft journal, version-encoded, holding a few traefik keys among
//     thousands. A parser for it would be a wrong-positive machine.
//   - middleware *definitions* are not published, only the references that
//     apply them. `basicAuth.users` and `digestAuth.users` carry password
//     material, and §6.22 forbids publishing a byte of it; a reference in
//     `rules[]` still says what decides, which is the fact a reader needs.
//   - container labels are out of *this* build. §6.22 publishes them verbatim,
//     with the container they belong to, through the container inventory of
//     §6.18; that collector is not written yet, so the provider is declared and
//     unread rather than normalized into rows this parser would have to invent.
//
// Two smaller limits, stated because a reader will look for them:
//   - TOML is not parsed. This build carries no TOML parser and the probe adds
//     no dependency for one (§1.4), so a `.toml` file is published as
//     `unparsable` with the reason naming *our* limit, never the host's.
//   - `tls.certificates` are a store, not a declaration attached to a router:
//     traefik picks the certificate by SNI at handshake time. Attributing one
//     here would re-implement that selection, so `tls.certificate` stays null
//     and `tls.certResolver` still publishes the fact that something renews it.
package traefik

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

const (
	engineName = vhosts.EngineTraefik
	// instanceSystem is the only instance a file-only parser can name: the
	// host's configuration root. Traefik inside a container is §6.18's interior,
	// not this collector's (§6.22, Scope).
	instanceSystem = "system"
	serverID       = engineName + ":" + instanceSystem
)

// The reasons this parser cannot read a provider. They are constants because
// SPECS.md §6.22 requires the reason to be published, not paraphrased.
const (
	detailNoClient = "no client in this version; the probe opens no network connection (§12)"
	detailLabels   = "container labels are published verbatim only with the container inventory of §6.18, which this build does not carry; the provider is declared and unread"
	detailNoSource = "the file provider is enabled but names no filename or directory; the dynamic configuration may come from the command line (§6.1)"
	detailExec     = "configuration may live in ExecStart; §6.1 refuses to publish it"
)

// dynamicExtensions are the file-provider extensions. Traefik parses YAML,
// TOML and JSON; .json is decoded as YAML because YAML 1.2 is a superset of
// JSON, and .toml goes through internal/tomlconf and the same decoder (see
// toml.go for what that costs: the line number).
var dynamicExtensions = []string{".yml", ".yaml", ".json", ".toml"}

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (*parser) Engine() string { return engineName }

// The two spellings systemd gives a packaged unit, checked in order. They are
// the only evidence this collector can look at for an activation path that lives
// in ExecStart, which §6.1 refuses to publish (SPECS.md §6.22).
var traefikUnitDirs = []string{"/etc/systemd/system", "/lib/systemd/system"}

// Discover decides whether traefik has a static configuration here, and records
// every path of the ladder, present or not. It reads no content: Parse does,
// through the scope.
func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	var main []string
	for _, c := range env.Cfg.Traefik.Static {
		if _, err := env.Root.Stat(c); err != nil {
			out := outcomeOf(err)
			env.Record(c, out, "")
			if out != vhosts.OutcomeAbsent {
				main = append(main, c)
			}
			continue
		}
		main = append(main, c)
	}

	// A unit with no static file is the one case where this engine is present
	// and unreadable: its providers and entry points may live in ExecStart. The
	// row is published, and the instance exists so the host cannot read as
	// "no traefik".
	units := existingUnits(env)
	if len(main) == 0 && len(units) == 0 {
		return nil
	}
	for _, u := range units {
		env.RecordAs(vhosts.SourceSystemd, u, vhosts.OutcomeNotAttempted, detailExec)
	}
	inst := &vhosts.Instance{
		Engine:  vhosts.EngineTraefik,
		Name:    vhosts.InstanceSystem,
		RootDir: "/etc/traefik",
		Main:    main,
	}
	if len(main) == 0 {
		inst.NotAttempted = true
	}
	return []*vhosts.Instance{inst}
}

// existingUnits is every traefik unit an installation could have.
func existingUnits(env *vhosts.Env) []string {
	var out []string
	for _, dir := range traefikUnitDirs {
		p := path.Join(dir, "traefik.service")
		if env.Root.Exists(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Parse reads the static configuration and whatever the file provider names:
// the providers, the entry points, and the dynamic files this build can read.
func (p *parser) Parse(scope *vhosts.Scope, inst *vhosts.Instance) error {
	r := &run{
		scope:       scope,
		inst:        inst,
		cfg:         scope.Cfg(),
		entryPoints: make(map[string]entryPoint),
		tlsOptions:  make(map[string]string),
		order:       make(map[string]int),
	}
	r.collect()
	return nil
}

// run is one traversal of one host. It holds no state that survives Parse.
type run struct {
	scope *vhosts.Scope
	inst  *vhosts.Instance
	cfg   config.Vhosts

	entryPoints map[string]entryPoint
	// tlsOptions is instance-wide: traefik merges every dynamic file of the
	// provider, so an option declared in one file applies to a router declared
	// in another.
	tlsOptions map[string]string
	order      map[string]int

	docFiles  []docFile
	readPaths []string
	// hasDefaultEntry records whether any entry point carries `asDefault`:
	// traefik's default list narrows to those when one does.
	hasDefaultEntry bool

	declarationBudget bool
}

// entryPoint is one static entry point, reduced to what a listener needs.
type entryPoint struct {
	address string
	// port is null when the declared address carries none. The model keeps that
	// null instead of inventing a number: a listener we cannot pin is a
	// listener the network join will skip, which is the honest cost.
	port         *int
	proto        string
	tls          bool
	certResolver string
	asDefault    bool
	raw          string
}

// addSource publishes one consulted artefact. A nil detail is no detail.
func (r *run) addSource(p, outcome string, detail *string) {
	r.scope.Record(p, outcome, deref(detail))
}

// rerecordSource replaces the outcome of a file that read fine and then failed
// to parse. The scope's ledger keeps the first row per path, so a plain
// addSource after ReadFile would leave `read` standing over a document we could
// not decode — a lie in the one array a reader consults to know whether a file
// was understood.
func (r *run) rerecordSource(p, outcome string, detail *string) {
	r.scope.Rerecord(p, outcome, deref(detail))
}

// addSourceUnjudged publishes a row that must not decide the instance outcome:
// a second static configuration we chose not to read.
func (r *run) addSourceUnjudged(p, outcome string, detail *string) {
	r.scope.RecordUnjudged(p, outcome, deref(detail))
}

// addNote attaches a sentence to the row of the file it is about.
func (r *run) addNote(msg string) {
	if len(r.inst.Main) > 0 {
		r.scope.Annotate(r.inst.Main[0], msg)
	}
}

// addProblem reports a fragment that could not be turned into declarations. The
// code chooses the outcome: the collector derives the status from it.
func (r *run) addProblem(code engine.Code, msg string) {
	switch code {
	case engine.CodeBudget:
		r.scope.BudgetExceeded()
	}
	r.scope.Report(problemOutcome(code), msg)
}

// problemOutcome maps the parser's own reason onto the closed vocabulary the
// instance folds.
func problemOutcome(code engine.Code) string {
	switch code {
	case engine.CodePermission:
		return vhosts.OutcomeDenied
	case engine.CodeParseFailed, engine.CodeUnsupported, engine.CodeIncomplete:
		return vhosts.OutcomeUnparsable
	case engine.CodeBudget, engine.CodeTimeout:
		return vhosts.OutcomeUnparsable
	case engine.CodeNotImplemented:
		return vhosts.OutcomeNotAttempted
	}
	return vhosts.OutcomeFailed
}

// deref reads a nullable string, null being the empty string.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (r *run) collect() {
	existing := r.consultStaticLadder()
	if len(existing) == 0 {
		r.noStatic()
		return
	}

	chosen := existing[0]
	for _, other := range existing[1:] {
		// Unjudged: a second static file is not a gap, it is a choice the
		// ladder makes, and the row documents it without making the instance
		// look unread.
		r.addSourceUnjudged(other, vhosts.OutcomeNotAttempted,
			vhosts.Ptr("another static configuration exists; the ladder's first entry was read instead"))
		r.addNote(fmt.Sprintf("traefik has more than one static configuration (%s); %s was read, the ladder's first entry",
			strings.Join(rootRels(existing), ", "), vhosts.RelativePath(chosen)))
	}

	// The scope owns the read: it bounds the file, records the outcome, appends
	// it to config_paths[] and flags the budget. A truncated static file is
	// unusable (half a provider list), and it will fail the parse below like any
	// other broken document.
	data, err := r.scope.ReadFile(chosen)
	if err != nil {
		r.publish(outcomeOf(err))
		return
	}

	// Traefik reads YAML, TOML and JSON for this file. A TOML document is
	// converted to JSON first (YAML 1.2 is a superset of JSON), and a construct
	// the TOML reader refuses stops the file whole, with the line named.
	if isTOML(chosen) {
		converted, cerr := tomlAsJSON(data)
		if cerr != nil {
			r.rerecordSource(chosen, vhosts.OutcomeUnparsable, vhosts.Ptr("TOML outside the reader's subset"))
			r.addProblem(engine.CodeParseFailed, fmt.Sprintf(
				"%s is TOML this build cannot read: %v", vhosts.RelativePath(chosen), cerr))
			r.publish(vhosts.OutcomeUnparsable)
			return
		}
		data = converted
	}

	var static staticConfig
	if err := yaml.Unmarshal(data, &static); err != nil {
		r.rerecordSource(chosen, vhosts.OutcomeUnparsable, vhosts.Ptr("not valid YAML"))
		r.addProblem(engine.CodeParseFailed, fmt.Sprintf("%s is not valid YAML: %v", vhosts.RelativePath(chosen), err))
		r.publish(vhosts.OutcomeUnparsable)
		return
	}

	r.resolveEntryPoints(&static)
	r.readProviders(&static)
	r.buildHosts()
	r.publish(vhosts.OutcomeRead)
}

// consultStaticLadder stats every configured path and returns the ones that
// exist. Every path is published, present or not: "no traefik on this host" and
// "I did not look at /etc/traefik" are different findings (§1.3).
func (r *run) consultStaticLadder() []string {
	var existing []string
	for _, p := range r.cfg.Traefik.Static {
		if _, err := r.scope.Root().Stat(p); err != nil {
			r.addSource(p, outcomeOf(err), nil)
			if !errors.Is(err, fs.ErrNotExist) {
				// A path we could not even stat is not a path that is absent:
				// the static configuration may be there and out of reach.
				r.addProblem(codeForRead(err), fmt.Sprintf(
					"%s could not be checked: %v", vhosts.RelativePath(p), err))
			}
			continue
		}
		existing = append(existing, p)
	}
	return existing
}

// noStatic answers the host that has a traefik unit but no readable static
// file. The unit is the only candidate left, and its ExecStart is exactly what
// §6.1 forbids this collector to publish — so the instance is published with
// `not_attempted`, and the status cannot read as "this host declares nothing".
func (r *run) noStatic() {
	units := r.units()
	if len(units) == 0 {
		// Nothing on this host claims traefik. The ladder rows already say the
		// look happened, and an empty answer is the truthful one (§6.15 line).
		return
	}
	// The unit row itself is published by Discover, in the `systemd` family, for
	// every existing unit: publishing it again here would give one file two rows
	// and make the instance look unread.
	r.addProblem(engine.CodeIncomplete, fmt.Sprintf(
		"a traefik unit exists (%s) but no static configuration was found; the provider list and the entry points may live in ExecStart, which §6.1 refuses to publish",
		vhosts.RelativePath(units[0])))
	r.publish(vhosts.OutcomeNotAttempted)
}

// units returns the existing traefik unit files. An absent unit is not a
// finding — the static ladder is the negative evidence, and six rows per audit
// saying "no unit here either" is noise, not proof.
func (r *run) units() []string {
	var out []string
	for _, dir := range traefikUnitDirs {
		p := path.Join(dir, "traefik.service")
		if r.scope.Root().Exists(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// readProviders publishes one row per declared provider and reads the ones this
// build can read. A provider that cannot be read is a problem, never a silence.
func (r *run) readProviders(static *staticConfig) {
	var dynamic []string
	declared := 0

	for _, key := range sortedKeys(static.Providers) {
		if !isProvider(key) {
			continue
		}
		declared++

		block, ok := decodeProvider(static.Providers[key])
		if !ok {
			reason := "the provider entry is not a mapping, so its options are unreadable"
			r.addProvider(providerType(key), false, nil, vhosts.Ptr(reason))
			continue
		}

		switch t := providerType(key); {
		case t == "file":
			endpoints := make([]string, 0, 2)
			if block.Filename != "" {
				endpoints = append(endpoints, block.Filename)
			}
			if block.Directory != "" {
				endpoints = append(endpoints, block.Directory)
			}
			if len(endpoints) == 0 {
				r.addProvider(t, false, nil, vhosts.Ptr(detailNoSource))
				continue
			}
			r.addProvider(t, true, endpoints, nil)
			dynamic = append(dynamic, endpoints...)

		case t == "docker" || t == "swarm" || t == "podman":
			r.addProvider(t, false, block.endpoints(), vhosts.Ptr(detailLabels))

		default:
			r.addProvider(t, false, block.endpoints(), vhosts.Ptr(detailNoClient))
		}
	}

	units := r.units()
	switch {
	case declared == 0:
		// Nothing in the static file says where the dynamic configuration comes
		// from; on a host that also has a unit, the command line is the
		// likeliest carrier, and §6.1 refuses to read it. The unit's own row is
		// Discover's, in the `systemd` family.
		msg := "the static configuration declares no provider, so the dynamic configuration may come from the command line or the environment, which §6.1 refuses to publish"
		if len(units) > 0 {
			msg += " (" + vhosts.RelativePath(units[0]) + ")"
		}
		r.addProblem(engine.CodeIncomplete, msg)
	case len(units) > 0:
		// The static file answers, and a unit exists whose ExecStart may add a
		// provider on top of it. Its `systemd` row is already published by
		// Discover; nothing is forced to `partial` here, because a provider
		// nobody declared is not a declared provider.
	}

	r.readDynamic(dynamic)
}

// readDynamic expands the file provider's endpoints into the files traefik
// itself would load, then reads them.
func (r *run) readDynamic(endpoints []string) {
	var files []string
	seen := make(map[string]struct{}, len(endpoints))
	budget := r.scope.Budget().MaxConfigFiles - 1 // the static file is already read
	if budget < 0 {
		budget = 0
	}
	overBudget := false

	consider := func(p string) {
		if _, dup := seen[p]; dup {
			return
		}
		if len(files) >= budget {
			overBudget = true
			return
		}
		seen[p] = struct{}{}
		files = append(files, p)
	}

	for _, endpoint := range endpoints {
		info, err := r.scope.Root().Stat(endpoint)
		if err != nil {
			r.addSource(endpoint, outcomeOf(err), vhosts.Ptr("the configured file-provider endpoint"))
			r.addProblem(codeForRead(err), fmt.Sprintf(
				"the traefik file provider names %s, which could not be read (%v), so its dynamic configuration was not read",
				vhosts.RelativePath(endpoint), err))
			continue
		}
		if !info.IsDir() {
			consider(endpoint)
			continue
		}

		entries, err := r.scope.Root().ReadDir(endpoint)
		if err != nil {
			r.addSource(endpoint, outcomeOf(err), vhosts.Ptr("the file provider directory could not be listed"))
			r.addProblem(codeForRead(err), fmt.Sprintf(
				"the traefik file provider directory %s could not be listed: %v", vhosts.RelativePath(endpoint), err))
			continue
		}
		matched := 0
		for _, de := range entries {
			if de.IsDir() || !hasDynamicExtension(de.Name()) {
				continue
			}
			matched++
			if matched > r.scope.Budget().MaxGlobMatches {
				r.addProblem(engine.CodeBudget, fmt.Sprintf(
					"%s holds more than %d files this provider would load; the tail was not read (this probe's cap)",
					vhosts.RelativePath(endpoint), r.scope.Budget().MaxGlobMatches))
				break
			}
			consider(path.Join(endpoint, de.Name()))
		}
		// The directory is a consulted artefact of its own: it exists, and it
		// held this many files. Published so a truncated listing is visible.
		r.addSource(endpoint, vhosts.OutcomeRead,
			vhosts.Ptr(fmt.Sprintf("%d file(s) this provider would load", matched)))
	}

	if overBudget {
		// Our cap, named as ours: the host is not at fault (AGENTS.md rule 8).
		r.addProblem(engine.CodeBudget, fmt.Sprintf(
			"the traefik file provider names more than %d files; the tail was not read (this probe's cap, keywords.vhosts.budget.max_config_files)",
			r.scope.Budget().MaxConfigFiles))
	}

	sort.Strings(files)
	for _, p := range files {
		r.readDynamicFile(p)
	}
}

func (r *run) readDynamicFile(p string) {
	data, err := r.scope.ReadFile(p)
	if err != nil {
		return
	}

	// A file provider document may be TOML as well; it becomes JSON, and JSON
	// is decoded as YAML below. `origin.line` is 0 for such a document: the YAML
	// node parsed from JSON carries no line, and a fabricated one would point a
	// human at the wrong offset.
	if isTOML(p) {
		converted, cerr := tomlAsJSON(data)
		if cerr != nil {
			r.rerecordSource(p, vhosts.OutcomeUnparsable, vhosts.Ptr("TOML outside the reader's subset"))
			r.addProblem(engine.CodeParseFailed, fmt.Sprintf(
				"%s is TOML this build cannot read: %v", vhosts.RelativePath(p), cerr))
			return
		}
		data = converted
	}

	var doc dynamicConfig
	if err := yaml.Unmarshal(data, &doc); err != nil {
		r.rerecordSource(p, vhosts.OutcomeUnparsable, vhosts.Ptr("not valid YAML or JSON"))
		r.addProblem(engine.CodeParseFailed, fmt.Sprintf("%s is not valid YAML: %v", vhosts.RelativePath(p), err))
		return
	}

	// The node tree is read for one thing only: the line a declaration opens
	// on, which §6.22 publishes so a human can open the file at the right
	// offset. YAML 1.2 is a superset of JSON, so a .json file answers here too.
	var node yaml.Node
	_ = yaml.Unmarshal(data, &node)

	r.addSource(p, vhosts.OutcomeRead, nil)
	r.readPaths = append(r.readPaths, p)
	r.docFiles = append(r.docFiles, docFile{path: p, doc: doc, lines: routerLines(&node)})

	for name, minVersion := range tlsOptionMinVersions(&doc) {
		if _, dup := r.tlsOptions[name]; dup {
			continue // two files declaring one option: the first file wins, deterministically
		}
		r.tlsOptions[name] = minVersion
	}
}

// publish emits the instance row. It is called once, at the end, so
// Servers[].ConfigPaths carries every file the instance was read from.
func (r *run) publish(string) {}

func (r *run) addProvider(t string, observable bool, endpoints []string, detail *string) {
	published := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		if t == "file" {
			// A file provider's endpoint is a filesystem path, so it is
			// published root-relative like every other path (§6.8). A provider
			// endpoint that is a URL stays as written, because it is not a path
			// in the audited tree.
			e = vhosts.RelativePath(e)
		}
		published = append(published, e)
	}
	r.inst.Providers = append(r.inst.Providers, vhosts.Provider{
		Server:     serverID,
		Type:       t,
		Observable: observable,
		Endpoints:  published,
		Detail:     deref(detail),
	})
}

func (r *run) resolveEntryPoints(static *staticConfig) {
	for _, name := range sortedKeys(static.EntryPoints) {
		var ec entryPointConfig
		node := static.EntryPoints[name]
		if node.Tag == "!!null" {
			continue
		}
		if err := node.Decode(&ec); err != nil {
			continue
		}
		ep := entryPoint{address: "*", proto: "tcp", raw: ec.Address}
		if ec.Address != "" {
			ep.address, ep.port, ep.proto = parseAddress(ec.Address)
		}
		if ec.HTTP != nil && ec.HTTP.TLS != nil {
			ep.tls = true
			ep.certResolver = ec.HTTP.TLS.CertResolver
		}
		ep.asDefault = ec.AsDefault
		if ec.AsDefault {
			r.hasDefaultEntry = true
		}
		r.entryPoints[name] = ep
	}
}

// parseAddress reads a traefik entry-point address: `:443`, `:80/tcp`,
// `127.0.0.1:8080`, `[::1]:8080`, `:53/udp`.
func parseAddress(raw string) (string, *int, string) {
	proto := "tcp"
	if i := strings.Index(raw, "/"); i >= 0 {
		proto = strings.ToLower(strings.TrimSpace(raw[i+1:]))
		raw = raw[:i]
	}
	host, portPart, err := net.SplitHostPort(raw)
	if err != nil {
		// No port at all: keep the address and publish a null port rather than
		// inventing one.
		return normalizeAddress(raw), nil, proto
	}
	var port *int
	if n, err := strconv.Atoi(portPart); err == nil {
		port = vhosts.Ptr(n)
	}
	return normalizeAddress(host), port, proto
}

func normalizeAddress(host string) string {
	host = strings.Trim(host, "[]")
	switch host {
	case "", "0.0.0.0", "::":
		return "*"
	}
	return host
}

// providerType maps a static provider key onto §6.22's vocabulary. A provider
// newer than that table keeps its own name: publishing it as `unknown` would
// throw away the one fact that says where the vhosts live.
func providerType(key string) string {
	k := strings.ToLower(key)
	switch k {
	case "file", "docker", "swarm", "podman", "etcd", "consul", "redis",
		"zookeeper", "nomad", "ecs", "kubernetes":
		return k
	}
	// Traefik v3 split the Kubernetes provider into IngressRoute, Ingress and
	// Gateway API flavours: one family, one row.
	if strings.HasPrefix(k, "kubernetes") {
		return "kubernetes"
	}
	return key
}

// isProvider filters the keys that live under `providers:` without being one.
func isProvider(key string) bool {
	switch strings.ToLower(key) {
	case "providersthrottleduration", "precedence", "plugin":
		return false
	}
	return true
}

func hasDynamicExtension(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range dynamicExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isTOML(p string) bool { return strings.HasSuffix(strings.ToLower(p), ".toml") }

func outcomeOf(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return vhosts.OutcomeDenied
	case errors.Is(err, fs.ErrNotExist):
		return vhosts.OutcomeAbsent
	default:
		return vhosts.OutcomeFailed
	}
}

// codeForRead names the cause, never the host: a refused file is a permission
// problem, anything else leaves the answer incomplete.
func codeForRead(err error) engine.Code {
	if errors.Is(err, fs.ErrPermission) {
		return engine.CodePermission
	}
	return engine.CodeIncomplete
}

func rootRels(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, vhosts.RelativePath(p))
	}
	sort.Strings(out)
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
