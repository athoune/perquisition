// Package haproxy implements the haproxy grammar of SPECS.md §6.22: a line
// grammar, plus `defaults` inheritance, behind the vhosts model.
//
// Entry points are `frontend` and `listen` sections — `listen` is both a
// frontend and its own backend, so its `server` lines are the backends.
// `backend` sections are not entry points and are not published as virtual
// hosts; a `use_backend app` entry names the backend and does not expand it,
// because one fact lives in one place.
//
// Four decisions are worth stating because each has a tempting shortcut:
//
//   - enabled is null for every declaration. haproxy loads the files its
//     `-f` list names, and that list lives in ExecStart, which §6.1 refuses to
//     publish. We read /etc/haproxy/haproxy.cfg and /etc/haproxy/conf.d/*.cfg
//     (the layout, not a declaration in the file), and we do not guess whether
//     those are the ones the running unit uses.
//   - An inherited directive is not absent. `effective` returns the value the
//     section actually uses and the defaults block it came from; the value is
//     published, and a `rules[]` row of kind "defaults" names the block. The
//     alternative — presenting an inherited mode as if the section declared it
//     — is the bug §6.22 warns about.
//   - key_present is null unless the certificate and the key are two separate
//     paths. A combined PEM holds the key inside a file the probe must not
//     read, and a Stat on it proves the file exists, not that a key is in it.
//   - Only one-to-one host matchers become names[]. A map file (`-f`), a
//     regex, a compound condition or an `unless` stays in rules[] verbatim:
//     publishing a name the engine does not route would be a wrong positive.
package haproxy

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/vhosts"
)

// The unit that would hold the `-f` list: the operator's override, then the
// packaged one. Whichever exists is the file §6.1 keeps us out of.
const (
	unitPath       = "/etc/systemd/system/haproxy.service"
	legacyUnitPath = "/lib/systemd/system/haproxy.service"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() string { return vhosts.EngineHaproxy }

// Discover finds the files haproxy would load from the layout: the configured
// main file and the conf.d directory beside it. It reads no content — Parse
// does, through the scope, so every read is bounded and recorded exactly once
// (SPECS.md §6.22).
//
// The instance exists as soon as one file exists or was refused. Two absent
// paths are the normal case of a host without haproxy, and they answer `ok`
// with both named `absent` — never silence.
func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	var (
		main    []string
		files   []string
		pending []vhosts.Issue
		budget  bool
	)

	for _, name := range env.Cfg.Haproxy.Main {
		if _, err := env.Root.Stat(name); err != nil {
			out := outcomeOf(err)
			env.Record(name, out, "")
			if out != vhosts.OutcomeAbsent {
				// Present but refused: haproxy is here and we cannot see it.
				main = append(main, name)
			}
			continue
		}
		main = append(main, name)
	}
	files = append(files, main...)

	// The directory beside each configured main file, whatever became of the
	// file itself: a denied main file does not make its conf.d uninteresting,
	// and a declaration there is a declaration. An absent directory is the
	// normal case, not a gap.
	seen := map[string]bool{}
	for _, name := range env.Cfg.Haproxy.Main {
		dir := path.Dir(name) + "/conf.d"
		if seen[dir] {
			continue
		}
		seen[dir] = true

		entries, err := env.Root.ReadDir(dir)
		if err != nil {
			out := outcomeOf(err)
			env.Record(dir, out, "")
			if out != vhosts.OutcomeAbsent {
				pending = append(pending, vhosts.Issue{Outcome: out, Path: dir,
					Detail: "the declarations it holds are unknown"})
			}
			continue
		}

		cfgs := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".cfg") {
				continue
			}
			cfgs = append(cfgs, e.Name())
		}
		sort.Strings(cfgs)
		detail := fmt.Sprintf("%d .cfg file(s)", len(cfgs))
		if cap := env.Budget.MaxGlobMatches; len(cfgs) > cap {
			detail = fmt.Sprintf("%d .cfg file(s), %d not published (max_glob_matches=%d, our budget)",
				len(cfgs), len(cfgs)-cap, cap)
			cfgs = cfgs[:cap]
			budget = true
		}
		env.Record(dir, vhosts.OutcomeRead, detail)
		for _, c := range cfgs {
			files = append(files, dir+"/"+c)
		}
	}

	if len(files) == 0 {
		return nil
	}

	// haproxy loads the files its `-f` list names, and that list lives in the
	// unit's ExecStart, which §6.1 refuses to publish: `enabled` is null for
	// every declaration, and this row is the evidence. It is published only
	// when the unit exists — a row about a file that is not there would be a
	// wrong positive about the host's layout (AGENTS.md rule 7).
	for _, unit := range []string{unitPath, legacyUnitPath} {
		if env.Root.Exists(unit) {
			env.RecordAs(vhosts.SourceSystemd, unit, vhosts.OutcomeNotAttempted,
				"ExecStart holds the -f list; §6.1 refuses to publish it, so enabled is null")
			break
		}
	}

	return []*vhosts.Instance{{
		Engine:  vhosts.EngineHaproxy,
		Name:    "system",
		RootDir: path.Dir(files[0]),
		Main:    files,
		Issues:  pending,
		Budget:  budget,
	}}
}

// Parse reads the instance's files and turns every entry point into one virtual
// host. The scope owns the read: it bounds the file, records the outcome and
// appends the path to config_paths[], so this function cannot forget either.
func (p *parser) Parse(scope *vhosts.Scope, inst *vhosts.Instance) error {
	r := &reading{scope: scope, inst: inst}
	var files []file
	for _, name := range inst.Main {
		content, err := scope.ReadFile(name)
		if err != nil {
			if errors.Is(err, vhosts.ErrBudget) {
				break
			}
			// Absent, denied or failed: ReadFile recorded it, and the
			// instance carries the issue. The rest of the list still parses.
			continue
		}
		files = append(files, file{path: name, content: content})
	}
	if len(files) == 0 {
		return nil
	}
	r.parse(files)
	return nil
}

// file is one configuration file as read, kept with its configured path so a
// declaration's origin is the path a human will open.
type file struct {
	path    string
	content []byte
}

// reading is one execution of the parser: the scope (the only way to the tree),
// the instance being filled, and the files it read.
type reading struct {
	scope *vhosts.Scope
	inst  *vhosts.Instance
}

// budget notes that a cap of ours cut the reading, on the instance's scope so
// the collector reports budget_exceeded rather than blaming the host.
func (r *reading) budget() { r.scope.BudgetExceeded() }

// note records an unparsable fragment: the declaration is published as far as
// it could be read, and the reason travels as an issue.
func (r *reading) note(format string, args ...any) {
	r.scope.Report(vhosts.OutcomeUnparsable, fmt.Sprintf(format, args...))
}

// parse cuts the files into sections and turns every entry point into one
// virtual host. Nothing is evaluated: ACLs and http-request lines are published
// verbatim, and the winner of a request is Phase 2's business (§6.22).
func (r *reading) parse(files []file) {
	var sections []section
	for i, f := range files {
		found, problems := splitSections(f, i)
		sections = append(sections, found...)
		if problems > 0 {
			r.note("%s: %d line(s) could not be attributed (a directive before any section, or an unterminated continuation)",
				f.path, problems)
		}
	}
	minVer := globalMinVersion(sections)

	var (
		currentDefaults *section
		order           int
		cut             bool
	)
	for i := range sections {
		s := &sections[i]
		switch s.kind {
		case "defaults":
			currentDefaults = s
		case "frontend", "listen":
			if len(r.inst.Declarations) >= r.scope.Budget().MaxDeclarations {
				if !cut {
					cut = true
					r.budget()
					r.note("%s: declaration list cut at %d virtual hosts (our budget), later entry points are not published",
						files[s.file].path, r.scope.Budget().MaxDeclarations)
				}
				continue
			}
			r.inst.Declarations = append(r.inst.Declarations, r.virtualHost(s, currentDefaults, files, order, minVer))
			order++
		}
	}
	markDefaults(r.inst.Declarations)
}

// virtualHost builds one entry point. It never fails: a bind it cannot read is
// a gap with a line number, and the rest of the declaration is still published.
func (r *reading) virtualHost(s *section, dflt *section, files []file, order int, globalMinVer *string) vhosts.VirtualHost {
	vh := vhosts.VirtualHost{
		Kind:     s.kind,
		Names:    []vhosts.Name{},
		Listen:   []vhosts.Listen{},
		Backends: []vhosts.Backend{},
		Rules:    []vhosts.Rule{},
		Order:    order,
		// Tri-state: null because the -f list lives in ExecStart (§6.22).
		Enabled: nil,
		Origin:  vhosts.Origin{Path: files[s.file].path, Line: s.line},
	}

	mode, from := effective(s, dflt, "mode")
	if mode == "" {
		// haproxy's own default when no defaults block says otherwise.
		mode = "tcp"
	}

	var (
		cert   string
		key    string
		minVer string
		hasTLS bool
	)
	for _, l := range linesWith(s, "bind") {
		where := fmt.Sprintf("%s:%d", files[s.file].path, l.number)
		specs, params, dropped, err := parseBind(l.args, r.scope.Budget().MaxGlobMatches)
		if err != nil {
			r.note("%s: bind %q: %v", where, strings.Join(l.args, " "), err)
			continue
		}
		if dropped > 0 {
			r.budget()
			r.note("%s: bind port range cut at %d ports (our budget), %d port(s) not published",
				where, r.scope.Budget().MaxGlobMatches, dropped)
		}
		raw := strings.Join(l.args, " ")
		for _, sp := range specs {
			vh.Listen = append(vh.Listen, vhosts.Listen{
				Address: deref(sp.address),
				Port:    portOrNil(sp.port),
				Proto:   sp.proto,
				TLS:     params.ssl || params.crt != "",
				Socket:  sp.socket,
				Name:    params.name,
				Raw:     raw,
			})
		}
		if params.ssl || params.crt != "" {
			hasTLS = true
		}
		if cert == "" {
			cert = params.crt
		}
		if key == "" {
			key = params.key
		}
		if minVer == "" {
			minVer = params.minVer
		}
	}

	rules := &ruleSet{seen: map[string]bool{}}
	if from != nil {
		rules.add("defaults", optional(from.name), "mode "+mode)
	}

	// ACL defintions, inherited and own. The map is what a `use_backend ... if
	// <name>` is resolved against; a name defined twice is the OR haproxy
	// reads, so both definitions are kept.
	acls := map[string][]line{}
	if dflt != nil {
		for _, l := range linesWith(dflt, "acl") {
			if len(l.args) == 0 {
				continue
			}
			name := l.args[0]
			acls[name] = append(acls[name], l)
			rules.add("acl", &name, redact(l.text))
		}
		// Directives that decide traffic are in force for this section too.
		// Publishing them with the section they came from is the difference
		// between "inherited" and "declared here" (§6.22).
		for _, kw := range inheritedRules {
			for _, l := range linesWith(dflt, kw) {
				rules.add("defaults", optional(dflt.name), redact(l.text))
			}
		}
	}
	for _, l := range linesWith(s, "acl") {
		if len(l.args) == 0 {
			continue
		}
		name := l.args[0]
		acls[name] = append(acls[name], l)
		rules.add("acl", &name, redact(l.text))
	}
	for _, kw := range ownRules {
		for _, l := range linesWith(s, kw) {
			rules.add(kw, nil, redact(l.text))
		}
	}
	var names []vhosts.Name
	sni := false
	for _, l := range linesWith(s, "use_backend") {
		ub, ok := parseUseBackend(l)
		if !ok {
			continue
		}
		vh.Backends = append(vh.Backends, vhosts.Backend{
			Target:     ub.backend,
			TargetKind: vhosts.TargetUpstream,
			Conditions: conditionText(ub),
			Verbatim:   redact(l.text),
		})
		// `unless` and a compound condition are not a set of names: the
		// backend answers for rows this parser cannot enumerate.
		if ub.unless || len(ub.conditions) != 1 {
			continue
		}
		hm, ok := lookupHost(ub.conditions[0], acls)
		if !ok {
			continue
		}
		names = append(names, hm.names...)
		sni = sni || hm.sni
	}
	for _, l := range linesWith(s, "default_backend") {
		if len(l.args) == 0 {
			continue
		}
		vh.Backends = append(vh.Backends, vhosts.Backend{
			Target:     l.args[0],
			TargetKind: vhosts.TargetUpstream,
			Conditions: []string{},
			Verbatim:   redact(l.text),
		})
	}
	if s.kind == "listen" {
		for _, l := range linesWith(s, "server") {
			if len(l.args) < 2 {
				r.note("%s:%d: server line has no address", files[s.file].path, l.number)
				continue
			}
			vh.Backends = append(vh.Backends, vhosts.Backend{
				Target:     l.args[1],
				TargetKind: targetKind(l.args[1]),
				Conditions: []string{},
				Verbatim:   redact(l.text),
			})
		}
		for _, l := range linesWith(s, "server-template") {
			if len(l.args) < 3 {
				continue
			}
			vh.Backends = append(vh.Backends, vhosts.Backend{
				Target:     l.args[2],
				TargetKind: vhosts.TargetTemplate,
				Conditions: []string{},
				Verbatim:   redact(l.text),
			})
		}
	}

	vh.Names = dedupeNames(names)
	vhosts.SortNames(vh.Names)

	if hasTLS || sni {
		tls := &vhosts.TLS{}
		if hasTLS {
			tls.Mode = vhosts.TLSModeTermination
		} else {
			// SNI matchers without a terminating bind: the certificate is
			// not on this host (§6.22).
			tls.Mode = vhosts.TLSModePassthrough
		}
		if cert != "" {
			c := cert
			tls.Certificate = &c
		}
		if hasTLS && key != "" {
			// Only a separately declared key can be measured: a combined PEM
			// holds the key in a file we must not read (see the package doc).
			if present, known := r.statPath(key); known {
				tls.KeyPresent = &present
			}
		}
		if hasTLS {
			// A minimum version configures how *this* endpoint hands out
			// certificates; a passthrough entry does not terminate any
			// handshake, so publishing it there would describe a socket this
			// declaration does not serve.
			if minVer == "" {
				minVer = deref(globalMinVer)
			}
			if minVer != "" {
				v := minVer
				tls.MinVersion = &v
			}
		}
		vh.TLS = tls
	}

	switch {
	case mode == "http":
		vh.Layer = vhosts.LayerHTTP
	case anyUDP(vh.Listen):
		vh.Layer = vhosts.LayerUDP
	default:
		vh.Layer = vhosts.LayerTCP
	}

	sortListens(vh.Listen)
	sortBackends(vh.Backends)
	sortRules(rules.rules)
	// rules is one of the four arrays that must always be `[]`: a reader that
	// sees null cannot tell "no rule in this section" from "nothing parsed".
	if rules.rules == nil {
		rules.rules = []vhosts.Rule{}
	}
	vh.Rules = rules.rules
	return vh
}

// markDefaults sets listen[].default on the first declaration that claims a
// socket: haproxy's `use_backend` conditions decide per request, but "which
// frontend owns the port" is the first one bound, and the field is a fact about
// declaration order, not a routing judgment.
func markDefaults(declarations []vhosts.VirtualHost) {
	seen := map[string]bool{}
	for i := range declarations {
		for j := range declarations[i].Listen {
			l := &declarations[i].Listen[j]
			key := listenKey(*l)
			if !seen[key] {
				seen[key] = true
				l.Default = true
			}
		}
	}
}

func listenKey(l vhosts.Listen) string {
	return l.Address + "|" + portString(l.Port) + "|" + l.Proto + "|" + deref(l.Socket)
}

// inheritedRules are the directives a defaults block can impose on every entry
// point below it and that decide what traffic does. Timeouts and logging are
// deliberately absent: they do not decide a route and are not what this
// collector publishes.
var inheritedRules = []string{
	"http-request", "http-response", "http-after-response",
	"tcp-request", "tcp-response", "redirect",
}

// ownRules are the section-level directives published verbatim in rules[].
// ACLs are absent on purpose: they are added once each, under their name, by
// the section above — one line, one home (§6.22).
var ownRules = []string{"http-request", "http-response", "http-after-response",
	"tcp-request", "tcp-response", "redirect"}

// ruleSet accumulates rules without publishing one line twice: a defaults ACL
// repeated in the section is one rule with one home.
type ruleSet struct {
	rules []vhosts.Rule
	seen  map[string]bool
}

func (rs *ruleSet) add(kind string, name *string, verbatim string) {
	key := kind + "\x00" + deref(name) + "\x00" + verbatim
	if rs.seen[key] {
		return
	}
	rs.seen[key] = true
	rs.rules = append(rs.rules, vhosts.Rule{Kind: kind, Name: name, Verbatim: verbatim})
}

// globalMinVersion reads global's `ssl-default-bind-options ssl-min-ver X`,
// the one place a minimum TLS version is configured for every bind at once.
func globalMinVersion(sections []section) *string {
	for i := range sections {
		if sections[i].kind != "global" {
			continue
		}
		for _, l := range sections[i].lines {
			if l.keyword != "ssl-default-bind-options" {
				continue
			}
			for j := 0; j+1 < len(l.args); j++ {
				if l.args[j] == "ssl-min-ver" {
					v := l.args[j+1]
					return &v
				}
			}
		}
	}
	return nil
}

// lookupHost resolves a use_backend condition to a host matcher: an inline
// braced expression, or the name of an ACL whose every definition is a host
// matcher. Anything else is not enumerable and stays in rules[].
func lookupHost(expr string, acls map[string][]line) (hostMatch, bool) {
	if strings.HasPrefix(expr, "{") && strings.HasSuffix(expr, "}") {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "{"), "}"))
		return hostMatcher(strings.Fields(inner))
	}
	if strings.HasPrefix(expr, "!") {
		return hostMatch{}, false
	}
	defs, ok := acls[expr]
	if !ok {
		return hostMatch{}, false
	}
	var out hostMatch
	for _, d := range defs {
		hm, ok := hostMatcher(d.args[1:])
		if !ok {
			return hostMatch{}, false
		}
		out.names = append(out.names, hm.names...)
		out.sni = out.sni || hm.sni
	}
	if len(out.names) == 0 {
		return hostMatch{}, false
	}
	return out, true
}

func conditionText(ub useBackend) []string {
	if len(ub.conditions) == 0 {
		return []string{}
	}
	if ub.unless {
		return []string{"unless " + strings.Join(ub.conditions, " ")}
	}
	return ub.conditions
}

func dedupeNames(in []vhosts.Name) []vhosts.Name {
	seen := map[string]bool{}
	out := make([]vhosts.Name, 0, len(in))
	for _, n := range in {
		key := n.Value + "\x00" + n.Kind
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, n)
	}
	return out
}

// targetKind classifies a server address without resolving it (§6.22): an IP
// literal or a path is static, anything else is a hostname, published as
// written.
func targetKind(addr string) string {
	if strings.HasPrefix(addr, "/") {
		return vhosts.TargetStatic
	}
	host := addr
	switch {
	case strings.HasPrefix(addr, "["):
		if end := strings.IndexByte(addr, ']'); end > 0 {
			host = addr[1:end]
		}
	case strings.Contains(addr, ":"):
		host = addr[:strings.LastIndexByte(addr, ':')]
	}
	if net.ParseIP(host) != nil {
		return vhosts.TargetStatic
	}
	return vhosts.TargetHostname
}

func anyUDP(listens []vhosts.Listen) bool {
	for _, l := range listens {
		if l.Proto == "udp" {
			return true
		}
	}
	return false
}

func sortListens(listens []vhosts.Listen) {
	sort.SliceStable(listens, func(i, j int) bool {
		a, b := listens[i], listens[j]
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if pa, pb := portNumber(a.Port), portNumber(b.Port); pa != pb {
			return pa < pb
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return deref(a.Socket) < deref(b.Socket)
	})
}

func sortBackends(backends []vhosts.Backend) {
	sort.SliceStable(backends, func(i, j int) bool {
		if backends[i].Target != backends[j].Target {
			return backends[i].Target < backends[j].Target
		}
		return backends[i].Verbatim < backends[j].Verbatim
	})
}

func sortRules(rules []vhosts.Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Kind != rules[j].Kind {
			return rules[i].Kind < rules[j].Kind
		}
		return rules[i].Verbatim < rules[j].Verbatim
	})
}

// outcomeOf maps a filesystem error onto the §6.13 vocabulary. A denial is not
// an absence, and an absence is not a failure.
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

// statPath reports whether a configured secret path exists, and whether the
// answer is knowable at all. A relative path cannot be resolved against a
// daemon's working directory we do not know; a denied Stat is not "absent".
func (r *reading) statPath(p string) (present, known bool) {
	if !path.IsAbs(p) {
		return false, false
	}
	if _, err := r.scope.Root().Stat(p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, true
		}
		return false, false
	}
	return true, true
}

// userinfo redacts a credential embedded in a URL. Its presence is a fact
// (`credentials: true` elsewhere); its value must never reach the audit.
var userinfo = regexp.MustCompile(`://[^/@\s]+@`)

// authHeader redacts an inline Authorization value. `rules[]` is verbatim by
// design, but the audit file is archived and transmitted (§3) and a byte is
// never a fact (§6.15): the fact that such a header is set is published, the
// credential it carries is not.
var (
	authHeaderQuoted = regexp.MustCompile(`(?i)(authorization\s+")([^"]+)(")`)
	authHeaderBare   = regexp.MustCompile(`(?i)(authorization\s+)([^\s"]+)`)
)

func redact(s string) string {
	s = userinfo.ReplaceAllString(s, "://redacted@")
	s = authHeaderQuoted.ReplaceAllString(s, "${1}redacted${3}")
	return authHeaderBare.ReplaceAllString(s, "${1}redacted")
}

// portOrNil maps haproxy's "no port" (a unix, abns@ or fd@ bind) onto the
// model's null: 0 is not a port, and publishing it would be a wrong positive.
func portOrNil(port int) *int {
	if port <= 0 {
		return nil
	}
	return &port
}

// portNumber orders ports numerically, with a null ("no port": unix, abns@,
// fd@) before every real one. Comparing the rendered strings would put 443
// before 80.
func portNumber(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// portString renders an optional port for a sort key, nulls first.
func portString(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
