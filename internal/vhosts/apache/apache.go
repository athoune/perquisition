// Package apache reads Apache httpd's configuration into the vhosts model
// (SPECS.md §6.22).
//
// It reads declarations only: apache2.conf or httpd.conf, the files their
// Include directives reach, ports.conf, and the disabled sites-available tree
// the Debian packaging keeps. No exec, no socket, no runtime state — `apachectl
// -S` re-parses the files rather than reporting what the master loaded, and it
// does not exist inside a mounted image. A file-only parser answers completely
// in --root, without root, and a vhost that declares a port nothing listens on
// is published as the gap it is (the join with network §6.9 is Phase 2's).
//
// Three decisions carry the weight:
//
//   - <VirtualHost> is the entry point and the directive is the fact. A
//     directive that decides traffic (ProxyPass, Redirect, Require, RewriteRule)
//     is published verbatim in backends[] or rules[] and never evaluated; a
//     directive this parser does not know is ignored rather than guessed at.
//   - enabled is true for a declaration reached through the main configuration
//     and false for one read out of sites-available. Nothing here is null:
//     apache's activation path is always a file this collector may read, which
//     is the difference from haproxy's `-f` in ExecStart.
//   - a file that was read and not understood is published `unparsable`, not
//     `read`, and the nodes that did parse are still published: one stray
//     </IfModule> must not throw away a working server's configuration.
//
// What is deliberately not claimed: the effective vhost for a request (apache's
// rule is "first vhost of a port", published as listen[].default, not as a
// winner), whether an <IfModule> condition holds (published verbatim in
// `condition`, never folded into `enabled`), and which certificate is served.
package apache

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/vhosts"
)

func init() { vhosts.Register(parser{}) }

type parser struct{}

// Engine is the stable id: the results sub-key, and the first half of the
// `<engine>:<instance>` foreign key.
func (parser) Engine() string { return vhosts.EngineApache }

// Discover walks the configured ladder — the two packagings' main files and the
// disabled tree — and reads no content. Parse does, through the scope, so every
// read is bounded and recorded once (§6.22).
func (p parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	var main []string
	for _, candidate := range env.Cfg.Apache.Main {
		if _, err := env.Root.Stat(candidate); err != nil {
			out := outcomeOf(err)
			env.Record(candidate, out, "")
			if out != vhosts.OutcomeAbsent {
				// Present but refused: this packaging is the one, and we
				// cannot see it.
				main = append(main, candidate)
			}
			continue
		}
		main = append(main, candidate)
	}

	// The disabled tree is part of the ladder: a declaration `a2dissite` turned
	// off is published with enabled: false, and a tree nobody listed would read
	// as a path that does not exist.
	disabled := env.Cfg.Apache.Disabled
	present := false
	for _, dir := range disabled {
		if env.Root.Exists(dir) {
			present = true
		}
	}
	if len(main) == 0 && !present {
		return nil
	}

	root := path.Dir(env.Cfg.Apache.Main[0])
	if len(main) > 0 {
		root = path.Dir(main[0])
	}
	return []*vhosts.Instance{{
		Engine:   vhosts.EngineApache,
		Name:     "system",
		RootDir:  root,
		Main:     main,
		Disabled: disabled,
	}}
}

// Parse reads what this host declares with httpd: the main configuration, the
// files its Include directives reach, ports.conf, and the disabled tree.
func (p parser) Parse(scope *vhosts.Scope, inst *vhosts.Instance) error {
	st := &parse{
		scope:    scope,
		inst:     inst,
		cfg:      scope.Cfg(),
		seen:     vhosts.NewTracker(),
		enabled:  map[string]bool{},
		disabled: map[string]bool{},
		ports:    map[int]bool{},
		portsTLS: map[int]bool{},
		sockets:  map[string]bool{},
	}
	st.run()
	return nil
}

// parse is the working state of one Parse call: the include bookkeeping, the
// Listen directives, and the declarations in the order they were written.
type parse struct {
	scope *vhosts.Scope
	inst  *vhosts.Instance
	cfg   config.Vhosts

	// seen is every file already expanded, by canonical path: an include cycle
	// and a diamond include are the same answer, and expanding either twice
	// would publish one vhost twice.
	seen *vhosts.Tracker
	// enabled and disabled are the same keys, for the one dedup §6.22 requires:
	// sites-enabled/app and sites-available/app are one declaration, and the
	// enabled row wins.
	enabled  map[string]bool
	disabled map[string]bool

	ports    map[int]bool
	portsTLS map[int]bool
	sockets  map[string]bool

	// mainPath is the configuration file that answered, in-root as written.
	// Findings that belong to the instance rather than to one declaration are
	// attached to its row.
	mainPath   string
	layout     string
	serverRoot string

	hosts []*builder
}

func (p *parse) run() {
	var main *file
	if len(p.inst.Main) > 0 {
		main, _ = p.consult(p.inst.Main[0])
	}
	if main != nil {
		p.mainPath = main.path
		p.layout, p.serverRoot = layoutOf(main.path)
		nodes, err := parseConfig(main.lines)
		if err != nil {
			p.downgrade(main.path, "unparsable: "+err.Error())
		}
		p.seen.First(p.canonical(main.path))
		p.walk(nodes, scope{file: main, enabled: true})
	} else {
		// No loaded configuration, but the disabled tree is still part of the
		// ladder: a declaration somebody wrote and `a2dissite` turned off is
		// published with enabled: false, and a tree we never listed would read
		// as a path that does not exist.
		p.layout = "unknown"
		if dirs := p.inst.Disabled; len(dirs) > 0 {
			// The best available stand-in for a ServerRoot the config never
			// stated: the packaging's own parent directory, taken from the
			// ladder rather than invented here.
			p.serverRoot = path.Dir(dirs[0])
		}
	}

	p.walkDisabled()

	if len(p.inst.ConfigPaths) == 0 && len(p.hosts) == 0 {
		// Nothing was read and nothing was declared: sources[] carries the
		// absence, and a server row with zero vhosts would claim a
		// configuration root this parser never opened.
		return
	}
	p.finish()
}

// file is one parsed configuration file.
type file struct {
	// path is the in-root path as written, which is what sources[] and
	// origin.path publish.
	path string
	// lines is the content, index i being line i+1.
	lines []string
}

// scope is what a subtree is read under: the file it comes from, the include
// depth, the conditional sections around it, the Location scope a proxy answers
// for, the vhost being filled in, and whether it is in force.
type scope struct {
	file    *file
	depth   int
	cond    []string
	loc     []string
	cur     *builder
	enabled bool
}

func (p *parse) walk(nodes []*node, sc scope) {
	for _, n := range nodes {
		switch {
		case sc.cur != nil:
			p.directive(n, sc)
		case n.Name == "virtualhost":
			b := p.newBuilder(n, sc)
			child := sc
			child.cur = b
			p.walk(n.Children, child)
			p.hosts = append(p.hosts, b)
		case n.Name == "include" || n.Name == "includeoptional":
			p.include(n, sc)
		case n.Name == "serverroot":
			p.serverRootFrom(n)
		case n.Name == "listen":
			p.listen(n.Args)
		case isConditional(n.Name):
			child := sc
			child.cond = appendCond(sc.cond, n)
			p.walk(n.Children, child)
		default:
			// A top-level section that cannot declare an entry point
			// (<Directory>, <If> aside) is access policy for the default
			// server. Its directives are not a vhost's, and ignoring them is
			// cheaper than inventing a shape.
		}
	}
}

// directive handles one node inside a <VirtualHost>.
func (p *parse) directive(n *node, sc scope) {
	b := sc.cur
	if n.Section {
		switch n.Name {
		case "virtualhost":
			// Nested virtual hosts are not an apache thing; ignoring is safer
			// than inventing a shape for them.
			return
		case "location", "locationmatch":
			child := sc
			child.loc = appendMatcher(sc.loc, n)
			p.addRule(b, "other", n)
			p.walk(n.Children, child)
			return
		}
		p.addRule(b, "other", n)
		child := sc
		if isConditional(n.Name) {
			child.cond = appendCond(sc.cond, n)
		}
		p.walk(n.Children, child)
		return
	}

	switch n.Name {
	case "include", "includeoptional":
		p.include(n, sc)
	case "servername":
		if len(n.Args) > 0 {
			b.names = append(b.names, nameOf(n.Args[0]))
		}
	case "serveralias":
		for _, a := range n.Args {
			b.names = append(b.names, nameOf(a))
		}
	case "documentroot":
		if len(n.Args) > 0 {
			b.root = vhosts.Str(n.Args[0])
		}
	case "sslengine", "sslcertificatefile", "sslcertificatechainfile",
		"sslcertificatekeyfile", "sslprotocol", "mdomain":
		p.applyTLS(b, n)
	case "proxypass":
		p.addProxyPass(b, n, sc)
	case "proxypassmatch":
		p.addProxyPassMatch(b, n, sc)
	default:
		if kind, ok := ruleKinds[n.Name]; ok {
			p.addRule(b, kind, n)
		}
	}
}

// include follows Include and IncludeOptional, bounded three ways: the reader's
// file budget, our include depth, and the canonical-path tracker.
func (p *parse) include(n *node, sc scope) {
	depth := p.scope.Budget().MaxIncludeDepth
	for _, arg := range n.Args {
		if strings.Contains(arg, "${") {
			// §6.22: an include built from a Define is unparsable and is never
			// expanded. Expanding it would publish a path the host's
			// environment holds, which is the guess §1.3 forbids.
			p.scope.Record(arg, vhosts.OutcomeUnparsable,
				"include built from ${...}: never expanded (SPECS.md §6.22)")
			continue
		}
		pattern := p.resolve(arg)
		matches, out := p.expand(pattern)
		if out != vhosts.OutcomeRead {
			continue
		}
		if len(matches) == 0 {
			if n.Name == "include" {
				// A required Include that matches nothing stops apache from
				// starting. It is a fact of the configuration, not of the host.
				p.detail(path.Dir(pattern), fmt.Sprintf("%s matched nothing", n.Raw))
			}
			continue
		}
		for _, m := range matches {
			if sc.depth >= depth {
				p.scope.Record(m, vhosts.OutcomeNotAttempted,
					fmt.Sprintf("past our include depth (%d, our limit)", depth))
				continue
			}
			f, out := p.consult(m)
			if out != vhosts.OutcomeRead {
				continue
			}
			canon := p.canonical(m)
			if !p.seen.First(canon) {
				// Already expanded: an include cycle, or the same file reached
				// through two paths (sites-enabled and sites-available).
				continue
			}
			if sc.enabled {
				p.enabled[canon] = true
			}
			nodes, err := parseConfig(f.lines)
			if err != nil {
				p.downgrade(m, "unparsable: "+err.Error())
			}
			child := sc
			child.file = f
			child.depth = sc.depth + 1
			p.walk(nodes, child)
		}
	}
}

// walkDisabled reads the packaging's disabled tree. It is read on purpose:
// `a2dissite` leaves a complete <VirtualHost> behind, and publishing only what
// is included would publish the absence of a declaration somebody wrote.
func (p *parse) walkDisabled() {
	for _, dir := range p.inst.Disabled {
		entries, err := p.scope.ReadDir(dir)
		if err != nil {
			p.scope.Record(dir, outcomeOf(err), "")
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			full := path.Join(dir, e.Name())
			canon := p.canonical(full)
			if p.enabled[canon] || p.disabled[canon] {
				// One declaration, two paths: the enabled row wins and this
				// file is not even read (SPECS.md §6.22).
				continue
			}
			f, out := p.consult(full)
			if out != vhosts.OutcomeRead {
				continue
			}
			p.disabled[canon] = true
			nodes, err := parseConfig(f.lines)
			if err != nil {
				p.downgrade(full, "unparsable: "+err.Error())
			}
			p.walk(nodes, scope{file: f, enabled: false})
		}
	}
}

// newBuilder parses a <VirtualHost> header: one listen entry per address it
// names, which is how a vhost that answers on both IPv4 and IPv6 is published
// as one declaration with two listeners.
func (p *parse) newBuilder(n *node, sc scope) *builder {
	b := &builder{file: sc.file, line: n.Line, cond: append([]string(nil), sc.cond...), enabled: sc.enabled}
	for _, arg := range n.Args {
		b.listens = append(b.listens, listenOf(arg))
	}
	return b
}

// listen records a Listen directive: the port set is what a vhost's declared
// port is checked against, and a listener that names `https` is where TLS is
// declared for that port.
func (p *parse) listen(args []string) {
	if len(args) == 0 {
		return
	}
	l := listenOf(args[0])
	if l.Socket != nil {
		p.sockets[*l.Socket] = true
		return
	}
	if l.Port == nil {
		return
	}
	p.ports[*l.Port] = true
	if len(args) > 1 && strings.EqualFold(args[1], "https") {
		p.portsTLS[*l.Port] = true
	}
}

func (p *parse) applyTLS(b *builder, n *node) {
	ensure := func() {
		if b.tls == nil {
			b.tls = &vhosts.TLS{Mode: vhosts.TLSModeTermination}
		}
	}
	switch n.Name {
	case "sslengine":
		if len(n.Args) > 0 && strings.EqualFold(n.Args[0], "off") {
			b.tls = nil
			return
		}
		ensure()
	case "sslcertificatefile", "sslcertificatechainfile":
		if len(n.Args) > 0 {
			ensure()
			// A path is a fact; the file is never read (§6.22 secrets rule).
			b.tls.Certificate = vhosts.Str(n.Args[0])
		}
	case "sslcertificatekeyfile":
		if len(n.Args) > 0 {
			ensure()
			// A Stat, never a read: the key's presence is the fact.
			b.tls.KeyPresent = vhosts.Bool(p.scope.Root().Exists(p.resolve(n.Args[0])))
		}
	case "sslprotocol":
		ensure()
		b.tls.MinVersion = minTLSVersion(n.Args)
	case "mdomain":
		// mod_md renews the certificate itself, so the declared renewal path is
		// the engine's, not an operator's cron job.
		ensure()
		b.tls.ManagedBy = vhosts.Str(managedACME)
	}
}

// addProxyPass publishes one backend.
//
// Apache spells it two ways and they take a different number of arguments: at
// the vhost level `ProxyPass /api http://host/api` names its path, and inside a
// <Location> `ProxyPass http://host/api` inherits the scope. The target is where
// traffic goes; a credential in it is never published, only its presence.
func (p *parse) addProxyPass(b *builder, n *node, sc scope) {
	var (
		target string
		conds  []string
	)
	switch {
	case len(n.Args) >= 2:
		target = n.Args[1]
		conds = append([]string(nil), sc.loc...)
		if len(conds) == 0 {
			conds = []string{"path " + n.Args[0]}
		}
	case len(n.Args) == 1 && len(sc.loc) > 0:
		target = n.Args[0]
		conds = append([]string(nil), sc.loc...)
	default:
		return
	}
	b.backends = append(b.backends, backendOf(target, conds, n.Raw))
}

// addProxyPassMatch publishes one regex-routed backend. The regex is a matcher
// and lives in the backend's conditions, never in rules[] as well.
func (p *parse) addProxyPassMatch(b *builder, n *node, sc scope) {
	if len(n.Args) < 2 {
		return
	}
	conds := append([]string(nil), sc.loc...)
	conds = append(conds, "match "+n.Args[0])
	b.backends = append(b.backends, backendOf(n.Args[1], conds, n.Raw))
}

func (p *parse) addRule(b *builder, kind string, n *node) {
	b.rules = append(b.rules, vhosts.Rule{Kind: kind, Verbatim: n.Raw})
}

// finish derives the facts that need the whole instance — order and default per
// listen group, the Listen cross-check — and hands the instance to the model.
func (p *parse) finish() {
	order := map[string]int{}
	seenGroup := map[string]bool{}

	for _, b := range p.hosts {
		if b.tls == nil {
			for _, l := range b.listens {
				if l.Port != nil && p.portsTLS[*l.Port] {
					b.tls = &vhosts.TLS{Mode: vhosts.TLSModeTermination}
					break
				}
			}
		}

		// order is the declaration index within its listen group, in
		// publication order: the enabled declarations in parse order, then the
		// disabled ones in path order. A disabled declaration is not in the
		// engine's load order, so it never carries a default.
		if len(b.listens) > 0 {
			key := listenGroup(b.listens[0])
			b.order = order[key]
			order[key]++
		}

		for i := range b.listens {
			b.listens[i].TLS = b.tls != nil
			if !b.enabled {
				continue
			}
			gk := listenGroup(b.listens[i])
			if !seenGroup[gk] {
				// Apache's rule: the first VirtualHost of a port is the
				// default. A fact, not a routing verdict.
				seenGroup[gk] = true
				b.listens[i].Default = true
			}
		}
	}

	p.listenNotes()
	if p.layout == "unknown" {
		p.detail(p.mainPath, fmt.Sprintf(
			"packaging not identified: relative include paths were resolved against %s, the directory of the main configuration, "+
				"because the compiled ServerRoot of an upstream build is not a file this collector reads", p.serverRoot))
	}

	p.inst.Layout = p.layout
	p.inst.Declarations = p.hostRows()
}

func (p *parse) hostRows() []vhosts.VirtualHost {
	out := make([]vhosts.VirtualHost, 0, len(p.hosts))
	for _, b := range p.hosts {
		origin := vhosts.Origin{Path: vhosts.RelativePath(b.file.path), Line: b.line}
		if canon := p.canonical(b.file.path); canon != b.file.path {
			origin.Realpath = vhosts.RelativePath(canon)
		}
		out = append(out, vhosts.VirtualHost{
			Kind:      "virtualhost",
			Layer:     vhosts.LayerHTTP,
			Names:     b.names,
			Listen:    b.listens,
			TLS:       b.tls,
			Backends:  b.backends,
			Root:      b.root,
			Rules:     b.rules,
			Order:     b.order,
			Enabled:   vhosts.Bool(b.enabled),
			Condition: joinConditions(b.cond),
			Origin:    origin,
		})
	}
	return out
}

// listenNotes publishes the gaps §6.22 asks for as the detail of the file that
// declares them. The Result carries no notes array, and a detail is the right
// home anyway: it is attached to the artefact a reader then opens, and Phase 2
// can select it without parsing a sentence out of the status.
func (p *parse) listenNotes() {
	if len(p.hosts) == 0 {
		return
	}
	if len(p.ports) == 0 && len(p.sockets) == 0 {
		p.detail(p.hosts[0].file.path, "no Listen directive was read for this instance: every declared port is unverified")
	}
	warned := map[int]bool{}
	for _, b := range p.hosts {
		for _, l := range b.listens {
			if l.Port == nil || p.ports[*l.Port] || warned[*l.Port] {
				continue
			}
			warned[*l.Port] = true
			p.detail(b.file.path, fmt.Sprintf(
				"declares port %d, which no Listen directive read for this instance covers", *l.Port))
		}
	}
}

// ---- sources -------------------------------------------------------------

// consult reads one file and records its row. A file cut by our own byte budget
// is never handed to the parser: a fragment cut by our budget is not a line
// (AGENTS.md rule 8). The reader returns the data on a truncated read because
// some engines can use a prefix; apache cannot, so the outcome becomes
// unparsable here and the number is named.
func (p *parse) consult(pth string) (*file, string) {
	// A file larger than our byte budget is refused before it is read: half a
	// <VirtualHost> is a declaration nobody wrote, and the outcome says why it
	// is missing (AGENTS.md rule 8).
	if fi, err := p.scope.Root().Stat(pth); err == nil && fi.Size() >= p.scope.Budget().MaxConfigBytes {
		p.scope.Rerecord(pth, vhosts.OutcomeUnparsable, fmt.Sprintf(
			"larger than the %d-byte read budget (our budget)", p.scope.Budget().MaxConfigBytes))
		return nil, vhosts.OutcomeUnparsable
	}
	data, err := p.scope.ReadFile(pth)
	if err != nil {
		return nil, outcomeOf(err)
	}
	return &file{path: pth, lines: splitLines(data)}, vhosts.OutcomeRead
}

// expand resolves one include argument through the scope's glob, which bounds
// the match count and flags the instance when it cuts.
func (p *parse) expand(pattern string) ([]string, string) {
	matches, err := p.scope.Glob(pattern)
	if err != nil && len(matches) == 0 {
		return nil, outcomeOf(err)
	}
	return matches, vhosts.OutcomeRead
}

// downgrade rewrites the row of a file that was read and could not be
// understood. Both are true — we saw the bytes, we did not parse them — and the
// outcome a reader needs is the second one (§6.22 makes it a partial result).
func (p *parse) downgrade(pth string, detail string) {
	p.scope.Rerecord(pth, vhosts.OutcomeUnparsable, detail)
}

// detail attaches a finding to the row of the file it is about, without
// changing its outcome and without inventing a path nobody consulted.
func (p *parse) detail(pth string, msg string) {
	p.scope.Annotate(pth, msg)
}

// outcomeOf maps a read error onto §6.13's closed vocabulary.
func outcomeOf(err error) string {
	switch {
	case err == vhosts.ErrBudget:
		return vhosts.OutcomeNotAttempted
	case errors.Is(err, fs.ErrNotExist):
		return vhosts.OutcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return vhosts.OutcomeDenied
	}
	return vhosts.OutcomeFailed
}

// ---- helpers -------------------------------------------------------------

// builder is one <VirtualHost> being filled in.
type builder struct {
	file    *file
	line    int
	cond    []string
	enabled bool

	names    []vhosts.Name
	listens  []vhosts.Listen
	backends []vhosts.Backend
	rules    []vhosts.Rule
	tls      *vhosts.TLS
	root     *string
	order    int
}

// managedACME is the value of tls.managed_by when the file says the engine
// renews the certificate itself (mod_md's MDomain).
const managedACME = "acme"

// ruleKinds maps the directives worth publishing onto the model's closed rule
// vocabulary (acl|rewrite|return|middleware|redirect|other). An apache access
// predicate is this model's acl case; a rewrite and a redirect are themselves;
// everything else is `other`, and its verbatim line says what it is. The
// whitelist is deliberate: apache has ~200 directives and publishing all of them
// would bury the dozen that decide where traffic goes.
var ruleKinds = map[string]string{
	"redirect":            "redirect",
	"redirectmatch":       "redirect",
	"redirectpermanent":   "redirect",
	"redirecttemp":        "redirect",
	"rewritecond":         "rewrite",
	"rewriterule":         "rewrite",
	"require":             "acl",
	"authtype":            "acl",
	"authname":            "acl",
	"authuserfile":        "acl",
	"authbasicprovider":   "acl",
	"satisfy":             "acl",
	"order":               "acl",
	"allow":               "acl",
	"deny":                "acl",
	"alias":               "other",
	"header":              "other",
	"requestheader":       "other",
	"setenv":              "other",
	"setenvif":            "other",
	"proxypassreverse":    "other",
	"proxypreservehost":   "other",
	"sslciphersuite":      "other",
	"sslhonorcipherorder": "other",
	"sslprotocol":         "other",
}

// isConditional reports whether a section makes its content conditional. The
// state of the condition is never evaluated (§6.22).
func isConditional(name string) bool {
	switch name {
	case "ifmodule", "ifdefine", "ifversion", "if":
		return true
	}
	return false
}

// appendCond adds a conditional section to the chain. Nested conditions are
// joined with " > " so the reader keeps the nesting order without this model
// inventing a boolean expression.
func appendCond(cond []string, n *node) []string {
	out := append([]string(nil), cond...)
	out = append(out, strings.TrimSuffix(strings.TrimPrefix(n.Raw, "<"), ">"))
	return out
}

// appendMatcher records the Location scope a ProxyPass answers for, in the
// spelling SPECS.md §6.22 uses: "location /app".
func appendMatcher(loc []string, n *node) []string {
	out := append([]string(nil), loc...)
	arg := ""
	if len(n.Args) > 0 {
		arg = n.Args[0]
	}
	return append(out, n.Name+" "+arg)
}

func joinConditions(cond []string) *string {
	if len(cond) == 0 {
		return nil
	}
	return vhosts.Str(strings.Join(cond, " > "))
}

// nameOf is the matcher classification, once, from the spelling alone. Apache
// accepts `*` and `*.example.com` in ServerAlias; it has no regex and no
// nginx-style discard name, so neither can be produced here.
func nameOf(value string) vhosts.Name {
	v := strings.TrimSpace(value)
	kind := vhosts.NameExact
	switch {
	case v == "", v == "*", v == "*.":
		kind = vhosts.NameAny
	case strings.HasPrefix(v, "*."):
		kind = vhosts.NameWildcardStart
	case strings.HasSuffix(v, ".*"):
		kind = vhosts.NameWildcardEnd
	case strings.Contains(v, "*"):
		// A wildcard in the middle is none of the three above, and the model's
		// `mask` is its word for a name whose wildcard is not in a label edge.
		kind = vhosts.NameMask
	}
	return vhosts.Name{Value: v, Kind: kind}
}

// listenOf turns one address token into a Listen row. `*:443`, `[::]:80`,
// `_default_:443`, a bare port, a socket path and a bare address are all shapes
// apache accepts; a token this parser cannot read as an address keeps its text
// with a null port rather than a zero (AGENTS.md rule 7).
func listenOf(tok string) vhosts.Listen {
	l := vhosts.Listen{Address: tok, Proto: "tcp", Raw: tok}
	switch {
	case strings.HasPrefix(tok, "unix:"):
		l.Address = ""
		l.Socket = vhosts.Str(tok)
		return l
	case strings.HasPrefix(tok, "/"):
		l.Address = ""
		l.Socket = vhosts.Str("unix:" + tok)
		return l
	}
	if p := parsePort(tok); p != nil {
		l.Address = "*"
		l.Port = p
		return l
	}
	host, port, err := net.SplitHostPort(tok)
	if err != nil {
		return l
	}
	switch host {
	case "_default_", "0.0.0.0", "::", "[::]", "", "*":
		l.Address = "*"
	default:
		l.Address = host
	}
	l.Port = parsePort(port)
	return l
}

// parsePort is the one place a port string becomes a number: null for anything
// that is not a port, because 0 would read as one.
func parsePort(s string) *int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil
		}
		n = n*10 + int(s[i]-'0')
		if n > 65535 {
			return nil
		}
	}
	if s == "" || n == 0 {
		return nil
	}
	return vhosts.Int(n)
}

func listenGroup(l vhosts.Listen) string {
	port := "none"
	if l.Port != nil {
		port = fmt.Sprintf("%d", *l.Port)
	}
	if l.Socket != nil {
		return "socket:" + *l.Socket
	}
	return l.Address + ":" + port
}

// backendOf classifies a proxy target without ever resolving it: no DNS in the
// probe (§8), so `app:8080` stays a hostname and the local phase owns the
// resolution.
func backendOf(target string, conds []string, raw string) vhosts.Backend {
	clean, creds := redactUserinfo(target)
	b := vhosts.Backend{
		Target:      clean,
		TargetKind:  targetKind(clean),
		Conditions:  conds,
		Credentials: creds,
		Verbatim:    raw,
	}
	if creds {
		// The raw line carries the credential too: publishing it verbatim
		// would defeat the redaction (§6.22 secrets rule).
		b.Verbatim, _ = redactUserinfo(raw)
	}
	return b
}

func targetKind(target string) string {
	switch {
	case target == "":
		return vhosts.TargetUnknown
	case strings.Contains(target, "${"), strings.Contains(target, "%{"):
		return vhosts.TargetTemplate
	case strings.HasPrefix(target, "balancer://"):
		return vhosts.TargetUpstream
	case strings.HasPrefix(target, "unix:"):
		return vhosts.TargetDynamic
	}
	host := hostOf(target)
	switch {
	case host == "":
		return vhosts.TargetUnknown
	case host == "localhost":
		return vhosts.TargetStatic
	case net.ParseIP(host) != nil:
		return vhosts.TargetStatic
	default:
		return vhosts.TargetHostname
	}
}

// hostOf extracts the host part of a URL without parsing it into a resolver:
// scheme://host[:port]/rest.
func hostOf(target string) string {
	idx := strings.Index(target, "://")
	if idx < 0 {
		return ""
	}
	rest := target[idx+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	// A redacted target keeps REDACTED@ in front of the host.
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	if host, _, err := net.SplitHostPort(rest); err == nil {
		rest = host
	}
	return strings.Trim(rest, "[]")
}

// redactUserinfo strips a `user:pass@` part from a URL and reports whether it
// was there. The credential is never published; its absence, not its value, is
// the fact (§6.22).
func redactUserinfo(s string) (string, bool) {
	idx := strings.Index(s, "://")
	if idx < 0 {
		return s, false
	}
	rest := s[idx+3:]
	at := strings.IndexByte(rest, '@')
	if at < 0 {
		return s, false
	}
	if slash := strings.IndexByte(rest, '/'); slash >= 0 && slash < at {
		return s, false
	}
	return s[:idx+3] + "REDACTED@" + rest[at+1:], true
}

// minTLSVersion reads a floor out of SSLProtocol, and only out of the spelling
// that states one: `-all` followed by an explicit allowlist of TLSv1.2/TLSv1.3.
//
// Two spellings deliberately publish null. A bare `all` makes the base set
// whatever the build enabled, and any exclusion other than `-all` is a
// deny-list over that same unknown set — both are facts about the binary, which
// is §6.10's business, not something to guess here (AGENTS.md rule 7).
func minTLSVersion(args []string) *string {
	var allow []string
	minusAll := false
	for _, a := range args {
		switch {
		case strings.EqualFold(a, "all"):
			return nil
		case strings.EqualFold(a, "-all"):
			minusAll = true
		case strings.HasPrefix(a, "-"):
			return nil
		case strings.HasPrefix(a, "+"):
			v := a[1:]
			if !strings.EqualFold(v, "TLSv1.2") && !strings.EqualFold(v, "TLSv1.3") {
				return nil
			}
			allow = append(allow, v)
		default:
			return nil
		}
	}
	if !minusAll || len(allow) == 0 {
		return nil
	}
	lowest := allow[0]
	for _, v := range allow {
		if strings.EqualFold(v, "TLSv1.2") {
			lowest = v
			break
		}
	}
	return vhosts.Str(lowest)
}

// resolve turns an include or key path into a collector path: absolute stays as
// written, relative resolves against ServerRoot, which is how apache reads it.
func (p *parse) resolve(pth string) string {
	if strings.HasPrefix(pth, "/") {
		return path.Clean(pth)
	}
	return path.Join(p.serverRoot, pth)
}

// serverRootFrom honours a top-level ServerRoot directive, which is what makes a
// relative Include resolve where apache resolves it. A value built from an
// environment variable is not expanded: the detail says what we kept instead.
func (p *parse) serverRootFrom(n *node) {
	if len(n.Args) == 0 {
		return
	}
	value := n.Args[0]
	if strings.Contains(value, "${") || strings.Contains(value, "$(") {
		p.detail(p.mainPath, fmt.Sprintf(
			"ServerRoot %s is built from an environment variable and was not expanded; relative include paths were resolved against %s",
			value, p.serverRoot))
		return
	}
	if strings.HasPrefix(value, "/") {
		p.serverRoot = path.Clean(value)
	}
}

// canonical is the identity of a file inside the tree, so sites-enabled/app and
// its target in sites-available collapse to one declaration.
func (p *parse) canonical(pth string) string {
	if canon, err := p.scope.Root().Canonical(pth); err == nil {
		return canon
	}
	return pth
}

// layoutOf names the packaging from the path that answered, and the ServerRoot
// that goes with it. An upstream build is not identifiable by file path, so it
// reports unknown and resolves relative includes against the config's directory.
func layoutOf(main string) (layout, serverRoot string) {
	switch {
	case strings.HasPrefix(main, "/etc/apache2/"):
		return "debian", "/etc/apache2"
	case strings.HasPrefix(main, "/etc/httpd/"):
		return "rhel", "/etc/httpd"
	}
	return "unknown", path.Dir(main)
}

// splitLines turns file content into lines with the trailing newline removed, so
// the length is the number of lines a human sees in an editor.
func splitLines(data []byte) []string {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}
