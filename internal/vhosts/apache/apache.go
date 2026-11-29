// Package apache is the apache httpd parser of the vhosts collector
// (SPECS.md §6.22).
//
// It reads declarations only: apache2.conf or httpd.conf, the files their
// Include directives reach, ports.conf, and the disabled sites-available tree
// the Debian packaging keeps. No exec, no socket, no runtime state — so it
// answers completely in --root, on an image, without root, and a vhost that
// declares a port nothing listens on is published as the gap it is rather than
// as a verdict (§6.22, §6.9's join is Phase 2's).
//
// Three decisions carry the weight:
//
//   - <VirtualHost> is the entry point, and the directive is the fact. A
//     directive this parser does not know is ignored rather than guessed at; a
//     directive that decides traffic (ProxyPass, Redirect, Require, RewriteRule)
//     is published verbatim in rules[] or backends[] and never evaluated.
//   - enabled is tri-state. A declaration reached through the main configuration
//     is true; one read out of sites-available is false; nothing here is null,
//     because apache's activation path is always a file this collector may read
//     (contrast haproxy's -f in ExecStart, which is why the vocabulary has a
//     third value at all).
//   - a file that was read and not understood is marked unparsable, not read.
//     The nodes that did parse are still published: one stray </IfModule> must
//     not throw away a working server's configuration.
//
// What is deliberately not claimed: the effective vhost for a request (apache's
// rule is "first vhost of a port", which is published as listen[].default, not
// as a winner), whether an <IfModule> condition holds (published verbatim in
// condition and never folded into enabled), and which certificate is served.
package apache

import (
	"fmt"
	"net"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() vhosts.Engine { return vhosts.EngineApache }

func (p *parser) Collect(_ *engine.Context, s *vhosts.Session) {
	i := &instance{
		s:            s,
		seen:         map[string]bool{},
		enabledSeen:  map[string]bool{},
		disabledSeen: map[string]bool{},
		ports:        map[int]bool{},
		portsTLS:     map[int]bool{},
		sockets:      map[string]bool{},
	}
	i.collect()
}

// instance is one apache configuration root being read. It is the working state
// of one Collect call: the ladder, the include bookkeeping, the Listens, and the
// declarations in the order they were written.
type instance struct {
	s *vhosts.Session

	layout     string
	serverRoot string

	// seen is every file already parsed, by realpath: an Include cycle is
	// detected on the name, not by running out of depth.
	seen map[string]bool
	// enabledSeen / disabledSeen are the same keys, for the one dedup §6.22
	// requires: sites-enabled/app and sites-available/app are one declaration
	// and the enabled row wins.
	enabledSeen  map[string]bool
	disabledSeen map[string]bool

	ports    map[int]bool
	portsTLS map[int]bool
	sockets  map[string]bool

	builders []*builder
}

func (i *instance) collect() {
	main := i.findMain()
	if main == nil {
		// No apache configuration on this host. The absence is in sources[]:
		// an engine that is not there is not a server row with zero vhosts.
		return
	}

	i.layout, i.serverRoot = layoutOf(main.Path)
	nodes, err := parseConfig(main.Lines)
	if err != nil {
		i.s.MarkUnparsable(main, err.Error())
	}
	i.seen[keyOf(main)] = true
	i.enabledSeen[keyOf(main)] = true
	i.walk(nodes, scope{file: main, enabled: true})

	i.walkDisabled()
	i.finish()
}

// findMain walks the configured ladder in order and returns the first main
// configuration that answered. Both packagings are tried, and the ones that are
// not there keep their sources[] row: "Debian is not what this host uses" is a
// consulted path, not a silence.
func (i *instance) findMain() *vhosts.File {
	for _, p := range i.s.LoadedPaths() {
		f, out := i.s.Read(p)
		if out == vhosts.OutcomeRead {
			return f
		}
	}
	return nil
}

// scope is what a subtree is read under: the file it comes from, the include
// depth, the conditional sections around it, the Location scope it answers for,
// the vhost being built, and whether it is in force.
type scope struct {
	file    *vhosts.File
	depth   int
	cond    []string
	loc     []string
	cur     *builder
	enabled bool
}

func (i *instance) walk(nodes []*node, sc scope) {
	for _, n := range nodes {
		switch {
		case sc.cur != nil:
			i.directive(n, sc)
		case n.Name == "virtualhost":
			b := i.newBuilder(n, sc)
			child := sc
			child.cur = b
			i.walk(n.Children, child)
			i.builders = append(i.builders, b)
		case n.Name == "include" || n.Name == "includeoptional":
			i.include(n, sc)
		case n.Name == "serverroot":
			i.serverRootFrom(n)
		case n.Name == "listen":
			i.listen(n.Args, "tcp")
		case isConditional(n.Name):
			child := sc
			child.cond = appendCond(sc.cond, n)
			i.walk(n.Children, child)
		default:
			// A top-level section that cannot declare an entry point
			// (<Directory>, <IfModule> aside) is access policy for the default
			// server, and its directives are not a vhost's. Ignored on purpose.
		}
	}
}

// directive handles one node inside a <VirtualHost>.
func (i *instance) directive(n *node, sc scope) {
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
			i.addRule(b, "location", n)
			i.walk(n.Children, child)
			return
		case "directory", "directorymatch":
			i.addRule(b, "directory", n)
		case "files", "filesmatch":
			i.addRule(b, "files", n)
		case "proxy", "proxymatch":
			i.addRule(b, "proxy", n)
		}
		child := sc
		if isConditional(n.Name) {
			child.cond = appendCond(sc.cond, n)
		}
		i.walk(n.Children, child)
		return
	}

	switch n.Name {
	case "include", "includeoptional":
		i.include(n, sc)
	case "servername":
		if len(n.Args) > 0 {
			b.names = append(b.names, vhosts.Name{Value: n.Args[0], Kind: vhosts.ClassifyName(n.Args[0])})
		}
	case "serveralias":
		for _, a := range n.Args {
			b.names = append(b.names, vhosts.Name{Value: a, Kind: vhosts.ClassifyName(a)})
		}
	case "documentroot":
		if len(n.Args) > 0 {
			b.root = vhosts.Ptr(n.Args[0])
		}
	case "sslengine", "sslcertificatefile", "sslcertificatekeyfile",
		"sslcertificatechainfile", "sslprotocol", "mdomain":
		i.applyTLS(b, n)
	case "proxypass":
		i.addProxyPass(b, n, sc)
	case "proxypassmatch":
		i.addProxyPassMatch(b, n, sc)
	default:
		if kind, ok := ruleKinds[n.Name]; ok {
			i.addRule(b, kind, n)
		}
	}
}

// include follows Include and IncludeOptional, bounded three ways: our file
// budget (in Read), our include depth, and a realpath cycle check.
func (i *instance) include(n *node, sc scope) {
	for _, arg := range n.Args {
		if strings.Contains(arg, "${") {
			// §6.22: an Include built from a Define is unparsable and is never
			// expanded. Expanding it would be publishing a path the host's
			// environment holds, which is the guess §1.3 forbids.
			i.s.Note("%s: an include built from ${...} was not expanded (SPECS.md §6.22)", n.Raw)
			i.s.Record(arg, vhosts.OutcomeUnparsable, "include built from ${...}: never expanded")
			continue
		}
		p := i.resolve(arg)
		matches := i.s.Glob(p)
		if len(matches) == 0 {
			if n.Name == "include" {
				// A required Include that matches nothing stops apache from
				// starting; it is a fact of the configuration, not of the host.
				i.s.Note("%s: a required include matched nothing", n.Raw)
			}
			continue
		}
		for _, m := range matches {
			if sc.depth >= i.s.Budgets().MaxIncludeDepth {
				i.s.Note("our include depth budget (%d) stopped the chain at %s",
					i.s.Budgets().MaxIncludeDepth, m)
				i.s.Record(m, vhosts.OutcomeNotAttempted,
					fmt.Sprintf("past our include depth (%d, our limit)", i.s.Budgets().MaxIncludeDepth))
				continue
			}
			f, out := i.s.Read(m)
			if out != vhosts.OutcomeRead {
				continue
			}
			k := keyOf(f)
			if i.seen[k] {
				// Already parsed: an include cycle, or the same file reached
				// through two paths (sites-enabled and sites-available).
				continue
			}
			i.seen[k] = true
			if sc.enabled {
				i.enabledSeen[k] = true
			}
			nodes, err := parseConfig(f.Lines)
			if err != nil {
				i.s.MarkUnparsable(f, err.Error())
			}
			child := sc
			child.file = f
			child.depth = sc.depth + 1
			i.walk(nodes, child)
		}
	}
}

// walkDisabled reads the packaging's disabled tree. It is read on purpose:
// `a2dissite` leaves a complete <VirtualHost> behind, and publishing only what
// is included would publish the absence of a declaration somebody wrote.
func (i *instance) walkDisabled() {
	for _, dir := range i.s.DisabledPaths() {
		entries, out := i.s.List(dir)
		if out != vhosts.OutcomeRead {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := path.Join(dir, e.Name())
			k := p
			if real := i.s.Realpath(p); real != nil {
				k = *real
			}
			if i.enabledSeen[k] || i.disabledSeen[k] {
				// One declaration, two paths: the enabled row wins and this
				// file is not even read (SPECS.md §6.22).
				continue
			}
			f, out := i.s.Read(p)
			if out != vhosts.OutcomeRead {
				continue
			}
			i.disabledSeen[k] = true
			i.seen[k] = true
			nodes, err := parseConfig(f.Lines)
			if err != nil {
				i.s.MarkUnparsable(f, err.Error())
			}
			i.walk(nodes, scope{file: f, enabled: false})
		}
	}
}

// newBuilder parses a <VirtualHost> header: one listen entry per address it
// names, which is how a vhost that answers on both IPv4 and IPv6 is published
// as one declaration with two listeners.
func (i *instance) newBuilder(n *node, sc scope) *builder {
	b := &builder{file: sc.file, line: n.Line, cond: append([]string(nil), sc.cond...), enabled: sc.enabled}
	for _, arg := range n.Args {
		b.listens = append(b.listens, parseListenToken(arg, "tcp"))
	}
	return b
}

// listen records a Listen directive: the port set is what a vhost's declared
// port is checked against, and a listener that names `https` is where TLS is
// declared for that port.
func (i *instance) listen(args []string, proto string) {
	if len(args) == 0 {
		return
	}
	l := parseListenToken(args[0], proto)
	if l.Socket != nil {
		i.sockets[*l.Socket] = true
		return
	}
	if l.Port == nil {
		return
	}
	i.ports[*l.Port] = true
	if len(args) > 1 && strings.EqualFold(args[1], "https") {
		i.portsTLS[*l.Port] = true
	}
}

func (i *instance) applyTLS(b *builder, n *node) {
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
			b.tls.Certificate = vhosts.Ptr(n.Args[0])
		}
	case "sslcertificatekeyfile":
		if len(n.Args) > 0 {
			ensure()
			// A Stat, never a read: the key's presence is the fact.
			b.tls.KeyPresent = vhosts.Ptr(i.s.Exists(i.resolve(n.Args[0])))
		}
	case "sslprotocol":
		ensure()
		b.tls.MinVersion = minTLSVersion(n.Args)
	case "mdomain":
		ensure()
		b.tls.ManagedBy = vhosts.Ptr(vhosts.ManagedACME)
	}
}

// addProxyPass publishes one backend.
//
// Apache has two spellings and they take a different number of arguments: at the
// vhost level `ProxyPass /api http://host/api` names its path, and inside a
// <Location> `ProxyPass http://host/api` inherits the scope. The target is where
// traffic goes; the credential in it is never published, only its presence.
func (i *instance) addProxyPass(b *builder, n *node, sc scope) {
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
func (i *instance) addProxyPassMatch(b *builder, n *node, sc scope) {
	if len(n.Args) < 2 {
		return
	}
	conds := append([]string(nil), sc.loc...)
	conds = append(conds, "match "+n.Args[0])
	b.backends = append(b.backends, backendOf(n.Args[1], conds, n.Raw))
}

func (i *instance) addRule(b *builder, kind string, n *node) {
	b.rules = append(b.rules, vhosts.Rule{Kind: kind, Verbatim: n.Raw})
}

// finish derives the facts that need the whole instance: order and default per
// listen group, the Listen cross-check, and the server row.
func (i *instance) finish() {
	order := map[string]int{}
	seenGroup := map[string]bool{}

	for _, b := range i.builders {
		if b.tls == nil {
			for _, l := range b.listens {
				if l.Port != nil && i.portsTLS[*l.Port] {
					b.tls = &vhosts.TLS{Mode: vhosts.TLSModeTermination}
					break
				}
			}
		}

		// order is the declaration index within its listen group, in
		// publication order: the enabled declarations in parse order, then the
		// disabled ones in path order. A disabled declaration is not in the
		// engine's load order at all, so it carries no default.
		if len(b.listens) > 0 {
			key := listenGroup(b.listens[0])
			b.order = order[key]
			order[key]++
		}

		for idx := range b.listens {
			b.listens[idx].TLS = b.tls != nil
			if b.enabled {
				gk := listenGroup(b.listens[idx])
				if !seenGroup[gk] {
					// Apache's rule: the first VirtualHost of a port is the
					// default. A fact, not a routing verdict.
					seenGroup[gk] = true
					b.listens[idx].Default = true
				}
			}
		}

		i.publish(b)
	}

	layout := i.layout
	i.s.AddServer(i.s.Server(&layout))

	i.listenNotes()
	if i.anyCondition() {
		i.s.Note("IfModule/IfDefine conditions are published in virtual_hosts[].condition and never folded into enabled " +
			"(SPECS.md §6.22): whether the module is loaded is a file fact this collector does not evaluate")
	}
	if i.layout == "unknown" {
		i.s.Note("this configuration is not the Debian or RHEL packaging: relative include paths were resolved against %s, "+
			"the directory of the main configuration, because the compiled ServerRoot of an upstream build is not a file this collector reads", i.serverRoot)
	}
}

func (i *instance) publish(b *builder) {
	vh := vhosts.VirtualHost{
		Kind:      "virtualhost",
		Layer:     vhosts.LayerHTTP,
		Names:     b.names,
		Listen:    b.listens,
		TLS:       b.tls,
		Backends:  b.backends,
		Root:      b.root,
		Rules:     b.rules,
		Order:     b.order,
		Enabled:   vhosts.Ptr(b.enabled),
		Condition: joinConditions(b.cond),
		Origin: vhosts.Origin{
			Path:     relPath(b.file.Path),
			Realpath: b.file.Real,
			Line:     vhosts.Ptr(b.line),
		},
	}
	i.s.AddVirtualHost(vh)
}

// listenNotes publishes the gap §6.22 asks for: a vhost declared on a port that
// nothing listens on. Every sentence says "read", because the finding is about
// the files this instance consulted, never about the host (AGENTS.md rule 8).
func (i *instance) listenNotes() {
	if len(i.ports) == 0 && len(i.sockets) == 0 && len(i.builders) > 0 {
		i.s.Note("no Listen directive was read for this instance: every declared port is unverified")
	}
	warned := map[int]bool{}
	for _, b := range i.builders {
		for _, l := range b.listens {
			if l.Port == nil || i.ports[*l.Port] || warned[*l.Port] {
				continue
			}
			warned[*l.Port] = true
			i.s.Note("port %d is declared by %s but no Listen directive read for this instance covers it",
				*l.Port, relPath(b.file.Path))
		}
	}
}

func (i *instance) anyCondition() bool {
	for _, b := range i.builders {
		if len(b.cond) > 0 {
			return true
		}
	}
	return false
}

// builder is one <VirtualHost> being filled in. It exists because the derived
// facts (order, default) need the whole instance, and a vhost cannot be
// published before they are known.
type builder struct {
	file    *vhosts.File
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

// ruleKinds is the closed set of directives published in rules[]. It is a
// whitelist on purpose: apache has ~200 directives, and publishing all of them
// would bury the twelve that decide where traffic goes. Anything absent is
// ignored rather than guessed at.
var ruleKinds = map[string]string{
	"alias":               "alias",
	"redirect":            "redirect",
	"redirectmatch":       "redirect",
	"redirectpermanent":   "redirect",
	"redirecttemp":        "redirect",
	"rewritecond":         "rewrite",
	"rewriterule":         "rewrite",
	"require":             "access",
	"authtype":            "access",
	"authname":            "access",
	"authuserfile":        "access",
	"authbasicprovider":   "access",
	"satisfy":             "access",
	"order":               "access",
	"allow":               "access",
	"deny":                "access",
	"header":              "header",
	"requestheader":       "header",
	"setenv":              "env",
	"setenvif":            "env",
	"proxypassreverse":    "proxy",
	"proxypreservehost":   "proxy",
	"sslciphersuite":      "ssl",
	"sslhonorcipherorder": "ssl",
	"sslprotocol":         "ssl",
}

// isConditional reports whether a section makes its content conditional. The
// state of the condition is never evaluated (§6.22): the header is published on
// the vhost and the module's own state is a file fact (§6.1's mods-enabled).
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
	hdr := strings.TrimSuffix(strings.TrimPrefix(n.Raw, "<"), ">")
	return append(out, hdr)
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
	return vhosts.Ptr(strings.Join(cond, " > "))
}

// parseListenToken turns one address token into a Listen row. `*:443`,
// `[::]:80`, `_default_:443`, a bare port, a socket path and a bare address are
// all shapes apache accepts, and a token this parser cannot read as an address
// keeps its text with a null port rather than a zero (AGENTS.md rule 7).
func parseListenToken(tok, proto string) vhosts.Listen {
	l := vhosts.Listen{Address: tok, Proto: proto, Raw: tok}
	switch {
	case strings.HasPrefix(tok, "unix:"):
		l.Address = ""
		l.Socket = vhosts.Ptr(tok)
		return l
	case strings.HasPrefix(tok, "/"):
		l.Address = ""
		l.Socket = vhosts.Ptr("unix:" + tok)
		return l
	}
	if p := vhosts.ParsePort(tok); p != nil {
		l.Address = "*"
		l.Port = p
		return l
	}
	host, port, err := net.SplitHostPort(tok)
	if err != nil {
		return l
	}
	switch host {
	case "_default_", "0.0.0.0", "::", "[::]", "":
		l.Address = "*"
	case "*":
		l.Address = "*"
	default:
		l.Address = host
	}
	l.Port = vhosts.ParsePort(port)
	return l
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

func targetKind(target string) vhosts.TargetKind {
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
	// A redacted target keeps REDACTED@ in front of the host; the host is what
	// this function is after, and the credential is already gone.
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
	return vhosts.Ptr(lowest)
}

// resolve turns an include or key path into a collector path: absolute stays as
// written, relative resolves against ServerRoot, which is how apache reads it.
func (i *instance) resolve(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(i.serverRoot, p)
}

// serverRoot honours a top-level ServerRoot directive, which is what makes a
// relative Include resolve where apache resolves it. A value built from an
// environment variable is not expanded: the note says what we kept instead.
func (i *instance) serverRootFrom(n *node) {
	if len(n.Args) == 0 {
		return
	}
	if strings.Contains(n.Args[0], "${") || strings.Contains(n.Args[0], "$(") {
		i.s.Note("ServerRoot %s is built from an environment variable and was not expanded; relative include paths were resolved against %s",
			n.Args[0], i.serverRoot)
		return
	}
	if strings.HasPrefix(n.Args[0], "/") {
		i.serverRoot = path.Clean(n.Args[0])
	}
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

// keyOf is the dedup key of one file: its symlink target when it is a link, so
// sites-enabled/app and sites-available/app collapse to one declaration.
func keyOf(f *vhosts.File) string {
	if f.Real != nil {
		return *f.Real
	}
	return f.Path
}

func relPath(p string) string { return strings.TrimPrefix(path.Clean(p), "/") }
