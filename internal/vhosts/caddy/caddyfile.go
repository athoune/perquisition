package caddy

import (
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/vhosts"
)

// token is one Caddyfile word. line and file are carried so that a declaration's
// origin, and a gap's sentence, point at the line instead of at the file.
//
// The lexer follows caddy's own (caddyconfig/caddyfile/lexer.go): tokens are
// separated by whitespace, `"` quotes with `\"` as the only escape, a backtick
// quotes raw, `#` starts a comment only at the start of a token, and `{`/`}`
// are structural because they are their own token — never because the lexer
// splits them, which would break the `{env.FOO}` placeholders every real
// Caddyfile contains.
type token struct {
	text   string
	line   int
	file   string
	quoted bool
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// tokenize lexes a Caddyfile. A heredoc body is skipped whole: it is a payload,
// never a declaration, and tokenising it would invent directives out of prose.
func tokenize(src []byte, file string) ([]token, error) {
	var out []token
	line := 1
	i := 0
	n := len(src)

	for i < n {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == '\r' || c == ' ' || c == '\t':
			i++
		case c == '#':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '`':
			quote := c
			start := line
			i++
			var b strings.Builder
			closed := false
			for i < n {
				ch := src[i]
				if quote == '"' && ch == '\\' && i+1 < n && src[i+1] == '"' {
					b.WriteByte('"')
					i += 2
					continue
				}
				if ch == quote {
					i++
					closed = true
					break
				}
				if ch == '\n' {
					line++
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated %q string on line %d", string(quote), start)
			}
			out = append(out, token{text: b.String(), line: start, file: file, quoted: true})
		default:
			start := line
			j := i
			for j < n && !isSpace(src[j]) {
				j++
			}
			text := string(src[i:j])
			i = j
			if strings.HasPrefix(text, "<<") && len(text) > 2 {
				i, line = skipHeredoc(src, i, line, text[2:])
				continue
			}
			out = append(out, token{text: text, line: start, file: file})
		}
	}
	return out, nil
}

// skipHeredoc consumes a `<<MARKER` body: the rest of its line, then raw lines
// up to the line whose trimmed text is the marker.
func skipHeredoc(src []byte, i, line int, marker string) (int, int) {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	if i < len(src) {
		i++
		line++
	}
	for i < len(src) {
		j := i
		for j < len(src) && src[j] != '\n' {
			j++
		}
		text := strings.TrimSpace(strings.TrimSuffix(string(src[i:j]), "\r"))
		if j < len(src) {
			j++
			line++
		}
		i = j
		if text == marker {
			return i, line
		}
	}
	return i, line
}

// stream is a cursor over a token slice.
type stream struct {
	tokens []token
	i      int
}

func (s *stream) eof() bool   { return s.i >= len(s.tokens) }
func (s *stream) peek() token { return s.tokens[s.i] }

func (s *stream) next() token {
	t := s.tokens[s.i]
	s.i++
	return t
}

// atLineStart reports whether the next token begins a new logical line. A
// Caddyfile statement is a line, so this is what ends one.
func (s *stream) atLineStart() bool {
	if s.i == 0 || s.i >= len(s.tokens) {
		return true
	}
	return s.tokens[s.i].line != s.tokens[s.i-1].line
}

// blockTokens consumes the `{` the cursor points at and returns the tokens up to
// its matching `}` (the opening brace is consumed, the closing one is not
// returned).
func (s *stream) blockTokens() []token {
	if s.eof() || s.peek().text != "{" {
		return nil
	}
	s.next()
	depth := 1
	var out []token
	for !s.eof() {
		t := s.next()
		switch t.text {
		case "{":
			depth++
			out = append(out, t)
		case "}":
			depth--
			if depth == 0 {
				return out
			}
			out = append(out, t)
		default:
			out = append(out, t)
		}
	}
	return out
}

// rest consumes every remaining token.
func (s *stream) rest() []token {
	out := s.tokens[s.i:]
	s.i = len(s.tokens)
	return out
}

// segment is one logical line: a directive, its arguments, and the block it
// opens, braces included.
type segment struct{ tokens []token }

func (s segment) name() string {
	if len(s.tokens) == 0 {
		return ""
	}
	return s.tokens[0].text
}

func (s segment) args() []token {
	for i := 1; i < len(s.tokens); i++ {
		if s.tokens[i].text == "{" || s.tokens[i].text == "}" {
			return s.tokens[1:i]
		}
	}
	return s.tokens[1:]
}

func (s segment) block() []segment {
	start := -1
	for i, t := range s.tokens {
		if t.text == "{" {
			start = i
			break
		}
	}
	if start < 0 {
		return nil
	}
	depth := 0
	for i := start; i < len(s.tokens); i++ {
		switch s.tokens[i].text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return splitSegments(s.tokens[start+1 : i])
			}
		}
	}
	return splitSegments(s.tokens[start+1:])
}

// verbatim renders the segment as written, re-quoting the tokens that were
// quoted. A verbatim that lost its quotes would read as a different matcher.
func (s segment) verbatim() string {
	parts := make([]string, 0, len(s.tokens))
	for _, t := range s.tokens {
		if t.quoted {
			parts = append(parts, strconv.Quote(t.text))
			continue
		}
		parts = append(parts, t.text)
	}
	return strings.Join(parts, " ")
}

func (s segment) file() string {
	if len(s.tokens) == 0 {
		return ""
	}
	return s.tokens[0].file
}

func (s segment) line() int {
	if len(s.tokens) == 0 {
		return 0
	}
	return s.tokens[0].line
}

// splitSegments splits a flat token slice into logical lines. A line continues
// through the block it opens, which is how caddy's own parser groups a directive
// with its `{ ... }`.
func splitSegments(toks []token) []segment {
	var out []segment
	for i := 0; i < len(toks); {
		if toks[i].text == "{" || toks[i].text == "}" {
			i++
			continue
		}
		start := i
		i++
		depth := 0
		finished := false
		for i < len(toks) && !finished {
			t := toks[i]
			switch t.text {
			case "{":
				depth++
				i++
			case "}":
				if depth == 0 {
					finished = true
					continue
				}
				depth--
				i++
			default:
				if depth == 0 && t.line != toks[i-1].line {
					finished = true
					continue
				}
				i++
			}
		}
		out = append(out, segment{tokens: toks[start:i]})
	}
	return out
}

// readSegment reads one logical line from the stream, braces included.
func readSegment(s *stream) segment {
	segs := splitSegments(s.tokens[s.i:])
	if len(segs) == 0 {
		return segment{}
	}
	first := segs[0]
	s.i += len(first.tokens)
	return first
}

// parseCaddyfile parses one Caddyfile. Everything it cannot read becomes a gap
// with a line number; nothing is silently dropped.
func (st *state) parseCaddyfile(file string, src []byte) error {
	st.currentFile = file
	toks, err := tokenize(src, file)
	if err != nil {
		return err
	}
	st.parseStream(&stream{tokens: toks})
	return nil
}

// parseStream is the top level: global options, snippet definitions, imports of
// site files, and site blocks.
func (st *state) parseStream(s *stream) {
	for !s.eof() {
		if s.peek().text == "{" && s.atLineStart() {
			st.globalOptions(s.blockTokens())
			continue
		}
		if s.peek().text == "import" && s.atLineStart() {
			st.importTopLevel(s)
			continue
		}
		if isSnippetName(s.peek().text) && s.i+1 < len(s.tokens) && s.tokens[s.i+1].text == "{" {
			st.readSnippet(s)
			continue
		}
		st.site(s)
	}
}

func isSnippetName(t string) bool {
	return len(t) > 2 && strings.HasPrefix(t, "(") && strings.HasSuffix(t, ")")
}

func (st *state) readSnippet(s *stream) {
	t := s.next()
	name := strings.TrimSuffix(strings.TrimPrefix(t.text, "("), ")")
	body := s.blockTokens()
	if _, dup := st.snippets[name]; dup {
		st.gap("%s:%d: snippet (%s) is declared twice; the second declaration is ignored",
			vhosts.RelativePath(t.file), t.line, name)
		return
	}
	st.snippets[name] = body
}

// globalOptions reads the three keys of the global block that change every site
// address. The rest of the block (`storage`, `admin`, `log`, `servers`) is not
// modelled; `servers` is the one that changes a published field, so it is named
// in a note instead of being dropped in silence (AGENTS.md rule 8).
func (st *state) globalOptions(toks []token) {
	for _, seg := range splitSegments(toks) {
		args := seg.args()
		switch seg.name() {
		case "auto_https":
			if len(args) > 0 {
				st.global.autoHTTPS = args[0].text != "off"
			}
		case "http_port":
			if len(args) > 0 {
				if p, err := strconv.Atoi(args[0].text); err == nil {
					st.global.httpPort = p
				}
			}
		case "https_port":
			if len(args) > 0 {
				if p, err := strconv.Atoi(args[0].text); err == nil {
					st.global.httpsPort = p
				}
			}
		case "servers":
			st.scope.Annotate(st.currentFile, "the Caddyfile declares a global `servers` block; listen addresses are published from the site addresses only, because that block is not modelled")
		}
	}
}

// importTopLevel expands an `import` that brings in whole site blocks.
func (st *state) importTopLevel(s *stream) {
	seg := readSegment(s)
	st.expandImport(seg, func(toks []token) {
		st.parseStream(&stream{tokens: toks})
	})
}

// site parses one site block: addresses, then directives.
func (st *state) site(s *stream) {
	start := s.i
	addrs, braced := readAddresses(s)
	if len(addrs) == 0 {
		if braced {
			s.blockTokens()
		}
		// Always make progress, even on a file whose grammar we did not follow.
		if s.i == start && !s.eof() {
			s.next()
		}
		return
	}
	var segs []segment
	if braced {
		segs = splitSegments(s.blockTokens())
	} else {
		segs = splitSegments(s.rest())
	}
	st.buildSite(addrs, segs)
}

// readAddresses reads the site's address list and reports whether a block
// follows. A trailing comma continues the list on the next line, which is
// caddy's own rule. The opening brace is left for the caller to consume.
func readAddresses(s *stream) ([]token, bool) {
	var addrs []token
	expecting := false
	for !s.eof() {
		if s.atLineStart() && len(addrs) > 0 && !expecting {
			break
		}
		if s.peek().text == "{" {
			return addrs, true
		}
		t := s.next()
		text := t.text
		if strings.HasSuffix(text, ",") {
			text = strings.TrimSuffix(text, ",")
			expecting = true
		} else {
			expecting = false
		}
		if text == "" {
			continue
		}
		t.text = text
		addrs = append(addrs, t)
	}
	return addrs, false
}

// buildSite turns one site block into one row.
func (st *state) buildSite(addrs []token, segs []segment) {
	b := &siteBuilder{st: st, seenListen: map[listenKey]bool{}}
	b.row = vhosts.VirtualHost{
		Kind:   vhosts.KindSite,
		Layer:  vhosts.LayerHTTP,
		Origin: vhosts.Origin{Path: addrs[0].file, Line: addrs[0].line},
	}
	for _, a := range addrs {
		b.addAddress(a)
	}
	b.walk(segs, b.pathConds)
	b.finish()
}

// siteBuilder accumulates one site block.
type siteBuilder struct {
	st  *state
	row vhosts.VirtualHost

	// pathConds are the path scopes of path-scoped addresses
	// (`example.com/foo/*`), which narrow every destination of the site.
	pathConds []string
	binds     []string
	// seenListen drops a repeated socket: three hostnames on one port are one
	// listener, and publishing it three times would triple the join keys.
	seenListen map[listenKey]bool

	cert       string
	key        string
	managed    *string
	manual     bool
	minVersion string
}

// addAddress publishes one site address as a name and a listener.
func (b *siteBuilder) addAddress(t token) {
	a, err := parseAddress(t.text, b.st.global)
	if err != nil {
		b.st.gap("%s:%d: %q is not a site address this collector understands: %v",
			vhosts.RelativePath(t.file), t.line, t.text, err)
		return
	}
	if a.name != "" {
		b.row.Names = append(b.row.Names, nameOf(a.name))
	}
	if a.path != "" {
		b.pathConds = append(b.pathConds, a.path)
	}
	if l := a.listen(); !b.seenListen[keyOf(l)] {
		b.seenListen[keyOf(l)] = true
		b.row.Listen = append(b.row.Listen, l)
	}
}

// walk reads the directives of a block. conds are the matchers in force at this
// depth: a `handle` block's matcher applies to every destination inside it, and
// publishing it as a condition is what keeps "where traffic goes" separate from
// "what decides" (SPECS.md §6.22).
func (b *siteBuilder) walk(segs []segment, conds []string) {
	for _, s := range segs {
		name := s.name()
		switch {
		case name == "import":
			b.importSeg(s, conds)
		case strings.HasPrefix(name, "@"):
			b.matcher(s)
		case name == "root":
			b.root(s, conds)
		case name == "reverse_proxy":
			b.reverseProxy(s, conds)
		case name == "file_server":
			b.fileServer(s, conds)
		case name == "tls":
			b.tls(s)
		case name == "bind":
			b.bind(s)
		case name == "handle" || name == "route" || name == "handle_path":
			b.handle(s, conds)
		}
	}
}

// handle flattens a routing block. `handle @app { ... }` and
// `handle { path /api/* ... }` are the same declaration to this model: a
// condition on the destinations inside it.
func (b *siteBuilder) handle(s segment, conds []string) {
	inner := s.block()
	if cond := matcherOf(s.args()); cond != "" {
		b.walk(inner, withCond(conds, cond))
		return
	}
	if len(inner) > 0 && isMatcherName(inner[0].name()) {
		b.walk(inner[1:], withCond(conds, inner[0].verbatim()))
		return
	}
	b.walk(inner, conds)
}

func (b *siteBuilder) matcher(s segment) {
	b.row.Rules = append(b.row.Rules, vhosts.Rule{
		Kind:     "matcher",
		Name:     vhosts.Str(s.name()),
		Verbatim: s.verbatim(),
	})
}

// root publishes the document root. A second root in one site (one per handle
// block) cannot live in a single `root` field, so the extra ones become rules:
// the fact is kept, and the field is not made to lie.
func (b *siteBuilder) root(s segment, conds []string) {
	args := s.args()
	if len(args) == 0 {
		return
	}
	// A root under a matcher is not the site's unconditional root: the field has
	// room for one, so the condition is kept as a rule instead of being dropped.
	own := ""
	if len(args) > 1 {
		own = args[0].text
	}
	if name := matcherName(own, conds); name != "" {
		b.row.Rules = append(b.row.Rules, vhosts.Rule{
			Kind:     "root",
			Name:     vhosts.Str(name),
			Verbatim: s.verbatim(),
		})
	}
	b.setRoot(args[len(args)-1].text)
}

func (b *siteBuilder) setRoot(p string) {
	if p == "" {
		return
	}
	if b.row.Root == nil {
		root := p
		b.row.Root = &root
		return
	}
	if *b.row.Root == p {
		return
	}
	b.row.Rules = append(b.row.Rules, vhosts.Rule{Kind: "root", Name: b.row.Root, Verbatim: p})
}

func (b *siteBuilder) reverseProxy(s segment, conds []string) {
	cond, upstreams := splitMatcher(s.args())
	for _, sub := range s.block() {
		if sub.name() == "to" {
			upstreams = append(upstreams, sub.args()...)
		}
	}
	all := withCond(conds, cond)
	verbatim := s.verbatim()

	if len(upstreams) == 0 {
		b.row.Backends = append(b.row.Backends, vhosts.Backend{
			Target:     "dynamic",
			TargetKind: vhosts.TargetDynamic,
			Conditions: all,
			Verbatim:   verbatim,
		})
		return
	}
	for _, u := range upstreams {
		target, credentials := redactTarget(u.text)
		// The credential is redacted in `target` and must be redacted in
		// `verbatim` too: §6.22 forbids the byte, not only the field.
		line := verbatim
		if target != u.text {
			line = strings.Replace(line, u.text, target, 1)
		}
		if credentials && !strings.Contains(line, target) {
			line = target
		}
		b.row.Backends = append(b.row.Backends, vhosts.Backend{
			Target:      target,
			TargetKind:  kindOfTarget(target),
			Conditions:  all,
			Credentials: credentials,
			Verbatim:    line,
		})
	}
}

func (b *siteBuilder) fileServer(s segment, conds []string) {
	cond, _ := splitMatcher(s.args())
	var root string
	for _, sub := range s.block() {
		if sub.name() != "root" {
			continue
		}
		if args := sub.args(); len(args) > 0 {
			root = args[len(args)-1].text
		}
	}
	if name := matcherName(cond, conds); name != "" {
		b.row.Rules = append(b.row.Rules, vhosts.Rule{
			Kind:     "file_server",
			Name:     vhosts.Str(name),
			Verbatim: s.verbatim(),
		})
	}
	if root != "" {
		b.setRoot(root)
	}
}

// tls reads what the declaration says about TLS. A hand-loaded certificate
// (cert + key) means nobody we can name renews it, which is `managed_by: null`
// and not "acme" (§6.22).
func (b *siteBuilder) tls(s segment) {
	args := s.args()
	certs := 0
	for _, a := range args {
		switch {
		case a.text == "internal":
			b.managed = strptr(vhosts.ManagedInternal)
		case strings.Contains(a.text, "@"):
			b.managed = strptr(vhosts.ManagedACME)
		case looksLikeCertificate(a.text):
			certs++
		}
	}
	if certs >= 2 {
		b.manual = true
		b.cert = resolveAgainst(s.file(), args[0].text)
		b.key = resolveAgainst(s.file(), args[1].text)
	}
	for _, sub := range s.block() {
		switch sub.name() {
		case "issuer":
			if a := sub.args(); len(a) > 0 && a[0].text == "internal" {
				b.managed = strptr(vhosts.ManagedInternal)
				b.manual = false
			}
		case "protocols":
			if a := sub.args(); len(a) > 0 {
				b.minVersion = vhosts.TLSVersion(a[0].text)
			}
		}
	}
}

func looksLikeCertificate(p string) bool {
	if strings.Contains(p, "/") {
		return true
	}
	for _, ext := range []string{".pem", ".crt", ".cer", ".key", ".der"} {
		if strings.HasSuffix(strings.ToLower(p), ext) {
			return true
		}
	}
	return false
}

func (b *siteBuilder) bind(s segment) {
	for _, a := range s.args() {
		b.binds = append(b.binds, a.text)
	}
}

// importSeg expands an `import` inside a site block, keeping the conditions in
// force where it appears.
func (b *siteBuilder) importSeg(s segment, conds []string) {
	b.st.expandImport(s, func(toks []token) {
		b.walk(splitSegments(toks), conds)
	})
}

// finish applies what had to wait for the whole block (bind addresses, TLS) and
// publishes the row.
func (b *siteBuilder) finish() {
	b.applyBinds()
	b.applyTLS()
	b.st.addRow(b.row)
}

// applyBinds turns `bind 127.0.0.1 10.0.0.1` into the listeners it really
// creates: one per bound address, for every port the site declared.
func (b *siteBuilder) applyBinds() {
	if len(b.binds) == 0 {
		return
	}
	var out []vhosts.Listen
	seen := map[listenKey]bool{}
	for _, l := range b.row.Listen {
		if l.Socket != nil {
			out = append(out, l)
			continue
		}
		for _, raw := range b.binds {
			host, port, _ := splitHostPort(raw)
			n := l
			if host != "" {
				n.Address = host
			}
			if port != 0 {
				n.Port = vhosts.Int(port)
			}
			k := keyOf(n)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, n)
		}
	}
	b.row.Listen = out
}

func (b *siteBuilder) applyTLS() {
	// The model publishes TLS as null when the declaration claims nothing, so
	// the block is allocated on the first fact that belongs to it.
	ensure := func() {
		if b.row.TLS == nil {
			b.row.TLS = &vhosts.TLS{}
		}
	}
	terminates := false
	for _, l := range b.row.Listen {
		if l.TLS {
			terminates = true
		}
	}
	if terminates {
		ensure()
		b.row.TLS.Mode = vhosts.TLSModeTermination
	}
	if b.cert != "" {
		ensure()
		cert := b.cert
		b.row.TLS.Certificate = &cert
	}
	if b.key != "" {
		ensure()
		if _, err := b.st.scope.Root().Stat(b.key); err == nil {
			b.row.TLS.KeyPresent = vhosts.Bool(true)
		}
	}
	if b.minVersion != "" {
		ensure()
		v := b.minVersion
		b.row.TLS.MinVersion = &v
	}
	if terminates {
		ensure()
		switch {
		case b.manual:
			// A hand-loaded certificate: nobody we can name renews it.
		case b.managed != nil:
			b.row.TLS.ManagedBy = b.managed
		case b.st.global.autoHTTPS:
			b.row.TLS.ManagedBy = defaultManaged(firstName(b.row.Names))
		}
	}
}

func firstName(names []vhosts.Name) string {
	if len(names) == 0 {
		return ""
	}
	return names[0].Value
}

// withCond appends a matcher to a condition list, ignoring an empty one.
func withCond(conds []string, cond string) []string {
	out := append([]string{}, conds...)
	if cond != "" {
		out = append(out, cond)
	}
	return out
}

// matcherName names the matcher in force for a directive that has no field to
// carry it: its own matcher, then the conditions inherited from the blocks it
// sits in. The no-op `*` names nothing.
func matcherName(own string, conds []string) string {
	parts := make([]string, 0, len(conds)+1)
	if own != "" && own != "*" {
		parts = append(parts, own)
	}
	return strings.Join(append(parts, conds...), " && ")
}

// matcherOf returns the matcher a directive line carries, as written.
func matcherOf(args []token) string {
	if len(args) == 0 {
		return ""
	}
	return matcherToken(args[0].text)
}

// splitMatcher separates a leading matcher from the rest of the arguments.
func splitMatcher(args []token) (string, []token) {
	if len(args) == 0 {
		return "", nil
	}
	if m := matcherToken(args[0].text); m != "" {
		return m, args[1:]
	}
	return "", args
}

func matcherToken(t string) string {
	switch {
	case strings.HasPrefix(t, "@"), strings.HasPrefix(t, "/"), strings.HasPrefix(t, "!"), t == "*":
		return t
	}
	return ""
}

// matcherNames are the directive words that are matchers inside a handle block,
// never directives. `tls` is deliberately absent: it is a real directive, and
// treating it as a matcher would misread a valid block.
var matcherNames = map[string]bool{
	"path":          true,
	"path_regexp":   true,
	"header":        true,
	"header_regexp": true,
	"method":        true,
	"query":         true,
	"expression":    true,
	"protocol":      true,
	"host":          true,
	"not":           true,
	"remote_ip":     true,
	"client_ip":     true,
	"vars":          true,
}

func isMatcherName(name string) bool { return matcherNames[name] }

// siteAddress is one parsed site address: a name to match, a socket to listen
// on, or both.
type siteAddress struct {
	name    string
	address string
	port    int
	tls     bool
	socket  string
	path    string
	raw     string
}

func (a siteAddress) listen() vhosts.Listen {
	l := vhosts.Listen{Address: a.address, Port: portPtr(a.port), Proto: "tcp", TLS: a.tls, Raw: a.raw}
	if a.socket != "" {
		socket := a.socket
		l.Socket = &socket
		l.Address = ""
		l.Port = nil
	}
	return l
}

// parseAddress parses one Caddyfile site address:
// [scheme://]host[:port][/path], or a unix socket. The defaults it applies are
// caddy's, not this collector's: a hostname gets HTTPS when automatic HTTPS is
// on (443), an IP literal is a listener address with no host matcher, a bare
// port is a listener with no TLS, and a hostname on the HTTP port is plain HTTP.
func parseAddress(text string, g global) (siteAddress, error) {
	a := siteAddress{raw: text, address: "*"}
	rest := text
	scheme := ""
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme = strings.ToLower(rest[:i])
		rest = rest[i+3:]
		if scheme != "http" && scheme != "https" {
			return a, fmt.Errorf("scheme %q is not http or https", scheme)
		}
	}
	if strings.HasPrefix(rest, "unix/") {
		a.socket = "unix:" + strings.TrimPrefix(rest, "unix/")
		return a, nil
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		a.path = rest[i:]
		rest = rest[:i]
	}
	if rest == "" {
		return a, fmt.Errorf("empty host")
	}
	host, port, portText := splitHostPort(rest)
	if portText != "" && port == 0 {
		return a, fmt.Errorf("port %q is not a number", portText)
	}

	isName := host != "" && host != "*" && net.ParseIP(host) == nil
	tlsOn := false
	switch scheme {
	case "http":
		tlsOn = false
	case "https":
		tlsOn = true
	default:
		tlsOn = isName && g.autoHTTPS
	}
	if isName && scheme == "" && portText != "" && port == g.httpPort {
		tlsOn = false
	}

	switch {
	case host == "":
		// A bare port: a listener with no host matcher.
	case host == "*":
		a.name = "*"
	case net.ParseIP(host) != nil:
		a.address = host
	default:
		a.name = host
	}

	if port == 0 {
		if tlsOn {
			port = g.httpsPort
		} else {
			port = g.httpPort
		}
	}
	a.port = port
	a.tls = tlsOn
	return a, nil
}

// expandImport expands one `import` line: a snippet defined in the same file, or
// a glob of files relative to the importing file. Anything that is a template
// expansion — arguments, `{args[0]}` in the body — is refused with a gap and
// never guessed at (SPECS.md §6.22, Status).
func (st *state) expandImport(seg segment, visit func([]token)) {
	file, line := seg.file(), seg.line()
	args := seg.args()
	switch {
	case len(args) == 0:
		st.gap("%s:%d: import with no argument", vhosts.RelativePath(file), line)
		return
	case len(args) > 1:
		st.gap("%s:%d: import with arguments is a template expansion; this collector does not expand it",
			vhosts.RelativePath(file), line)
		return
	}
	if len(seg.block()) > 0 {
		st.gap("%s:%d: import with a block is a template expansion; this collector does not expand it",
			vhosts.RelativePath(file), line)
		return
	}
	name := args[0].text
	if strings.Contains(name, "{") {
		st.gap("%s:%d: import %q uses a placeholder; this collector does not expand it",
			vhosts.RelativePath(file), line, name)
		return
	}

	if body, ok := st.snippets[name]; ok {
		key := "snippet:" + name
		if st.importing[key] {
			st.gap("%s:%d: import of snippet (%s) is a cycle; it is expanded once",
				vhosts.RelativePath(file), line, name)
			return
		}
		if st.depth >= st.scope.Budget().MaxIncludeDepth {
			st.gap("%s:%d: snippet imports nest deeper than max_include_depth (%d); (%s) is not expanded",
				vhosts.RelativePath(file), line, st.scope.Budget().MaxIncludeDepth, name)
			return
		}
		st.importing[key] = true
		st.depth++
		visit(append([]token{}, body...))
		st.depth--
		delete(st.importing, key)
		return
	}

	pattern := vhosts.Resolve(path.Dir(file), name)
	matches, err := st.scope.Glob(pattern)
	switch {
	case err != nil && len(matches) == 0:
		st.scope.Record(pattern, outcomeOf(err), errDetail(err))
		st.gap("%s:%d: import %q could not be expanded: %v",
			vhosts.RelativePath(file), line, name, err)
		return
	case err == vhosts.ErrBudget:
		st.gap("%s:%d: import %q matches more than %d files; the rest is not expanded",
			vhosts.RelativePath(file), line, name, st.scope.Budget().MaxGlobMatches)
	}
	if len(matches) == 0 {
		if !vhosts.HasMeta(name) {
			st.scope.Record(pattern, vhosts.OutcomeAbsent, "import names this file and it does not exist")
			st.gap("%s:%d: import %q names a file that does not exist",
				vhosts.RelativePath(file), line, name)
		}
		return
	}
	for _, m := range matches {
		st.importFile(m, visit)
	}
}

// importFile reads, lexes and visits one imported Caddyfile. A cycle is detected
// on the resolved path, not by running out of depth (SPECS.md §6.22).
func (st *state) importFile(p string, visit func([]token)) {
	key := p
	if real, err := st.scope.Root().OSPath(p); err == nil {
		key = real
	}
	if st.importing[key] {
		st.gap("%s imports itself (cycle); it is expanded once", vhosts.RelativePath(p))
		return
	}
	if st.depth >= st.scope.Budget().MaxIncludeDepth {
		st.gap("import nesting exceeds max_include_depth (%d); %s is not expanded",
			st.scope.Budget().MaxIncludeDepth, vhosts.RelativePath(p))
		return
	}
	src := st.consult(p)
	if src == nil {
		return
	}
	toks, err := tokenize(src, p)
	if err != nil {
		st.scope.Record(p, vhosts.OutcomeUnparsable, err.Error())
		st.gap("%s was imported and is not a Caddyfile this collector understands: %v",
			vhosts.RelativePath(p), err)
		return
	}
	st.record(p, "imported")

	st.importing[key] = true
	st.depth++
	visit(toks)
	st.depth--
	delete(st.importing, key)
}
