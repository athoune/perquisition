// Package nginx is the nginx parser of the vhosts collector (SPECS.md §6.22).
//
// It is a real tokenizer, not a line matcher: nginx's grammar is `;`, `{}`,
// `#`, quoted strings with escapes and `$variables`, and a regex server name
// may legally contain a brace. The parser builds a directive tree, follows
// `include` with globs and depth, and then publishes `http { server { } }`
// and `stream { server { } }` blocks as virtual hosts.
//
// Two decisions shape what it publishes:
//
//   - `enabled` is a file fact. A declaration reached through the include
//     chain is true; one found in `sites-available/` that nothing includes is
//     false; and when the enabled parse was itself incomplete, it is null,
//     because a missing include may be the symlink we could not read.
//   - secrets stay paths. `ssl_certificate_key` and `auth_basic_user_file` are
//     published as names, never read; `key_present` is a Stat. Credentials in
//     a `proxy_pass` URL are redacted and only their presence is published.
package nginx

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/vhosts"
)

type parser struct{}

func init() { vhosts.Register(&parser{}) }

func (p *parser) Engine() string { return vhosts.EngineNginx }

// budget caps are read from keywords.yaml through the scope. The parser applies
// two caps of its own: the include depth (checked here, so a cycle is reported
// rather than walked) and the declaration count (applied after the build, so
// the cut is visible in the audit instead of silent).

// Discover finds the nginx instance. The ladder is in keywords.yaml
// (`vhosts.nginx.main` and `vhosts.nginx.disabled`), and every path it consults
// is recorded, including the absent entry points.
func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	return vhosts.SimpleDiscover(env, vhosts.EngineNginx, "system",
		env.Cfg.Nginx.Main, env.Cfg.Nginx.Disabled)
}

// session is one instance's parse state: the include chain (for cycles), the
// canonical paths already read (for `sites-enabled`/`sites-available`
// deduplication and for re-parsing a snippet in a second context without a
// second read), and the upstream names that decide a proxy target's kind.
type session struct {
	scope     *vhosts.Scope
	inst      *vhosts.Instance
	files     map[string]*loadedFile
	upstreams map[string]bool
}

// loadedFile is one file's bytes, keyed by canonical path. A snippet included
// from three locations is read once and parsed three times: nginx applies it
// three times, and the file budget is a budget on reading, not on grammar.
type loadedFile struct {
	path string
	data []byte
}

// Parse reads the instance's entry point, follows its includes, walks the
// disabled tree, and fills inst.Declarations.
func (p *parser) Parse(scope *vhosts.Scope, inst *vhosts.Instance) error {
	s := &session{
		scope:     scope,
		inst:      inst,
		files:     make(map[string]*loadedFile),
		upstreams: make(map[string]bool),
	}

	enabled := true
	dirs, err := s.load(inst.Main[0], &enabled, nil, 0)
	if err != nil {
		return err
	}
	inst.Layout = s.layout(dirs)
	s.collectUpstreams(dirs)
	s.build(dirs)

	if err := s.walkDisabled(); err != nil {
		return err
	}

	if max := scope.Budget().MaxDeclarations; max > 0 && len(inst.Declarations) > max {
		dropped := len(inst.Declarations) - max
		inst.Declarations = inst.Declarations[:max]
		scope.BudgetExceeded()
		scope.Report(vhosts.OutcomeFailed,
			fmt.Sprintf("max_declarations=%d reached: %d declarations were not published", max, dropped))
	}
	return nil
}

// load reads one configuration file and its includes. A file already read is
// re-parsed from the cached bytes: an nginx snippet legitimately appears in
// several locations, and each inclusion contributes its directives there. The
// deduplication of `sites-enabled/app` against `sites-available/app` is the
// disabled walk's job, not the include chain's.
func (s *session) load(name string, enabled *bool, stack []string, depth int) ([]*directive, error) {
	real, err := s.scope.RealPath(name)
	if err != nil {
		s.scope.RecordError(name, err)
		return nil, nil
	}
	for _, ancestor := range stack {
		if ancestor == real {
			s.scope.Rerecord(name, vhosts.OutcomeUnparsable, "include cycle through "+real)
			return nil, nil
		}
	}
	if max := s.scope.Budget().MaxIncludeDepth; max > 0 && depth > max {
		s.scope.BudgetExceeded()
		s.scope.Record(name, vhosts.OutcomeNotAttempted,
			fmt.Sprintf("not read: max_include_depth=%d reached", max))
		return nil, vhosts.ErrBudget
	}

	file, cached := s.files[real]
	if !cached {
		data, err := s.scope.ReadFile(name)
		if err != nil {
			if errors.Is(err, vhosts.ErrBudget) {
				return nil, err
			}
			// ReadFile already recorded absent/denied/failed.
			return nil, nil
		}
		file = &loadedFile{path: name, data: data}
		s.files[real] = file
	} else if file.path != name {
		s.scope.Record(name, vhosts.OutcomeRead,
			"same file as "+file.path+"; re-parsed in this context")
	}

	tokens, err := lex(file.data)
	if err != nil {
		s.scope.Rerecord(name, vhosts.OutcomeUnparsable, err.Error())
		return nil, nil
	}
	stmts, err := parse(tokens)
	if err != nil {
		s.scope.Rerecord(name, vhosts.OutcomeUnparsable, err.Error())
		return nil, nil
	}
	stamp(stmts, name, real, enabled)

	return s.expand(stmts, enabled, append(stack, real), depth)
}

// expand splices included files into the statement tree at the include's
// position, so an include inside `server {}` contributes directives to that
// server and an include at `http` level contributes `server` blocks there.
func (s *session) expand(stmts []*directive, enabled *bool, stack []string, depth int) ([]*directive, error) {
	out := make([]*directive, 0, len(stmts))
	for _, d := range stmts {
		if d.name == "include" && !d.isBlock() {
			for _, arg := range d.args {
				pattern := arg.val
				if !path.IsAbs(pattern) {
					pattern = path.Join(s.inst.RootDir, pattern)
				}
				matches, gerr := s.scope.Glob(pattern)
				for _, m := range matches {
					child, err := s.load(m, enabled, stack, depth+1)
					if err != nil {
						return out, err
					}
					out = append(out, child...)
				}
				if gerr != nil {
					return out, gerr
				}
			}
			continue
		}
		if d.block != nil {
			child, err := s.expand(d.block, enabled, stack, depth)
			if err != nil {
				return out, err
			}
			d.block = child
		}
		out = append(out, d)
	}
	return out, nil
}

// walkDisabled publishes the declarations of a disabled tree. They are read on
// purpose: `a2dissite` leaves a complete vhost behind, and publishing only what
// is included would publish the absence of a declaration somebody wrote.
func (s *session) walkDisabled() error {
	if len(s.inst.Disabled) == 0 {
		return nil
	}
	// If the enabled parse was incomplete, a file "nothing includes" may be
	// included through the fragment we could not read. Publish null, not false.
	canTell := !s.incomplete()
	enabled := false
	var enabledPtr *bool
	if canTell {
		enabledPtr = &enabled
	}

	remaining := s.scope.Budget().MaxConfigFiles - len(s.inst.ConfigPaths)
	for _, dir := range s.inst.Disabled {
		info, err := s.scope.Stat(dir)
		if err != nil {
			s.scope.RecordError(dir, err)
			continue
		}
		if !info.IsDir() {
			s.scope.Record(dir, vhosts.OutcomeFailed, "disabled tree is not a directory")
			continue
		}
		if remaining <= 0 {
			s.scope.BudgetExceeded()
			s.scope.Record(dir, vhosts.OutcomeNotAttempted,
				fmt.Sprintf("not walked: max_config_files=%d reached", s.scope.Budget().MaxConfigFiles))
			continue
		}

		var walkErr error
		var collected []*directive
		st, err := fsx.Walk(s.scope.Root(), dir, fsx.WalkOptions{
			MaxDepth: 1,
			MaxFiles: remaining,
		}, func(name string, _ fs.DirEntry) {
			if walkErr != nil {
				return
			}
			// The enabled row wins: a file already read through an include is
			// one declaration, and the path we read it through is the one a
			// reader should open.
			if real, err := s.scope.RealPath(name); err == nil {
				if f, ok := s.files[real]; ok {
					s.scope.Record(name, vhosts.OutcomeRead,
						"same file as "+f.path+"; deduplicated")
					return
				}
			}
			stmts, err := s.load(name, enabledPtr, nil, 0)
			if err != nil {
				walkErr = err
				return
			}
			collected = append(collected, stmts...)
		})
		if err != nil {
			s.scope.RecordError(dir, err)
			continue
		}
		// The disabled tree's declarations are parsed but never appended by
		// load: only the platform's build pass turns directives into rows.
		s.build(collected)
		if st.Truncated {
			s.scope.BudgetExceeded()
			s.scope.Report(vhosts.OutcomeFailed,
				fmt.Sprintf("disabled tree %s was cut by max_config_files=%d", dir, s.scope.Budget().MaxConfigFiles))
		}
		remaining = s.scope.Budget().MaxConfigFiles - len(s.inst.ConfigPaths)
		if walkErr != nil {
			return walkErr
		}
	}
	return nil
}

// incomplete reports whether the enabled parse hit a gap that could hide an
// include: a refused or unparsable file, or a budget cut.
func (s *session) incomplete() bool {
	if s.scope.BudgetHit() {
		return true
	}
	for _, i := range s.inst.Issues {
		switch i.Outcome {
		case vhosts.OutcomeDenied, vhosts.OutcomeUnparsable, vhosts.OutcomeFailed:
			return true
		}
	}
	return false
}

// layout names the packaging. It is a file fact, not a distro guess: Debian
// ships `sites-enabled`/`sites-available`, RHEL ships `default.d`, and the
// official upstream package (and the nginx image) ships `conf.d` only. A tree
// with none of the three is unknown.
func (s *session) layout(stmts []*directive) string {
	root := s.scope.Root()
	base := s.inst.RootDir
	if root.Exists(path.Join(base, "sites-enabled")) || root.Exists(path.Join(base, "sites-available")) {
		return "debian"
	}
	if root.Exists(path.Join(base, "default.d")) {
		return "rhel"
	}
	if root.Exists(path.Join(base, "conf.d")) {
		return "upstream"
	}
	// The `user` directive is the last distinguish: Debian's package runs
	// www-data, RHEL's runs nginx.
	for _, d := range stmts {
		if d.name == "user" && len(d.args) > 0 {
			switch d.args[0].val {
			case "www-data":
				return "debian"
			case "nginx":
				return "rhel"
			}
		}
	}
	return "unknown"
}

// collectUpstreams indexes every `upstream` group before any server is
// considered, so a `proxy_pass http://app` declared before its `upstream app {}`
// is still published as an upstream target.
func (s *session) collectUpstreams(stmts []*directive) {
	for _, d := range stmts {
		switch d.name {
		case "upstream":
			if len(d.args) > 0 {
				s.upstreams[d.args[0].val] = true
			}
		case "http", "stream":
			s.collectUpstreams(d.block)
		}
	}
}

func (s *session) build(stmts []*directive) {
	for _, d := range stmts {
		switch d.name {
		case "http":
			for _, c := range d.block {
				if c.name == "server" {
					s.declaration(c, vhosts.LayerHTTP)
				}
			}
		case "stream":
			for _, c := range d.block {
				if c.name == "server" {
					s.declaration(c, vhosts.LayerTCP)
				}
			}
		case "server":
			// A `server {}` at the top of a file is what a Debian site is: the
			// http context is implicit, and publishing it as L4 would be a lie.
			s.declaration(d, vhosts.LayerHTTP)
		}
	}
}

// declaration turns one `server {}` block into a virtual host.
func (s *session) declaration(d *directive, layer string) {
	vh := vhosts.VirtualHost{
		Kind:    "server",
		Layer:   layer,
		Enabled: d.enabled,
		Origin: vhosts.Origin{
			Path:     d.path,
			Realpath: d.realpath,
			Line:     d.line,
		},
	}

	var (
		certificate *string
		keyPath     *string
		minVersion  *string
		root        *string
		terminates  bool
		preread     bool
	)

	for _, c := range d.block {
		switch c.name {
		case "listen":
			l := parseListen(c.args, layer)
			if l.TLS {
				terminates = true
			}
			if layer == vhosts.LayerTCP && l.Proto == vhosts.LayerUDP {
				vh.Layer = vhosts.LayerUDP
			}
			vh.Listen = append(vh.Listen, l)

		case "server_name":
			if layer == vhosts.LayerHTTP {
				vh.Names = append(vh.Names, parseNames(c.args)...)
			}

		case "root":
			// Server level only. A `root` inside a location is a per-location
			// fact the model has no field for, and publishing the first one as
			// the vhost's root would be a guess.
			if root == nil && len(c.args) > 0 {
				root = vhosts.Ptr(c.args[0].val)
			}

		case "ssl":
			// Deprecated `ssl on;`, still found on old hosts.
			if len(c.args) > 0 && c.args[0].val == "on" {
				terminates = true
			}

		case "ssl_certificate":
			if certificate == nil && len(c.args) > 0 {
				certificate = vhosts.Ptr(c.args[0].val)
			}

		case "ssl_certificate_key":
			// Path only, never a read: the key is the secret (§6.22).
			if keyPath == nil && len(c.args) > 0 {
				keyPath = vhosts.Ptr(c.args[0].val)
			}

		case "ssl_protocols":
			minVersion = minProtocol(c.args)

		case "ssl_preread":
			if len(c.args) > 0 && c.args[0].val == "on" {
				preread = true
			}

		case "proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass":
			if b, ok := s.backendOf(c, nil); ok {
				vh.Backends = append(vh.Backends, b)
			}

		case "rewrite", "return", "try_files":
			vh.Rules = append(vh.Rules, ruleOf(c))

		case "location":
			s.nested(c.block, []string{c.text()}, &vh)
		case "if":
			vh.Rules = append(vh.Rules, ruleOf(c))
			s.nested(c.block, []string{c.text()}, &vh)
		}
	}

	vh.Root = root
	vh.TLS = tlsOf(terminates, preread, certificate, keyPath, minVersion, s)

	s.inst.Declarations = append(s.inst.Declarations, vh)
}

// nested walks directives inside `location` and `if`, carrying the verbatim
// matcher chain as the condition of every backend it finds.
func (s *session) nested(stmts []*directive, conditions []string, vh *vhosts.VirtualHost) {
	for _, c := range stmts {
		switch c.name {
		case "proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass":
			if b, ok := s.backendOf(c, conditions); ok {
				vh.Backends = append(vh.Backends, b)
			}
		case "rewrite", "return", "try_files":
			vh.Rules = append(vh.Rules, ruleOf(c))
		case "location":
			s.nested(c.block, append(append([]string{}, conditions...), c.text()), vh)
		case "if":
			vh.Rules = append(vh.Rules, ruleOf(c))
			s.nested(c.block, append(append([]string{}, conditions...), c.text()), vh)
		}
	}
}

func tlsOf(terminates, preread bool, certificate, keyPath, minVersion *string, s *session) *vhosts.TLS {
	switch {
	case terminates || certificate != nil:
		t := &vhosts.TLS{
			Mode:        vhosts.TLSModeTermination,
			Certificate: certificate,
			MinVersion:  minVersion,
		}
		if keyPath != nil {
			t.KeyPresent = keyPresent(s, *keyPath)
		}
		return t
	case preread:
		return &vhosts.TLS{Mode: vhosts.TLSModePassthrough}
	default:
		return nil
	}
}

// keyPresent stats the configured key path (relative paths resolve against the
// instance prefix) and publishes presence, never content.
func keyPresent(s *session, key string) *bool {
	if strings.Contains(key, "$") {
		return nil
	}
	p := key
	if !path.IsAbs(p) {
		p = path.Join(s.inst.RootDir, p)
	}
	_, err := s.scope.Stat(p)
	switch {
	case err == nil:
		return vhosts.Ptr(true)
	case errors.Is(err, fs.ErrNotExist):
		return vhosts.Ptr(false)
	default:
		return nil
	}
}

// parseListen normalises one `listen` directive. Flags that change the answer
// are published; the others stay in `raw`.
func parseListen(args []word, layer string) vhosts.Listen {
	l := vhosts.Listen{Address: "", Proto: vhosts.LayerTCP, Raw: wordsText(args)}
	if len(args) == 0 {
		return l
	}

	addr := args[0].val
	switch {
	case strings.HasPrefix(addr, "unix:"):
		l.Socket = vhosts.Ptr(addr)
	case isDigits(addr):
		l.Address = "*"
		if n, err := strconv.Atoi(addr); err == nil {
			l.Port = vhosts.Ptr(n)
		}
	default:
		if host, port, err := net.SplitHostPort(addr); err == nil {
			l.Address = host
			if n, err := strconv.Atoi(port); err == nil {
				l.Port = vhosts.Ptr(n)
			}
		} else {
			// A port range (`8000-8010`) or an address we could not split:
			// the raw spelling carries the fact, port stays null.
			l.Address = addr
		}
	}

	for _, f := range args[1:] {
		switch f.val {
		case "ssl":
			l.TLS = true
		case "udp":
			if layer == vhosts.LayerTCP {
				l.Proto = vhosts.LayerUDP
			}
		case "default_server":
			l.Default = true
		}
	}
	return l
}

// parseNames normalises nginx's server-name spellings into the model's kinds.
// The regex sigil `~` is dropped from the value, because `kind: regex` already
// carries it; the other spellings are kept as written.
func parseNames(args []word) []vhosts.Name {
	out := make([]vhosts.Name, 0, len(args))
	for _, a := range args {
		v, kind := a.val, vhosts.NameExact
		switch {
		case v == "_":
			kind = vhosts.NameDiscard
		case strings.HasPrefix(v, "~"):
			kind = vhosts.NameRegex
			v = strings.TrimPrefix(v, "~")
		case strings.HasPrefix(v, "*."):
			kind = vhosts.NameWildcardStart
		case strings.HasPrefix(v, "."):
			kind = vhosts.NameLeadingDot
		case strings.HasSuffix(v, ".*"):
			kind = vhosts.NameWildcardEnd
		}
		out = append(out, vhosts.Name{Value: v, Kind: kind})
	}
	return out
}

// backendOf publishes one proxy directive. A credential in the target is
// stripped from both `target` and `verbatim`, and only its presence survives.
func (s *session) backendOf(d *directive, conditions []string) (vhosts.Backend, bool) {
	if len(d.args) == 0 {
		return vhosts.Backend{}, false
	}
	target := d.args[0].val
	published, credentials := redactTarget(target)

	verbatim := d.name
	if credentials {
		verbatim += " " + quoteIfNeeded(published)
		for _, a := range d.args[1:] {
			verbatim += " " + a.text()
		}
	} else {
		verbatim = d.text()
	}

	conds := make([]string, len(conditions))
	copy(conds, conditions)
	return vhosts.Backend{
		Target:      published,
		TargetKind:  s.targetKind(published),
		Conditions:  conds,
		Credentials: credentials,
		Verbatim:    verbatim,
	}, true
}

// redactTarget removes `user:pass@` from a URL target. It returns the published
// form and whether a credential was present.
func redactTarget(target string) (string, bool) {
	schemeEnd := strings.Index(target, "://")
	if schemeEnd < 0 {
		return target, false
	}
	rest := target[schemeEnd+3:]
	slash := strings.IndexAny(rest, "/?")
	authority := rest
	tail := ""
	if slash >= 0 {
		authority, tail = rest[:slash], rest[slash:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return target, false
	}
	return target[:schemeEnd+3] + authority[at+1:] + tail, true
}

// targetKind names what kind of destination a target is, without ever
// resolving it (§6.22: no DNS in the probe).
func (s *session) targetKind(target string) string {
	if strings.Contains(target, "$") {
		return vhosts.TargetDynamic
	}
	rest := target
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if strings.HasPrefix(rest, "unix:") {
		return vhosts.TargetStatic
	}
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" {
		return vhosts.TargetUnknown
	}
	if s.upstreams[rest] {
		return vhosts.TargetUpstream
	}

	host := rest
	if h, _, err := net.SplitHostPort(rest); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) != nil {
		return vhosts.TargetStatic
	}
	return vhosts.TargetHostname
}

func ruleOf(d *directive) vhosts.Rule {
	return vhosts.Rule{Kind: d.name, Verbatim: d.text()}
}

// minProtocol returns the lowest protocol version listed in `ssl_protocols`.
// An unrecognised token is ignored; a list with no recognised token is null,
// because "we did not understand the spelling" is not "the default".
func minProtocol(args []word) *string {
	rank := map[string]int{
		"SSLv2": 0, "SSLv3": 1, "TLSv1": 2, "TLSv1.0": 2,
		"TLSv1.1": 3, "TLSv1.2": 4, "TLSv1.3": 5,
	}
	best, bestRank := "", -1
	for _, a := range args {
		if r, ok := rank[a.val]; ok && (bestRank < 0 || r < bestRank) {
			best, bestRank = a.val, r
		}
	}
	if best == "" {
		return nil
	}
	return vhosts.Ptr(best)
}

// wordsText renders a directive's arguments with their original quoting.
func wordsText(args []word) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		parts = append(parts, a.text())
	}
	return strings.Join(parts, " ")
}

// quoteIfNeeded re-quotes a token the tokenizer would otherwise split.
func quoteIfNeeded(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\r\n;{}#") {
		return strconv.Quote(s)
	}
	return s
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
