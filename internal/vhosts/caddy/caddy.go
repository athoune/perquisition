// Package caddy parses the declarations of a Caddy server (SPECS.md §6.22).
//
// Caddy is the one engine whose declaration may be a JSON document: the
// autosaved configuration under /var/lib/caddy/.config/caddy/autosave.json is
// what the daemon loaded before its last start, and it answers `enabled: true`.
// The Caddyfile next to it is the *declared* configuration, and it is published
// as declared — `enabled: null`, and no field is derived from the adapted form,
// because adapting a Caddyfile needs `caddy adapt`, an exec this collector never
// runs. A site that appears in both is published twice, from two sources; only
// the local phase can say that one produced the other.
//
// What is modelled, and what is not:
//
//   - a Caddyfile site block is one row (kind "site"), with its addresses as
//     names and listeners, `root`, `reverse_proxy`, `file_server`, `tls`, `bind`
//     and named matchers (`@name`). `handle`, `route` and `handle_path` blocks
//     are flattened: their matcher becomes a condition on the destinations
//     inside them, so "where traffic goes" and "what decides" stay separate
//     fields (SPECS.md §6.22).
//   - `import` is expanded for snippets `(name)` and for plain file globs
//     relative to the importing file. An import that carries arguments, or a
//     snippet body with `{args[0]}` in it, is a template expansion: it is
//     published as a gap and never guessed at (§6.22, Status).
//   - in the autosaved JSON, one row per route that carries a host matcher, or
//     that carries something publishable without one; nested `subroute`
//     handlers are walked with their parent's conditions. `apps.layer4` (the
//     caddy-l4 plugin) is reported as a note and not modelled.
//
// Two claims the spec asks for and this parser refuses to invent: which
// certificate is *served* (only which one is configured, and only when the
// configuration names a single one), and which route actually wins (that is a
// rule of the engine, so `order` publishes the input and no winner).
package caddy

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/vhosts"
)

func init() { vhosts.Register(&parser{}) }

type parser struct{}

func (p *parser) Engine() string { return vhosts.EngineCaddy }

// maxRouteDepth bounds a JSON route tree. The budget is ours, not the host's:
// a configuration nested deeper is reported as a gap, never silently cut.
const maxRouteDepth = 32

// global holds the Caddyfile's global options that change every site address.
// autoHTTPS defaults to on, which is caddy's own default: a site with a
// hostname gets a certificate without saying so.
type global struct {
	autoHTTPS bool
	httpPort  int
	httpsPort int
}

// state is one parse of one instance. Everything is per-call: the parser is
// shared by the registry and must stay stateless.
type state struct {
	scope *vhosts.Scope
	inst  *vhosts.Instance
	cfg   config.Vhosts

	// snippets are the Caddyfile `(name) { ... }` blocks, in declaration order.
	snippets map[string][]token
	global   global

	// currentFile is the file the stream being walked came from, so a note
	// about the file itself has a row to attach to.
	currentFile string

	rows   []vhosts.VirtualHost
	order  int
	capped bool

	// importing guards the import graph against a cycle, keyed by realpath or
	// `snippet:<name>`, and depth counts the nesting.
	importing map[string]bool
	depth     int

	// httpPort is apps.http.http_port: automatic HTTPS treats it as plain HTTP,
	// and it decides which listeners terminate TLS (see serverTLS).
	httpPort int
	// loadFiles are the certificates the autosaved configuration loads from
	// files. They are attributed to a row only when there is exactly one row to
	// attribute them to (see attributeCertificates).
	loadFiles    []autoLoadFile
	loadFileFrom string
	certNote     bool
}

// Discover decides whether caddy has a configuration here: the autosave ladder
// first, then the Caddyfile packagings. It records what is absent and reads no
// content — Parse does, through the scope (§6.22).
func (p *parser) Discover(env *vhosts.Env) []*vhosts.Instance {
	var main []string
	for _, c := range append(append([]string{}, env.Cfg.Caddy.Autosave...), env.Cfg.Caddy.Caddyfile...) {
		if _, err := env.Root.Stat(c); err != nil {
			out := outcomeOf(err)
			// A refused stat proves caddy exists only when its own directory
			// answered (vhosts.Env.DirAnswers). caddy's autosave ladder starts
			// at /root/.config/caddy/, and /root is 0700 on every stock host:
			// treating that refusal as presence made every non-root audit
			// publish a caddy instance nobody could verify, and the whole
			// collector `partial`, for an engine that is not installed. The row
			// keeps the refusal and says what it does not prove; `main` does not
			// vote.
			if out == vhosts.OutcomeDenied && !env.DirAnswers(vhosts.EngineCaddy, c) {
				env.Record(c, out, "permission denied; "+path.Dir(c)+
					" could not be stat'ed either, so this path says nothing about whether caddy is installed")
				continue
			}
			env.Record(c, out, "")
			if out != vhosts.OutcomeAbsent {
				main = append(main, c)
			}
			continue
		}
		main = append(main, c)
	}
	if len(main) == 0 {
		return nil
	}
	return []*vhosts.Instance{{
		Engine:  vhosts.EngineCaddy,
		Name:    vhosts.InstanceSystem,
		RootDir: "/etc/caddy",
		Main:    main,
	}}
}

// Parse reads the two document shapes this engine has: the autosaved JSON the
// daemon loaded, and the Caddyfile it was adapted from.
func (p *parser) Parse(scope *vhosts.Scope, inst *vhosts.Instance) error {
	st := &state{
		scope:     scope,
		inst:      inst,
		cfg:       scope.Cfg(),
		snippets:  map[string][]token{},
		importing: map[string]bool{},
		httpPort:  80,
		global:    global{autoHTTPS: true, httpPort: 80, httpsPort: 443},
	}
	st.readAutosave()
	st.readCaddyfile()
	st.finish()
	return nil
}

// finish publishes the declarations the parse produced. The instance outcome,
// the server row and the sorting are the platform's.
func (st *state) finish() {
	st.attributeCertificates()

	// A listener is "default" when it is the first declaration of its group, in
	// parse order. The source is declaration order, so it is decided here.
	seen := map[listenKey]bool{}
	for i := range st.rows {
		for j := range st.rows[i].Listen {
			k := keyOf(st.rows[i].Listen[j])
			if seen[k] {
				continue
			}
			seen[k] = true
			st.rows[i].Listen[j].Default = true
		}
	}
	st.inst.Declarations = st.rows
	st.inst.Budget = st.capped
}

// addRow publishes one declaration, within max_declarations. The cap is
// reported once: a host with more vhosts than the budget says so instead of
// looking complete.
func (st *state) addRow(row vhosts.VirtualHost) {
	if len(st.rows) >= st.scope.Budget().MaxDeclarations {
		if !st.capped {
			st.capped = true
			st.budget("caddy declares more than %d virtual hosts; the rest is not published",
				st.scope.Budget().MaxDeclarations)
		}
		return
	}
	row.Order = st.order
	st.order++
	st.rows = append(st.rows, row)
}

// consult reads one ladder path through the scope, which bounds the file,
// records the outcome and appends to config_paths[].
func (st *state) consult(p string) []byte {
	b, err := st.scope.ReadFile(p)
	if err != nil {
		return nil
	}
	return b
}

// record completes a row a successful read already published: the detail is
// what the parser learned about the file, not the read itself, and it must not
// rewrite an outcome — a truncated file stays `unparsable` whatever we
// understood of its head.
func (st *state) record(p, detail string) {
	st.scope.Annotate(p, detail)
}

// gap reports a fragment this parser understood as a declaration it cannot
// publish. The path travels in the sentence: an issue has no path field.
func (st *state) gap(format string, args ...any) {
	st.scope.Report(vhosts.OutcomeUnparsable, fmt.Sprintf(format, args...))
}

// budget reports a cap of ours that cut the parse.
func (st *state) budget(format string, args ...any) {
	st.scope.BudgetExceeded()
	st.gap(format, args...)
}

// readAutosave walks the autosave ladder: the first candidate that answers
// wins, because the two paths are two accounts' daemons and this instance is
// the host's. The ones behind it keep an unjudged row, so the ladder is
// visible without reading as "no parser for caddy".
func (st *state) readAutosave() {
	answered := false
	for _, p := range st.cfg.Caddy.Autosave {
		if answered {
			st.scope.RecordUnjudged(p, vhosts.OutcomeNotAttempted,
				"an earlier autosave candidate already answered; the ladder is tried in order")
			continue
		}
		b := st.consult(p)
		if b == nil {
			continue
		}
		if err := st.parseAutosave(p, b); err != nil {
			st.scope.Rerecord(p, vhosts.OutcomeUnparsable, err.Error())
			st.gap("%s was read but is not a configuration this collector understands: %v",
				vhosts.RelativePath(p), err)
			continue
		}
		st.record(p, "")
		answered = true
	}
}

// readCaddyfile reads every Caddyfile candidate. Unlike the autosave ladder
// there is nothing to stop at: each path is a packaging of the same declaration
// file.
func (st *state) readCaddyfile() {
	for _, p := range st.cfg.Caddy.Caddyfile {
		b := st.consult(p)
		if b == nil {
			continue
		}
		if err := st.parseCaddyfile(p, b); err != nil {
			st.scope.Rerecord(p, vhosts.OutcomeUnparsable, err.Error())
			st.gap("%s was read but is not a Caddyfile this collector understands: %v",
				vhosts.RelativePath(p), err)
			continue
		}
		st.record(p, "declared view only: the adapted JSON needs `caddy adapt` (§6.22)")
	}
}

// tlsPtr publishes the TLS block only when the declaration says something about
// TLS: the model's null means "this entry claims nothing", and a struct with an
// empty mode would claim that it does.
func tlsPtr(t vhosts.TLS) *vhosts.TLS {
	if t.Mode == "" {
		return nil
	}
	return &t
}

// portNumber reads an optional port for a sort key, nulls first.
func portNumber(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// portPtr publishes a port, or null when the declaration names none (0 is not a
// port, and publishing it would be a wrong positive).
func portPtr(p int) *int {
	if p <= 0 {
		return nil
	}
	return &p
}

// listenKey is the identity of a listener group for the `default` flag.
type listenKey struct {
	address string
	port    int
	proto   string
	socket  string
}

func keyOf(l vhosts.Listen) listenKey {
	socket := ""
	if l.Socket != nil {
		socket = *l.Socket
	}
	return listenKey{address: l.Address, port: portNumber(l.Port), proto: l.Proto, socket: socket}
}

// outcomeOf maps a read error onto §6.13's closed vocabulary.
func outcomeOf(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return vhosts.OutcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return vhosts.OutcomeDenied
	default:
		return vhosts.OutcomeFailed
	}
}

// errDetail is the sentence sources[].detail carries. It is the wrapper's own
// message, whose Path is the collector path: no audited host path leaks into it
// (AGENTS.md rule 5).
func errDetail(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// nameOf classifies a host matcher once, here, so no consumer has to
// re-implement caddy's (small) matcher vocabulary.
func nameOf(host string) vhosts.Name {
	switch {
	case host == "", host == "*":
		return vhosts.Name{Value: host, Kind: vhosts.NameAny}
	case strings.HasPrefix(host, "*."):
		return vhosts.Name{Value: host, Kind: vhosts.NameWildcardStart}
	case strings.HasSuffix(host, ".*"):
		return vhosts.Name{Value: host, Kind: vhosts.NameWildcardEnd}
	default:
		return vhosts.Name{Value: host, Kind: vhosts.NameExact}
	}
}

// redactTarget removes a user:pass from a destination and reports that it was
// there: the presence of a credential is the fact, its value is not (§6.22,
// Secrets). A unix socket loses its query string, which may carry a secret.
func redactTarget(raw string) (target string, credentials bool) {
	t := raw
	scheme := ""
	if i := strings.Index(t, "://"); i >= 0 {
		scheme, t = t[:i+3], t[i+3:]
	}
	if strings.HasPrefix(t, "unix") {
		if q := strings.Index(t, "?"); q >= 0 {
			t = t[:q]
		}
		return scheme + t, false
	}
	if at := strings.LastIndex(t, "@"); at >= 0 && strings.Contains(t[:at], ":") {
		return scheme + t[at+1:], true
	}
	return raw, false
}

// kindOfTarget classifies a destination without resolving it. No hostname is
// ever looked up: DNS is out of scope, and a resolver would make the output
// depend on when the audit ran (§6.22).
func kindOfTarget(t string) string {
	switch {
	case t == "":
		return vhosts.TargetUnknown
	case strings.HasPrefix(t, "unix:"), strings.HasPrefix(t, "unix/"),
		strings.HasPrefix(t, "abns@"), strings.HasPrefix(t, "fd@"):
		return vhosts.TargetStatic
	case strings.Contains(t, "{") || strings.Contains(t, "}"):
		return vhosts.TargetTemplate
	}
	host := t
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") {
		if j := strings.Index(host, "]"); j > 0 {
			host = host[1:j]
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return vhosts.TargetDynamic
	}
	if net.ParseIP(host) != nil {
		return vhosts.TargetStatic
	}
	return vhosts.TargetHostname
}

// splitHostPort splits "127.0.0.1:8080", ":443", "[::]:443" and "example.com".
// It is deliberately not net.SplitHostPort: a bare host is not an error here,
// it is a declaration with no port.
func splitHostPort(s string) (host string, port int, portText string) {
	h := s
	p := ""
	switch {
	case strings.HasPrefix(h, "["):
		if j := strings.Index(h, "]"); j > 0 {
			host = h[1:j]
			if k := strings.Index(h[j:], ":"); k >= 0 {
				p = h[j+k+1:]
			}
		} else {
			host = h
		}
	case strings.Contains(h, ":"):
		i := strings.LastIndex(h, ":")
		host, p = h[:i], h[i+1:]
	default:
		host = h
	}
	n := 0
	if p != "" {
		if v, err := strconv.Atoi(p); err == nil {
			n = v
		}
	}
	return host, n, p
}

// parseListen turns one `listen` address of the autosaved JSON into a listener.
// TLS comes from the server's connection policies, never from the port number:
// a `:443` server without a policy serves plain HTTP there, and saying
// otherwise would be a wrong positive.
func parseListen(raw string, tlsOn bool) vhosts.Listen {
	l := vhosts.Listen{Address: "*", Proto: "tcp", TLS: tlsOn, Raw: raw}
	switch {
	case strings.HasPrefix(raw, "unix/"):
		socket := "unix:" + strings.TrimPrefix(raw, "unix/")
		l.Socket = &socket
		l.Address = ""
		l.TLS = false
		return l
	case strings.HasPrefix(raw, "fd/"):
		socket := "fd:" + strings.TrimPrefix(raw, "fd/")
		l.Socket = &socket
		l.Address = ""
		l.TLS = false
		return l
	}
	host, port, _ := splitHostPort(raw)
	if host != "" {
		l.Address = host
	}
	l.Port = portPtr(port)
	return l
}

// managedBy names who renews the certificate of one declaration, or nobody we
// can name. The order follows caddy's own: an explicit automation policy for
// these subjects wins; a hand-loaded certificate means nobody renews it; the
// default is ACME, and internal for a localhost or an IP (§6.22).
func (st *state) managedBy(srv *autoServer, app *autoTLS, names []vhosts.Name) *string {
	if srv.AutomaticHTTPS != nil && srv.AutomaticHTTPS.Disable {
		return nil
	}
	if app != nil && app.Automation != nil {
		for _, pol := range app.Automation.Policies {
			if !subjectsMatch(pol.Subjects, names) {
				continue
			}
			switch issuerModule(pol.Issuers) {
			case "internal":
				return strptr(vhosts.ManagedInternal)
			case "acme":
				return strptr(vhosts.ManagedACME)
			}
		}
	}
	if app != nil && app.Certificates != nil && len(app.Certificates.LoadFiles) > 0 {
		return nil
	}
	if len(names) == 0 {
		return strptr(vhosts.ManagedACME)
	}
	return defaultManaged(names[0].Value)
}

func defaultManaged(host string) *string {
	h := strings.ToLower(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || net.ParseIP(h) != nil {
		return strptr(vhosts.ManagedInternal)
	}
	return strptr(vhosts.ManagedACME)
}

// subjectsMatch reports whether one automation policy applies to these names.
func subjectsMatch(subjects []string, names []vhosts.Name) bool {
	if len(subjects) == 0 {
		return false
	}
	for _, s := range subjects {
		for _, n := range names {
			if s == n.Value {
				return true
			}
			// A wildcard subject covers one label, as a wildcard matcher does.
			if strings.HasPrefix(s, "*.") && strings.HasSuffix(n.Value, s[1:]) {
				return true
			}
		}
	}
	return false
}

// issuerModule collapses a policy's issuer list to one word when they agree.
// A mixed policy is no policy: it names nobody we can publish.
func issuerModule(issuers []autoIssuer) string {
	module := ""
	for _, iss := range issuers {
		if iss.Module == "" {
			continue
		}
		if module != "" && module != iss.Module {
			return ""
		}
		module = iss.Module
	}
	return module
}

func strptr(s string) *string { return &s }

// sortedKeys is the deterministic iteration order of a JSON map (SPECS.md
// §1.6): Go randomises map order, and a list that shuffles between two runs of
// the same audit is not reproducible.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
