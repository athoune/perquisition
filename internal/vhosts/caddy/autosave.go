package caddy

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/athoune/perquisition/internal/vhosts"
)

// maxVerbatimBytes bounds what backends[].verbatim may carry when the source is
// the autosaved JSON: the handler object, canonically re-encoded. The budget is
// ours (SPECS.md §1.4), and a cut verbatim is marked with an ellipsis so it is
// never mistaken for the whole thing.
const maxVerbatimBytes = 1024

// The autosaved configuration, in the shape caddy writes it. Only the fields
// this collector publishes are typed; everything else is ignored on purpose —
// a struct that mirrored the whole schema would be a second copy of caddy's
// source of truth, and it would rot.
type autoConfig struct {
	Apps autoApps `json:"apps"`
}

type autoApps struct {
	HTTP   *autoHTTP       `json:"http"`
	TLS    *autoTLS        `json:"tls"`
	Layer4 json.RawMessage `json:"layer4"`
}

type autoHTTP struct {
	// HTTPPort is the port automatic HTTPS treats as plain HTTP. It decides
	// which listeners terminate TLS when the autosaved configuration omits the
	// connection policy (see serverTLS).
	HTTPPort int                    `json:"http_port"`
	Servers  map[string]*autoServer `json:"servers"`
}

type autoServer struct {
	Listen                []string        `json:"listen"`
	ListenerWrappers      []autoWrapper   `json:"listener_wrappers"`
	Routes                []autoRoute     `json:"routes"`
	AutomaticHTTPS        *autoAutoHTTPS  `json:"automatic_https"`
	TLSConnectionPolicies []autoTLSPolicy `json:"tls_connection_policies"`
}

type autoWrapper struct {
	Wrapper string `json:"wrapper"`
}

type autoAutoHTTPS struct {
	Disable bool `json:"disable"`
}

type autoTLSPolicy struct {
	ProtocolMin string `json:"protocol_min"`
}

type autoRoute struct {
	Match  []json.RawMessage `json:"match"`
	Handle []json.RawMessage `json:"handle"`
}

type autoHandler struct {
	Handler   string         `json:"handler"`
	Upstreams []autoUpstream `json:"upstreams"`
	Root      string         `json:"root"`
	Routes    []autoRoute    `json:"routes"`
}

type autoUpstream struct {
	Dial string `json:"dial"`
}

type autoTLS struct {
	Certificates *struct {
		LoadFiles []autoLoadFile `json:"load_files"`
	} `json:"certificates"`
	Automation *struct {
		Policies []autoPolicy `json:"policies"`
	} `json:"automation"`
}

type autoLoadFile struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

type autoPolicy struct {
	Subjects []string     `json:"subjects"`
	Issuers  []autoIssuer `json:"issuers"`
}

type autoIssuer struct {
	Module string `json:"module"`
}

// parseAutosave reads the loaded configuration. A document that is not JSON, or
// that is JSON of another shape, is an error the caller publishes as
// `unparsable`: guessing would be worse than a named gap.
func (st *state) parseAutosave(file string, src []byte) error {
	var cfg autoConfig
	if err := json.Unmarshal(src, &cfg); err != nil {
		return err
	}
	if cfg.Apps.HTTP == nil {
		st.scope.Annotate(file, fmt.Sprintf("%s was read and declares no http app: no virtual host lives there",
			vhosts.RelativePath(file)))
		return nil
	}
	if len(cfg.Apps.Layer4) > 0 && string(cfg.Apps.Layer4) != "null" {
		st.scope.Annotate(file, fmt.Sprintf("%s declares apps.layer4 (the caddy-l4 plugin); its L4 entry points are not modelled by this collector",
			vhosts.RelativePath(file)))
	}
	// http_port is where automatic HTTPS stops: it is what decides which
	// listeners terminate TLS when no connection policy is written.
	st.httpPort = cfg.Apps.HTTP.HTTPPort
	if st.httpPort == 0 {
		st.httpPort = 80
	}
	if cfg.Apps.TLS != nil && cfg.Apps.TLS.Certificates != nil {
		st.loadFiles = cfg.Apps.TLS.Certificates.LoadFiles
		st.loadFileFrom = file
	}

	for _, name := range sortedKeys(cfg.Apps.HTTP.Servers) {
		srv := cfg.Apps.HTTP.Servers[name]
		if srv == nil {
			continue
		}
		st.autosaveServer(file, srv, cfg.Apps.TLS)
	}
	return nil
}

// autosaveServer publishes one `apps.http.servers.<name>` entry: its listeners
// are shared by every row it declares, because that is what a caddy server is.
func (st *state) autosaveServer(file string, srv *autoServer, app *autoTLS) {
	listen := make([]vhosts.Listen, 0, len(srv.Listen))
	for _, raw := range srv.Listen {
		listen = append(listen, parseListen(raw, serverTLS(srv, st.httpPort)))
	}

	w := &jsonWalk{st: st, file: file, srv: srv, app: app, listen: listen, template: st.tlsTemplate(srv)}
	w.routes(srv.Routes, nil, 0)
}

// serverTLS reports whether the server terminates TLS.
//
// The absence of a connection policy is NOT evidence of plain HTTP: caddy's own
// adapter (httpcaddyfile/httptype.go) appends one only when automatic HTTPS will
// not, so the ordinary `example.com { ... }` site is saved with no policy at all
// and gets TLS at provision time. This mirrors caddy's addressQualifiesForTLS:
// a policy or a tls wrapper is proof, and otherwise a server whose routes name a
// host on a port that is not the HTTP port gets automatic HTTPS.
func serverTLS(srv *autoServer, httpPort int) bool {
	if len(srv.TLSConnectionPolicies) > 0 {
		return true
	}
	for _, w := range srv.ListenerWrappers {
		if w.Wrapper == "tls" {
			return true
		}
	}
	if srv.AutomaticHTTPS != nil && srv.AutomaticHTTPS.Disable {
		return false
	}
	if !hasHostMatcher(srv.Routes) {
		return false
	}
	for _, raw := range srv.Listen {
		if _, port, _ := splitHostPort(raw); port != 0 && port != httpPort {
			return true
		}
	}
	return false
}

// hasHostMatcher reports whether any route of the server answers for a name,
// which is the condition for automatic HTTPS to issue a certificate.
func hasHostMatcher(routes []autoRoute) bool {
	for _, rt := range routes {
		for _, raw := range rt.Match {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				continue
			}
			if _, ok := m["host"]; ok {
				return true
			}
		}
	}
	return false
}

// tlsTemplate is everything about a server's TLS that does not depend on the
// hostname; managedBy and the certificate are filled later, because they do.
func (st *state) tlsTemplate(srv *autoServer) vhosts.TLS {
	var t vhosts.TLS
	if !serverTLS(srv, st.httpPort) {
		return t
	}
	t.Mode = vhosts.TLSModeTermination
	if len(srv.TLSConnectionPolicies) > 0 {
		if v := vhosts.TLSVersion(srv.TLSConnectionPolicies[0].ProtocolMin); v != "" {
			t.MinVersion = &v
		}
	}
	return t
}

// resolveAgainst makes a certificate path usable inside the audited root. A
// relative path is relative to the configuration file that contains it, which
// is how caddy resolves it too (SPECS.md §6.22).
func resolveAgainst(file, p string) string {
	if p == "" || p[0] == '/' {
		return p
	}
	return vhosts.Resolve(path.Dir(file), p)
}

// jsonWalk carries the per-server context while it descends a route tree.
type jsonWalk struct {
	st       *state
	file     string
	srv      *autoServer
	app      *autoTLS
	listen   []vhosts.Listen
	template vhosts.TLS
}

// routes publishes one row per *top-level* route — one declaration — with the
// handlers of its whole chain folded in.
//
// Caddy wraps a site's directives in a subroute handler, so the autosaved shape
// of `example.com { reverse_proxy localhost:3000 }` is a route with a host
// matcher whose single handler is a subroute holding the reverse_proxy. Walking
// subroutes as if they were declarations of their own published every site
// twice: a row with the name and no destination, and an anonymous row with the
// destination. They are one declaration, and this is where they become one row
// again.
func (w *jsonWalk) routes(routes []autoRoute, inherited []string, depth int) {
	if depth > maxRouteDepth {
		w.st.gap("%s nests routes deeper than %d levels; the deeper ones are not published",
			vhosts.RelativePath(w.file), maxRouteDepth)
		return
	}
	for _, rt := range routes {
		names, conds, err := decodeRoute(rt)
		if err != nil {
			w.st.gap("%s declares a route match this collector cannot read: %v",
				vhosts.RelativePath(w.file), err)
			continue
		}
		all := append(append([]string{}, inherited...), conds...)

		var (
			backends []vhosts.Backend
			root     *string
		)
		w.chain(rt.Handle, all, depth, &backends, &root)

		if len(names) > 0 || len(backends) > 0 || root != nil {
			w.st.addRow(vhosts.VirtualHost{
				Kind:     vhosts.KindServer,
				Layer:    vhosts.LayerHTTP,
				Names:    names,
				Listen:   append([]vhosts.Listen{}, w.listen...),
				TLS:      tlsPtr(w.tlsFor(names)),
				Backends: backends,
				Root:     root,
				Enabled:  vhosts.Enabled(true),
				Origin:   vhosts.Origin{Path: w.file},
			})
		}
	}
}

// chain collects the destinations of one handler chain, following subroute
// handlers — they are the rest of the same chain, not a nested declaration.
// A nested route's match is published as a condition, host matchers included:
// at that depth it narrows the parent, it does not name a new entry point.
func (w *jsonWalk) chain(handlers []json.RawMessage, conds []string, depth int, backends *[]vhosts.Backend, root **string) {
	if depth > maxRouteDepth {
		return
	}
	for _, raw := range handlers {
		var h autoHandler
		if err := json.Unmarshal(raw, &h); err != nil {
			w.st.gap("%s declares a handler this collector cannot read: %v",
				vhosts.RelativePath(w.file), err)
			continue
		}
		switch h.Handler {
		case "reverse_proxy":
			*backends = append(*backends, jsonBackends(h, conds, raw)...)
		case "file_server":
			if h.Root != "" {
				r := h.Root
				*root = &r
			}
		case "subroute":
			for _, rt := range h.Routes {
				w.chain(rt.Handle, appendConds(conds, matchConditions(rt.Match)...), depth+1, backends, root)
			}
		}
	}
}

// matchConditions publishes a nested match whole, host included: it is the
// condition a destination runs under, never a name of its own.
func matchConditions(matches []json.RawMessage) []string {
	out := make([]string, 0, len(matches))
	for _, raw := range matches {
		out = append(out, canonicalRedacted(raw, nil))
	}
	return out
}

// appendConds copies, so a nested level cannot append into a parent's slice.
func appendConds(conds []string, more ...string) []string {
	out := make([]string, 0, len(conds)+len(more))
	out = append(out, conds...)
	return append(out, more...)
}

// attributeCertificates attaches the loaded certificate to a row only when the
// attribution is unambiguous: one certificate and one TLS declaration. With
// several names and one hand-loaded certificate, which name it serves is not in
// the file, and a certificate field filled by guessing is a wrong positive. The
// paths are published in a note instead, because they are still evidence.
func (st *state) attributeCertificates() {
	if len(st.loadFiles) == 0 {
		return
	}
	var tlsRows []int
	for i := range st.rows {
		if st.rows[i].TLS != nil {
			tlsRows = append(tlsRows, i)
		}
	}
	if len(st.loadFiles) == 1 && len(tlsRows) == 1 {
		lf := st.loadFiles[0]
		row := &st.rows[tlsRows[0]]
		if lf.Certificate != "" {
			cert := resolveAgainst(st.loadFileFrom, lf.Certificate)
			row.TLS.Certificate = &cert
		}
		if lf.Key != "" {
			key := resolveAgainst(st.loadFileFrom, lf.Key)
			if _, err := st.scope.Root().Stat(key); err == nil {
				row.TLS.KeyPresent = vhosts.Bool(true)
			}
		}
		return
	}
	if st.certNote {
		return
	}
	st.certNote = true
	paths := make([]string, 0, len(st.loadFiles))
	for _, lf := range st.loadFiles {
		if lf.Certificate != "" {
			paths = append(paths, vhosts.RelativePath(resolveAgainst(st.loadFileFrom, lf.Certificate)))
		}
	}
	st.scope.Annotate(st.loadFileFrom, fmt.Sprintf("%s loads %d certificate(s) from files (%s); which name each serves is not published, because the autosaved configuration does not say, so tls.certificate stays null and tls.managed_by is null wherever no automation policy names the host",
		vhosts.RelativePath(st.loadFileFrom), len(paths), strings.Join(paths, ", ")))
}

// tlsFor fills the per-host half of TLS. managed_by is only meaningful on a
// declaration that terminates TLS: publishing "acme" next to mode: null would
// say a certificate is renewed for a listener that has none.
func (w *jsonWalk) tlsFor(names []vhosts.Name) vhosts.TLS {
	t := w.template
	if t.Mode != "" {
		t.ManagedBy = w.st.managedBy(w.srv, w.app, names)
	}
	return t
}

// decodeRoute splits a route's match array into the names it answers for and
// the conditions it imposes. A host matcher is a name; anything else (path,
// method, header, query, expression…) is a condition, published canonically and
// never evaluated.
func decodeRoute(rt autoRoute) ([]vhosts.Name, []string, error) {
	var (
		names []vhosts.Name
		conds []string
	)
	for _, raw := range rt.Match {
		var match map[string]json.RawMessage
		if err := json.Unmarshal(raw, &match); err != nil {
			return nil, nil, err
		}
		rest := make(map[string]json.RawMessage, len(match))
		for _, key := range sortedKeys(match) {
			if key == "host" {
				var hosts []string
				if err := json.Unmarshal(match[key], &hosts); err != nil {
					return nil, nil, err
				}
				for _, h := range hosts {
					names = append(names, nameOf(h))
				}
				continue
			}
			rest[key] = match[key]
		}
		if len(rest) > 0 {
			conds = append(conds, canonicalMap(rest))
		}
	}
	return names, conds, nil
}

// jsonBackends turns a reverse_proxy handler into destinations. An upstream-less
// reverse_proxy dials the request's own host, which is TargetDynamic: publishing
// a hostname there would be inventing one.
//
// A credential in a dial is removed from `verbatim` as well as from `target`:
// §6.22 forbids the byte, and the verbatim field is a byte.
func jsonBackends(h autoHandler, conds []string, raw []byte) []vhosts.Backend {
	if len(h.Upstreams) == 0 {
		return []vhosts.Backend{{
			Target:     "dynamic",
			TargetKind: vhosts.TargetDynamic,
			Conditions: append([]string{}, conds...),
			Verbatim:   canonicalRedacted(raw, nil),
		}}
	}
	redacted := map[int]string{}
	targets := make([]string, len(h.Upstreams))
	credentials := make([]bool, len(h.Upstreams))
	for i, u := range h.Upstreams {
		targets[i], credentials[i] = redactTarget(u.Dial)
		if targets[i] != u.Dial {
			redacted[i] = targets[i]
		}
	}
	verbatim := canonicalRedacted(raw, redacted)
	out := make([]vhosts.Backend, 0, len(h.Upstreams))
	for i, target := range targets {
		out = append(out, vhosts.Backend{
			Target:      target,
			TargetKind:  kindOfTarget(target),
			Conditions:  append([]string{}, conds...),
			Credentials: credentials[i],
			Verbatim:    verbatim,
		})
	}
	return out
}

// canonicalRedacted re-encodes a handler with the listed upstream dials
// replaced, so a redacted credential cannot survive in verbatim.
func canonicalRedacted(raw []byte, redacted map[int]string) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return clamp(string(raw))
	}
	if len(redacted) > 0 {
		if obj, ok := v.(map[string]any); ok {
			if ups, ok := obj["upstreams"].([]any); ok {
				for i, up := range ups {
					replacement, ok := redacted[i]
					if !ok {
						continue
					}
					if um, ok := up.(map[string]any); ok {
						um["dial"] = replacement
					}
				}
			}
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return clamp(string(raw))
	}
	return clamp(string(b))
}

func canonicalMap(m map[string]json.RawMessage) string {
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return clamp(string(b))
}

// clamp bounds a verbatim string at a rune boundary and marks the cut.
func clamp(s string) string {
	if len(s) <= maxVerbatimBytes {
		return s
	}
	cut := maxVerbatimBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
