// Package vhosts is the model of the vhosts collector: every entry point a
// host declares in a web server or a reverse proxy (SPECS.md §6.22).
//
// One collector, five grammars. The collector is this package: it owns the
// shape of the answer, the shared budgets, the source vocabulary and the sort
// order every engine must produce. The grammars are five sibling packages —
// `internal/vhosts/nginx`, `.../apache`, `.../haproxy`, `.../caddy`,
// `.../traefik` — each of which registers a Parser from its init() and knows
// nothing about the other four.
//
// That split is not decoration. A vhost is one fact — *this host answers for
// that name on that port, forwarding to that target* — whatever parsed it, so
// five `results` keys would give the local phase five vocabularies for three
// fields to reconcile (§6.18's defect, paid once). And the model is frozen
// before the five parsers are written, so five branches can implement five
// grammars without editing one shared file (AGENTS.md).
//
// Two rules the model enforces rather than documents:
//
//   - every path a parser consults appears in Sources with an outcome, so
//     "no web server on this host" is distinguishable from "I did not look"
//     (§1.3). Files are read through a Session, and a Session records.
//   - every array is sorted and every map is iterated through sorted keys
//     (§1.6). Parsers append; Merge sorts, deduplicates and recounts.
//
// What this package deliberately does not do: evaluate a rule. Which vhost
// answers a request is a rule of each engine (nginx's wildcard precedence,
// apache's first-vhost-of-a-port, haproxy's use_backend order, caddy's route
// order, traefik's priority); the model publishes `order`, and Phase 2 owns
// the judgment (§3.1).
package vhosts

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// Engine is one web server or reverse proxy. The set is closed: a sixth engine
// is a parser package plus a keywords sub-block, and the model changes when the
// vocabulary does (SPECS.md §6.22).
type Engine string

// The five engines of §6.22, and their `servers[].engine` spelling.
const (
	EngineNginx   Engine = "nginx"
	EngineApache  Engine = "apache"
	EngineHaproxy Engine = "haproxy"
	EngineCaddy   Engine = "caddy"
	EngineTraefik Engine = "traefik"
)

// Engines lists every engine, sorted, in one place: the collector iterates it
// when it assembles its answer, and a test asserts that every engine has a
// registered parser, so a missing package cannot read as "no such server here".
var Engines = []Engine{
	EngineApache,
	EngineCaddy,
	EngineHaproxy,
	EngineNginx,
	EngineTraefik,
}

// Layer is the protocol level a declaration answers on. A haproxy `frontend`
// in `mode tcp` and an nginx `stream` server are virtual hosts with no
// hostname; `names: []` is their normal shape, not a parse failure.
type Layer string

// The closed layer vocabulary.
const (
	LayerHTTP Layer = "http"
	LayerTCP  Layer = "tcp"
	LayerUDP  Layer = "udp"
)

// NameKind says how a name matches, because five engines spell the same
// difference five ways and a consumer that re-parsed the string would be
// re-implementing five matchers to answer one question (SPECS.md §6.22).
type NameKind string

// The closed name vocabulary. `KindAny` is a bare `*` (every host); it is not
// `KindWildcardStart`, which requires a first label and therefore does not
// match a request with no dot.
const (
	KindExact         NameKind = "exact"
	KindWildcardStart NameKind = "wildcard_start" // *.example.com
	KindWildcardEnd   NameKind = "wildcard_end"   // mail.*
	KindWildcardInfix NameKind = "wildcard_infix" // app.*.example.com
	KindRegex         NameKind = "regex"          // ~^www\d+\.example\.com$
	KindDiscard       NameKind = "discard"        // nginx's `_`
	KindAny           NameKind = "any"            // *
)

// TargetKind says what a backend target is, never what it resolves to: no
// hostname is ever resolved by the probe (§6.22, §8).
type TargetKind string

// The closed target vocabulary.
const (
	TargetStatic   TargetKind = "static"   // an address literal: 127.0.0.1:3000
	TargetHostname TargetKind = "hostname" // a name we did not resolve: app:8080
	TargetUpstream TargetKind = "upstream" // a group the engine resolves: balancer://x, backend name
	TargetDynamic  TargetKind = "dynamic"  // a socket: unix:/run/app.sock
	TargetTemplate TargetKind = "template" // contains ${...} or an env reference
	TargetUnknown  TargetKind = "unknown"
)

// TLSMode distinguishes terminating a connection from routing it on SNI. A
// passthrough entry says the certificate is not on this host, which is a fact
// a reader looking for a key file must not have to infer from an absence.
type TLSMode string

// The closed TLS-mode vocabulary.
const (
	TLSModeTermination TLSMode = "termination"
	TLSModePassthrough TLSMode = "passthrough"
)

// ManagedBy names who renews a certificate, when the declaration says so.
const (
	ManagedACME     = "acme"
	ManagedInternal = "internal"
)

// Source families of sources[]. Every engine here reads files only — §6.22's
// first cut carries no exec — so a vhosts source is always a configuration
// file, and the runtime half of the finding belongs to network §6.9 and
// processes §6.17.
const SourceConfig = "config"

// DefaultInstance names the one instance an engine has on a host: its config
// root. §6.22 allows a unit name or a container id instead, which is how a
// container interior (§6.18) would publish the same declarations without
// colliding with the host's rows.
const DefaultInstance = "system"

// Server is one engine's configuration root on this host, and the foreign key
// the two other arrays point at.
type Server struct {
	// ID is `<engine>:<instance>`, the value virtual_hosts[].server carries.
	ID string `json:"id"`
	// Engine is the server product.
	Engine Engine `json:"engine"`
	// Instance is the config root, a unit name or a container id.
	Instance string `json:"instance"`
	// Layout is the packaging, for the two engines whose file layout differs
	// between distributions: debian|rhel|upstream|unknown, null elsewhere.
	Layout *string `json:"layout"`
	// ConfigPaths is every file this instance was read from, sorted.
	ConfigPaths []string `json:"config_paths"`
	// Outcome is the least successful answer among those files.
	Outcome Outcome `json:"outcome"`
	// Declarations is how many virtual_hosts[] rows carry this server.
	Declarations int `json:"declarations"`
}

// VirtualHost is one entry point, as declared.
type VirtualHost struct {
	// Server is the server row this declaration belongs to.
	Server string `json:"server"`
	// Kind is the engine's own word: server, virtualhost, frontend, listen,
	// site, router. Publishing the engine's word keeps the audit greppable
	// against the file a human then opens.
	Kind string `json:"kind"`
	// Layer is http, tcp or udp.
	Layer Layer `json:"layer"`
	// Names is sorted by value; [] is normal (a catch-all default, an L4
	// frontend).
	Names []Name `json:"names"`
	// Listen is sorted by (address, port, proto, socket).
	Listen []Listen `json:"listen"`
	// TLS is null when the declaration says nothing about TLS, which is not
	// the same as "no TLS": runtime TLS is not a file fact (§6.22).
	TLS *TLS `json:"tls"`
	// Backends is sorted by target: where traffic goes.
	Backends []Backend `json:"backends"`
	// Root is the document root, null for a proxy or an L4 entry.
	Root *string `json:"root"`
	// Rules is sorted by (kind, verbatim): what decides, never evaluated.
	Rules []Rule `json:"rules"`
	// Order is the declaration index within its listen group. It is a fact,
	// not a precedence: the winner is each engine's rule and Phase 2's
	// judgment (§6.22).
	Order int `json:"order"`
	// Enabled is tri-state: true read through the path the engine loads,
	// false exists in a disabled tree nothing loads, null we cannot tell
	// because the activation path is not a file we may read.
	Enabled *bool `json:"enabled"`
	// Condition is an enclosing conditional section (IfModule mod_ssl.c,
	// IfDefine ...), published and never folded into Enabled.
	Condition *string `json:"condition"`
	// Origin points at the declaration's opening line.
	Origin Origin `json:"origin"`
}

// Name is one hostname a vhost answers for, with the matcher it uses.
type Name struct {
	Value string   `json:"value"`
	Kind  NameKind `json:"kind"`
}

// Listen is one address a vhost claims.
type Listen struct {
	// Address is "*" for the wildcard, an address literal, or a name the
	// engine writes there.
	Address string `json:"address"`
	// Port is null when the listener is a socket or the port is not a number:
	// a 0 would read as a port and be wrong (AGENTS.md rule 7).
	Port *int `json:"port"`
	// Proto is the transport the engine declares, tcp or udp.
	Proto string `json:"proto"`
	// TLS is true when the declaration puts TLS on this listener. It says
	// nothing about which certificate is served.
	TLS bool `json:"tls"`
	// Default is the engine's default-vhost fact (first vhost of a port for
	// apache, default_server for nginx), not a routing verdict.
	Default bool `json:"default"`
	// Socket is a socket path when the listener is one: "unix:/run/app.sock",
	// "abns@x", "fd@12". Never carries a query string.
	Socket *string `json:"socket"`
	// Name is a listener name the engine gives it (haproxy bind name, traefik
	// entryPoint).
	Name *string `json:"name"`
	// Raw is the declaration verbatim, as a human would grep it.
	Raw string `json:"raw"`
}

// TLS is the TLS declaration of a vhost. It publishes a certificate *path* and
// a Stat on the key, never a byte of either (§6.22, §6.15's rule).
type TLS struct {
	Mode TLSMode `json:"mode"`
	// Certificate is the configured certificate path, verbatim.
	Certificate *string `json:"certificate"`
	// KeyPresent is a Stat on the configured key path; null when the
	// declaration names no key (a combined PEM, or no key at all).
	KeyPresent *bool `json:"key_present"`
	// MinVersion is the floor the declaration states, when it states one.
	MinVersion *string `json:"min_version"`
	// ManagedBy names who renews the certificate, when the file says so.
	ManagedBy *string `json:"managed_by"`
}

// Backend is where traffic goes. Conditions are the verbatim matchers in force
// (`location /app`, an ACL name, a path regex); the rule that defines them
// lives once in Rules, never in both arrays.
type Backend struct {
	Target     string     `json:"target"`
	TargetKind TargetKind `json:"target_kind"`
	Conditions []string   `json:"conditions"`
	// Credentials reports that the target carried a userinfo part. The
	// credential itself is redacted in Target and Verbatim.
	Credentials bool   `json:"credentials"`
	Verbatim    string `json:"verbatim"`
}

// Rule is one matcher, published verbatim and never evaluated.
type Rule struct {
	Kind     string  `json:"kind"`
	Name     *string `json:"name"`
	Verbatim string  `json:"verbatim"`
}

// Provider is one traefik provider. Empty for every other engine, which is why
// it lives in the shared model rather than in the traefik package: the array's
// presence in the answer is the collector's contract.
type Provider struct {
	Server     string   `json:"server"`
	Type       string   `json:"type"`
	Observable bool     `json:"observable"`
	Endpoints  []string `json:"endpoints"`
	Detail     *string  `json:"detail"`
}

// Origin is where a declaration was read, for the human who has to open the
// file. Path is the path we read through, Realpath the symlink target — the
// enabled row and the disabled row of one Debian site differ only in these two
// fields (§6.22).
type Origin struct {
	// Path is root-relative without a leading slash, the payload's spelling.
	Path string `json:"path"`
	// Realpath is the symlink target, null when the file is not a link.
	Realpath *string `json:"realpath"`
	// Line is the declaration's opening line, null when the source is not a
	// line-oriented file (caddy's autosave.json).
	Line *int `json:"line"`
}

// Data is the collector's payload. Every array is always present: `{}` would
// read as a successful empty answer and `null` as a collector that produced
// nothing (§3).
type Data struct {
	Servers      []Server      `json:"servers"`
	VirtualHosts []VirtualHost `json:"virtual_hosts"`
	Providers    []Provider    `json:"providers"`
	Sources      []Source      `json:"sources"`
}

// Parser is what one engine package implements. It reads through the Session it
// is handed — never through the filesystem directly — so the shared budgets and
// the sources[] rows are the model's, not each parser's opinion.
//
// Collect is called once per host, after NewSession, and publishes through
// s.AddServer / s.AddVirtualHost / s.AddProvider. Two calls in one audit would
// double every row, so nothing in the engine calls it twice.
type Parser interface {
	// Engine is the engine this parser answers for.
	Engine() Engine
	// Collect publishes this host's declarations for the engine.
	Collect(ctx *engine.Context, s *Session)
}

var parsers = map[Engine]Parser{}

// Register adds a parser to the model. Parser packages call it from init();
// registering twice is a programming error, exactly as engine.Register says: it
// would make the audit depend on import order.
func Register(p Parser) {
	if p == nil {
		panic("vhosts: Register(nil)")
	}
	e := p.Engine()
	if e == "" {
		panic("vhosts: parser with an empty engine")
	}
	if !knownEngine(e) {
		panic(fmt.Sprintf("vhosts: parser for unknown engine %q", e))
	}
	if _, dup := parsers[e]; dup {
		panic(fmt.Sprintf("vhosts: parser for %q registered twice", e))
	}
	parsers[e] = p
}

// Parsers returns the registered parsers in engine order, so the collector's
// answer does not depend on import order (§1.6).
func Parsers() []Parser {
	out := make([]Parser, 0, len(parsers))
	for _, e := range Engines {
		if p, ok := parsers[e]; ok {
			out = append(out, p)
		}
	}
	return out
}

func knownEngine(e Engine) bool {
	for _, k := range Engines {
		if k == e {
			return true
		}
	}
	return false
}

// ClassifyName maps a name as written onto the closed matcher vocabulary.
//
// It lives in the model, not in a parser, because the difference it encodes is
// the same difference in every engine: a name with a wildcard in the first
// label, one with a wildcard in the last, a regex, nginx's discard name and a
// bare `*` do not match the same requests. One implementation, five callers.
func ClassifyName(value string) NameKind {
	v := strings.TrimSpace(value)
	switch {
	case v == "":
		return KindAny
	case v == "_":
		return KindDiscard
	case v == "*", v == "*.":
		// A bare wildcard. "*." alone has no suffix to match, so it is the
		// same "every name" as "*" rather than an exact string that never
		// matches.
		return KindAny
	case strings.HasPrefix(v, "~"), strings.HasPrefix(v, "^"):
		// nginx writes `~^...`, traefik rules carry `HostRegexp(...)`; a
		// leading ~ or ^ is a regex in every engine that accepts one here.
		return KindRegex
	}
	switch {
	case strings.HasPrefix(v, "*."):
		return KindWildcardStart
	case strings.HasSuffix(v, ".*"):
		return KindWildcardEnd
	case strings.Contains(v, "*"):
		return KindWildcardInfix
	}
	return KindExact
}

// SortNames sorts and deduplicates names by value, keeping the first kind seen
// for a value (two engines spell the same name the same way, so a conflict
// would be a parser bug, not a host fact).
func SortNames(in []Name) []Name {
	out := make([]Name, 0, len(in))
	seen := map[string]bool{}
	for _, n := range in {
		if n.Value == "" {
			continue
		}
		if seen[n.Value] {
			continue
		}
		seen[n.Value] = true
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// Ptr returns a pointer to a copy of v. Fields are pointers where absent and
// zero are different facts (§1.3), and a parser writing `vhosts.Ptr(443)` reads
// better than a local helper repeated in five packages.
func Ptr[T any](v T) *T { return &v }
