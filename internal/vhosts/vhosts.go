// Package vhosts is the shared model of the `vhosts` collector (SPECS.md
// §6.22): one vocabulary for the three questions every web server answers —
// which socket an entry point claims, which names it answers for, and where it
// forwards traffic.
//
// The model is deliberately frozen before the first parser. Five engines
// spell those three fields five ways, and a model that drifts with the first
// parser forces the other four to be rewritten. So this file holds only what
// the five share:
//
//   - the data shapes published in `data`, with their closed vocabularies;
//   - the read-only environment and its budgets (§1.4);
//   - the `Parser` interface, and the registry each engine package fills from
//     its own `init()` (the `internal/collect` pattern, one level down).
//
// What it does not hold is grammar. A parser owns its tokenizer, its include
// resolution and its own reading of the engine's activation path; the platform
// owns the budget, the source ledger, and the assembly of `servers[]` and
// `virtual_hosts[]` from the rows the parsers produced.
package vhosts

import (
	"errors"

	"github.com/athoune/perquisition/internal/outcomes"
)

// The engines, in the order their parsers are reported. The list is closed:
// Phase 2 branches on `servers[].engine`, so a new value is a schema decision.
const (
	EngineNginx   = "nginx"
	EngineApache  = "apache"
	EngineHaproxy = "haproxy"
	EngineCaddy   = "caddy"
	EngineTraefik = "traefik"
)

// Layers. An nginx `stream` server, a haproxy `mode tcp` frontend and an
// `ssl_preread` SNI router answer on a socket without an HTTP hostname, and
// `names: []` is their normal shape (SPECS.md §6.22).
const (
	LayerHTTP = "http"
	LayerTCP  = "tcp"
	LayerUDP  = "udp"
)

// Name kinds. The normalisation is the point of `names[]`: a consumer must
// not re-implement five matchers to tell `*.example.com` from `mail.*`.
//
//   - exact: one literal name;
//   - wildcard_start: `*.example.com`, a wildcard in the first label;
//   - wildcard_end: `mail.*`, a wildcard in the last label;
//   - leading_dot: `.example.com`, which every engine reading this spells
//     differently and which matches the bare domain *and* its subdomains —
//     a wider claim than `*.example.com`, hence its own kind;
//   - regex: a regular expression in the engine's own dialect;
//   - discard: `_` (nginx) and `_default_` (apache), names no request matches;
//   - any: `*`, a site that answers for whatever arrives (caddy's catch-all
//     address, and the only spelling that means "everything" rather than "the
//     literal asterisk");
//   - mask: a wildcard that is not at a label edge (`app*.example.com`),
//     which apache's ServerAlias accepts and none of the three above describe.
const (
	NameExact         = "exact"
	NameWildcardStart = "wildcard_start"
	NameWildcardEnd   = "wildcard_end"
	NameLeadingDot    = "leading_dot"
	NameRegex         = "regex"
	NameDiscard       = "discard"
	NameAny           = "any"
	NameMask          = "mask"
)

// Target kinds of `backends[]`. No hostname is ever resolved (§8): `app:8080`
// stays a hostname and `127.0.0.1:3000` stays static.
const (
	TargetStatic   = "static"
	TargetHostname = "hostname"
	TargetUpstream = "upstream"
	TargetDynamic  = "dynamic"
	TargetTemplate = "template"
	TargetUnknown  = "unknown"
)

// TLS modes. `passthrough` says the certificate is not on this host: an
// `ssl_preread` block routes on SNI without terminating, and a reader looking
// for a key file would otherwise conclude the audit missed one.
const (
	TLSModeTermination = "termination"
	TLSModePassthrough = "passthrough"
)

// Outcomes of `sources[]`, the closed vocabulary §6.13 defined and this
// collector reuses. `unparsable` covers our own truncated read too: the file
// was read, but not completely, and the detail names the budget (AGENTS.md 8 —
// a limit of ours is never dressed as a property of the host). The values are
// owned by internal/outcomes.
const (
	OutcomeRead         = outcomes.Read
	OutcomeAbsent       = outcomes.Absent
	OutcomeDenied       = outcomes.Denied
	OutcomeUnparsable   = outcomes.Unparsable
	OutcomeNotAttempted = outcomes.NotAttempted
	OutcomeFailed       = outcomes.Failed
)

// OutcomeOf classifies the error of one read against the audited tree. A budget
// sentinel is `not_attempted`: the tier was skipped by our own cap, not by the
// host. Everything else is internal/outcomes' mapping.
func OutcomeOf(err error) string {
	if errors.Is(err, ErrBudget) {
		return OutcomeNotAttempted
	}
	return outcomes.Of(err)
}

// Who renews a certificate. `managed_by` is null when the configuration does
// not say, which is the honest default rather than a guess.
const (
	ManagedACME     = "acme"
	ManagedInternal = "internal"
)

// The engines' own words for a declaration block, published as `kind`. They are
// provenance for a human opening the file, not a normalized category: the
// normalized fields are Layer, Names and Listen.
const (
	KindServer      = "server"      // nginx `server {}`, caddy `apps.http.servers.*`
	KindVirtualHost = "virtualhost" // apache `<VirtualHost>`
	KindFrontend    = "frontend"    // haproxy `frontend`
	KindListen      = "listen"      // haproxy `listen`
	KindSite        = "site"        // caddy site block
	KindRouter      = "router"      // traefik `router`
)

// InstanceSystem is the instance id of a host-wide configuration file.
const InstanceSystem = "system"

// The source families. `config` is a file in the audited tree and is the only
// one most engines publish; `systemd` names the unit that holds the activation
// list (`-f`, a static provider) which §6.1 refuses to publish — the row is the
// evidence behind an `enabled: null` (§6.22).
const (
	SourceConfig  = "config"
	SourceSystemd = "systemd"
)

// Data is the collector's payload. Every slice is initialised by the platform:
// an omitted array reads as "not collected", which is the silence §1.3 bans.
type Data struct {
	// Servers is the per-engine instance list, sorted by (engine, instance).
	Servers []Server `json:"servers"`
	// VirtualHosts is every declaration the instances published, sorted by
	// (server, order, origin.path, origin.line).
	VirtualHosts []VirtualHost `json:"virtual_hosts"`
	// Providers is traefik's provider table; [] for every other engine.
	Providers []Provider `json:"providers"`
	// Sources is every path consulted, sorted by (source, path).
	Sources []Source `json:"sources"`
}

// Server is one configuration root of one engine.
type Server struct {
	// ID is `<engine>:<instance>`, the foreign key of virtual_hosts[].
	ID string `json:"id"`
	// Engine is one of the engine constants.
	Engine string `json:"engine"`
	// Instance is the config root, unit name or container id. This collector
	// reads the host root only, so it is "system" today (SPECS.md §6.22 scope).
	Instance string `json:"instance"`
	// Layout is nginx/apache packaging (debian|rhel|upstream|unknown) and null
	// for the other three engines.
	Layout *string `json:"layout"`
	// ConfigPaths is every file this instance was read from, root-relative and
	// sorted, as §6.22's example spells it (`etc/nginx/nginx.conf`).
	ConfigPaths []string `json:"config_paths"`
	// Outcome is the §6.13 vocabulary for the instance as a whole.
	Outcome string `json:"outcome"`
	// Declarations is the number of rows published for this instance.
	Declarations int `json:"declarations"`
}

// VirtualHost is one declared entry point.
type VirtualHost struct {
	// Server is the owning Server.ID.
	Server string `json:"server"`
	// Kind is the engine's own word: server|virtualhost|frontend|listen|site|
	// router.
	Kind string `json:"kind"`
	// Layer is http|tcp|udp.
	Layer string `json:"layer"`
	// Names is in declaration order, never sorted: nginx evaluates regex
	// server names in file order, so sorting the array would publish a
	// different matcher than the one configured (§1.6 wants determinism, and
	// parse order is deterministic).
	Names []Name `json:"names"`
	// Listen is sorted by (address, port, proto, socket).
	Listen []Listen `json:"listen"`
	// TLS is null when the entry point is plain text or the engine declares no
	// certificate; a stream SNI router gets mode "passthrough".
	TLS *TLS `json:"tls"`
	// Backends is sorted by target.
	Backends []Backend `json:"backends"`
	// Root is the document root; null for a proxy or an L4 entry.
	Root *string `json:"root"`
	// Rules is what decides, sorted by (kind, verbatim). A rule appears here
	// once, under the name it defines; the backend that references it is in
	// backends[] (§6.22: one line, one home).
	Rules []Rule `json:"rules"`
	// Order is the declaration index within its first listen group, in
	// inclusion and parse order. It is a fact, not a precedence.
	Order int `json:"order"`
	// Enabled is tri-state: true when read through the path the engine loads,
	// false when it exists in a disabled tree nothing loads, null when the
	// activation path is not a file this collector may read.
	Enabled *bool `json:"enabled"`
	// Condition is published, never folded into Enabled ("IfModule mod_ssl.c").
	Condition *string `json:"condition"`
	// Origin points a human at the declaration's opening line.
	Origin Origin `json:"origin"`
}

// Name is one hostname matcher, normalised across engines.
type Name struct {
	Value string `json:"value"`
	Kind  string `json:"kind"`
}

// Listen is one claimed socket.
type Listen struct {
	// Address is the bind address as written; "*" when the declaration names
	// only a port. Wildcards and literals are never merged.
	Address string `json:"address"`
	// Port is null for a unix socket, a port range or an address we could not
	// split — the raw spelling carries the fact.
	Port *int `json:"port"`
	// Proto is tcp|udp.
	Proto string `json:"proto"`
	// TLS reports whether this listener terminates TLS.
	TLS bool `json:"tls"`
	// Default is default_server, or the first vhost of the port when no vhost
	// claims the default.
	Default bool `json:"default"`
	// Socket is "unix:/run/x.sock" and the like; null for an inet socket.
	Socket *string `json:"socket"`
	// Name is haproxy's bind name or traefik's entryPoint; null elsewhere.
	Name *string `json:"name"`
	// Raw is the declaration as re-serialised from its tokens.
	Raw string `json:"raw"`
}

// TLS is what the declaration says about transport security.
type TLS struct {
	// Mode is termination|passthrough.
	Mode string `json:"mode"`
	// Certificate is the configured path, verbatim; null when the engine
	// configures none (a passthrough router) or the path is computed.
	Certificate *string `json:"certificate"`
	// KeyPresent is a Stat on the key path, never a read: true when it
	// resolves, false when it does not, null when the probe was refused or the
	// path is not a literal.
	KeyPresent *bool `json:"key_present"`
	// MinVersion is the lowest configured protocol version, verbatim.
	MinVersion *string `json:"min_version"`
	// ManagedBy is acme|internal|null: who renews the certificate. Null means
	// the configuration does not say, which is the honest default.
	ManagedBy *string `json:"managed_by"`
}

// Backend is where traffic goes. The rule that decides is in rules[].
type Backend struct {
	Target string `json:"target"`
	// TargetKind is static|hostname|upstream|dynamic|template|unknown.
	TargetKind string `json:"target_kind"`
	// Conditions are the verbatim matchers in force, outermost first
	// ("location /app"). Empty for a vhost-wide target.
	Conditions []string `json:"conditions"`
	// Credentials reports that the target carried userinfo. The value is
	// redacted before publication (§6.22 secrets).
	Credentials bool `json:"credentials"`
	// Verbatim is the directive as re-serialised from its tokens, with the
	// credential redacted if it had one.
	Verbatim string `json:"verbatim"`
}

// Rule is a directive that decides traffic, published verbatim and never
// evaluated (§3.1: no join, no verdict).
type Rule struct {
	Kind     string  `json:"kind"`
	Name     *string `json:"name"`
	Verbatim string  `json:"verbatim"`
}

// Origin is where a declaration was read.
type Origin struct {
	// Path is the path it was read through (a symlink stays visible here).
	Path string `json:"path"`
	// Realpath is the canonical in-root path, which is what deduplicates
	// `sites-enabled/app` and `sites-available/app`.
	Realpath string `json:"realpath"`
	Line     int    `json:"line"`
}

// Provider is one traefik dynamic-configuration provider. §6.22 publishes a
// provider it cannot read as a gap, never as an empty list.
type Provider struct {
	Server     string   `json:"server"`
	Type       string   `json:"type"`
	Observable bool     `json:"observable"`
	Endpoints  []string `json:"endpoints"`
	Detail     string   `json:"detail"`
}

// Source is one consulted path. A source that could not answer keeps its
// outcome: "there is nothing here" and "I did not look" are different
// findings (§1.3).
type Source struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// Ptr returns a pointer to v, so a parser can publish a tri-state without a
// local variable per field.
func Ptr[T any](v T) *T { return &v }
