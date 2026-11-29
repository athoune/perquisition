package traefik

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/vhosts"
)

// staticConfig is the part of traefik.yml this collector can act on: which
// entry points exist and which providers are declared. Everything else in the
// static file belongs to §6.10 (the package), §6.1 (the unit) or the operator.
type staticConfig struct {
	EntryPoints map[string]yaml.Node `yaml:"entryPoints"`
	Providers   map[string]yaml.Node `yaml:"providers"`
}

type entryPointConfig struct {
	Address string `yaml:"address"`
	// AsDefault marks the entry points an HTTP/TCP router is attached to when
	// it names none. When no entry point carries it, the default is every
	// entry point of the layer; when one does, the default is only the marked
	// ones — traefik's own rule, applied here rather than guessed.
	AsDefault bool `yaml:"asDefault"`
	HTTP      *struct {
		TLS *struct {
			CertResolver string `yaml:"certResolver"`
		} `yaml:"tls"`
	} `yaml:"http"`
}

// providerConfig is the union of the options this collector reads from a
// provider block. Endpoint and Endpoints are nodes because both accept a
// scalar or a list depending on the provider, and a decode failure there must
// not turn the whole static file into `unparsable`.
type providerConfig struct {
	Filename  string    `yaml:"filename"`
	Directory string    `yaml:"directory"`
	Endpoint  yaml.Node `yaml:"endpoint"`
	Endpoints yaml.Node `yaml:"endpoints"`
}

func (pc providerConfig) endpoints() []string {
	if out := stringList(pc.Endpoints); len(out) > 0 {
		return out
	}
	if out := stringList(pc.Endpoint); len(out) > 0 {
		return out
	}
	return nil
}

func stringList(n yaml.Node) []string {
	switch n.Kind {
	case yaml.SequenceNode:
		out := make([]string, 0, len(n.Content))
		for _, item := range n.Content {
			var s string
			if err := item.Decode(&s); err == nil && s != "" {
				out = append(out, s)
			}
		}
		return out
	case yaml.ScalarNode:
		var s string
		if err := n.Decode(&s); err == nil && s != "" {
			return []string{s}
		}
	}
	return nil
}

// dynamicConfig is the file provider's dynamic configuration. One struct is
// enough for the three layers: traefik uses the same router and service shape
// for http, tcp and udp, minus the fields a layer does not have.
type dynamicConfig struct {
	HTTP *httpSection `yaml:"http"`
	TCP  *l4Section   `yaml:"tcp"`
	UDP  *l4Section   `yaml:"udp"`
	TLS  *tlsSection  `yaml:"tls"`
}

type httpSection struct {
	Routers  map[string]routerConfig  `yaml:"routers"`
	Services map[string]serviceConfig `yaml:"services"`
}

type l4Section struct {
	Routers  map[string]routerConfig  `yaml:"routers"`
	Services map[string]serviceConfig `yaml:"services"`
}

type routerConfig struct {
	Rule        string     `yaml:"rule"`
	EntryPoints []string   `yaml:"entryPoints"`
	Service     string     `yaml:"service"`
	Middlewares []string   `yaml:"middlewares"`
	Priority    *int       `yaml:"priority"`
	TLS         *routerTLS `yaml:"tls"`
}

type routerTLS struct {
	// CertResolver names the resolver that renews the material: acme in
	// practice, and published as such rather than as a certificate path, because
	// the file is beside the ACME store (§6.22, Secrets: acme.json is never read).
	CertResolver string `yaml:"certResolver"`
	// Passthrough is a TCP router forwarding the ClientHello without
	// terminating: the certificate is not on this host.
	Passthrough bool   `yaml:"passthrough"`
	Options     string `yaml:"options"`
}

type serviceConfig struct {
	LoadBalancer *lbConfig        `yaml:"loadBalancer"`
	Weighted     *weightedConfig  `yaml:"weighted"`
	Mirroring    *mirroringConfig `yaml:"mirroring"`
	Failover     *failoverConfig  `yaml:"failover"`
}

type lbConfig struct {
	Servers []lbServer `yaml:"servers"`
}

type lbServer struct {
	URL     string `yaml:"url"`
	Address string `yaml:"address"`
}

type namedService struct {
	Name string `yaml:"name"`
}

type weightedConfig struct {
	Services []namedService `yaml:"services"`
}

type mirroringConfig struct {
	Service string         `yaml:"service"`
	Mirrors []namedService `yaml:"mirrors"`
}

type failoverConfig struct {
	Service  string `yaml:"service"`
	Fallback string `yaml:"fallback"`
}

type tlsSection struct {
	Options map[string]struct {
		MinVersion string `yaml:"minVersion"`
	} `yaml:"options"`
}

// docFile is one dynamic file, its parsed document and the line each router
// declaration opens on.
type docFile struct {
	path  string
	doc   dynamicConfig
	lines map[string]map[string]int
}

// buildHosts merges every dynamic file of the provider the way traefik does —
// services and tls options are instance-wide, routers are not — and then walks
// the declarations in file order, which is the parse order `order` reports.
func (r *run) buildHosts() {
	services := make(map[string]map[string]serviceConfig, 3)
	for _, f := range r.docFiles {
		for layer, m := range map[string]map[string]serviceConfig{
			vhosts.LayerHTTP: servicesOf(f.doc.HTTP),
			vhosts.LayerTCP:  servicesOfL4(f.doc.TCP),
			vhosts.LayerUDP:  servicesOfL4(f.doc.UDP),
		} {
			if len(m) == 0 {
				continue
			}
			if services[layer] == nil {
				services[layer] = make(map[string]serviceConfig, len(m))
			}
			for name, svc := range m {
				if _, dup := services[layer][name]; dup {
					// Traefik rejects a duplicate declaration; publishing the
					// first and keeping the second file in sources[] is the
					// honest split — arbitrating would be a judgement (§3.1).
					continue
				}
				services[layer][name] = svc
			}
		}
	}

	for _, f := range r.docFiles {
		if f.doc.HTTP != nil {
			r.buildSection(f, vhosts.LayerHTTP, f.doc.HTTP.Routers, services[vhosts.LayerHTTP])
		}
		if f.doc.TCP != nil {
			r.buildSection(f, vhosts.LayerTCP, f.doc.TCP.Routers, services[vhosts.LayerTCP])
		}
		if f.doc.UDP != nil {
			r.buildSection(f, vhosts.LayerUDP, f.doc.UDP.Routers, services[vhosts.LayerUDP])
		}
	}
}

// buildSection turns one layer's routers into virtual hosts, in declaration
// order. Traefik declares routers as a mapping, so the order is the line each
// key opens on — a fact, not a precedence.
func (r *run) buildSection(f docFile, layer string, routers map[string]routerConfig, services map[string]serviceConfig) {
	lines := f.lines[layer]
	names := sortedKeys(routers)
	sort.Slice(names, func(i, j int) bool {
		if lines[names[i]] != lines[names[j]] {
			return lines[names[i]] < lines[names[j]]
		}
		return names[i] < names[j]
	})

	for _, name := range names {
		r.addHost(f, layer, name, routers[name], services)
	}
}

func (r *run) addHost(f docFile, layer, name string, rc routerConfig, services map[string]serviceConfig) {
	if len(r.inst.Declarations) >= r.scope.Budget().MaxDeclarations {
		// Our cap, named as ours: the host is not at fault (AGENTS.md rule 8).
		if !r.declarationBudget {
			r.declarationBudget = true
			r.addProblem(engine.CodeBudget, fmt.Sprintf(
				"more than %d declarations in the traefik configuration; the tail was not published (this probe's cap, keywords.vhosts.max_declarations)",
				r.scope.Budget().MaxDeclarations))
		}
		return
	}

	entryPoints := r.entryPointsFor(layer, rc)
	host := vhosts.VirtualHost{
		Server:   serverID,
		Kind:     "router",
		Layer:    layer,
		Names:    namesFromRule(rc.Rule),
		Listen:   r.listensFor(rc, entryPoints),
		TLS:      r.tlsFor(layer, rc, entryPoints),
		Backends: r.backendsFor(layer, rc, services),
		// A reverse proxy serves no document root.
		Root: nil,
		// `true` from the file provider: the directory we read is the one the
		// static configuration names, so the loader reaches these declarations.
		Enabled: vhosts.Ptr(true),
		// No `<IfModule>` in this grammar: a router is declared or it is not.
		Condition: nil,
		Rules:     rulesFor(name, rc),
		Order:     r.nextOrder(layer, entryPoints),
		Origin: vhosts.Origin{
			Path: vhosts.RelativePath(f.path),
			Line: linesOf(f.lines, layer, name),
		},
	}
	if real, err := r.scope.Root().Canonical(f.path); err == nil && real != f.path {
		host.Origin.Realpath = real
	}
	r.inst.Declarations = append(r.inst.Declarations, host)
}

func linesOf(lines map[string]map[string]int, layer, name string) int {
	if lines == nil {
		return 0
	}
	return lines[layer][name]
}

// entryPointsFor returns the entry points a router is attached to. A router
// that names none uses traefik's default list: the entry points marked
// `asDefault`, or every entry point of its protocol family when none is marked.
// That is the engine's documented rule, applied rather than guessed — and it is
// why an HTTP router can legitimately listen on a socket somebody named `tcp`.
func (r *run) entryPointsFor(layer string, rc routerConfig) []string {
	if len(rc.EntryPoints) > 0 {
		out := append([]string{}, rc.EntryPoints...)
		sort.Strings(out)
		return out
	}
	udp := layer == vhosts.LayerUDP
	out := make([]string, 0, len(r.entryPoints))
	for name, ep := range r.entryPoints {
		if (ep.proto == "udp") != udp {
			continue
		}
		if r.hasDefaultEntry && !ep.asDefault {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (r *run) listensFor(rc routerConfig, entryPoints []string) []vhosts.Listen {
	out := make([]vhosts.Listen, 0, len(entryPoints))
	for _, name := range entryPoints {
		ep, known := r.entryPoints[name]
		listen := vhosts.Listen{
			Address: "*",
			Port:    nil,
			Proto:   "tcp",
			TLS:     rc.TLS != nil,
			Default: false,
			Socket:  nil,
			Name:    vhosts.Ptr(name),
			Raw:     name,
		}
		if known {
			listen.Address = ep.address
			listen.Port = ep.port
			listen.Proto = ep.proto
			listen.TLS = ep.tls || rc.TLS != nil
			listen.Raw = ep.raw
		}
		// An entry point the static file does not define may come from the
		// command line (§6.1): the name is the declaration, the address and port
		// stay null rather than guessed.
		out = append(out, listen)
	}
	return out
}

// nextOrder is the declaration index within its listen group (§6.22: a fact,
// not a precedence).
func (r *run) nextOrder(layer string, entryPoints []string) int {
	key := layer + "\x00" + strings.Join(entryPoints, ",")
	n := r.order[key]
	r.order[key] = n + 1
	return n
}

// tlsFor reports only what the declaration says. Traefik's built-in default
// minimum version is deliberately not published: it is a property of a traefik
// release, not of this host, and it would be wrong the day it changes.
func (r *run) tlsFor(layer string, rc routerConfig, entryPoints []string) *vhosts.TLS {
	if rc.TLS != nil {
		tls := &vhosts.TLS{Mode: vhosts.TLSModeTermination}
		if layer != vhosts.LayerHTTP && rc.TLS.Passthrough {
			tls.Mode = vhosts.TLSModePassthrough
		}
		if rc.TLS.CertResolver != "" {
			tls.ManagedBy = vhosts.Ptr(vhosts.ManagedACME)
		}
		tls.MinVersion = r.minVersion(rc.TLS.Options)
		return tls
	}

	// An entry point may turn TLS on for every router attached to it, with its
	// own resolver: that is a declaration we read, not an inference.
	for _, name := range entryPoints {
		if ep, ok := r.entryPoints[name]; ok && ep.tls {
			tls := &vhosts.TLS{Mode: vhosts.TLSModeTermination, MinVersion: r.minVersion("")}
			if ep.certResolver != "" {
				tls.ManagedBy = vhosts.Ptr(vhosts.ManagedACME)
			}
			return tls
		}
	}

	// A TCP router matching on SNI without a tls block routes on the
	// ClientHello and forwards it untouched: no certificate on this host.
	if layer != vhosts.LayerHTTP && hasSNIMatcher(rc.Rule) {
		return &vhosts.TLS{Mode: vhosts.TLSModePassthrough}
	}
	return nil
}

// minVersion resolves the declared `tls.options` of a router. A named option
// does not inherit from `default` — traefik's own rule — so a named option
// without a minVersion publishes null.
func (r *run) minVersion(option string) *string {
	if option != "" {
		if v, ok := r.tlsOptions[option]; ok && v != "" {
			return vhosts.Ptr(v)
		}
		return nil
	}
	if v, ok := r.tlsOptions["default"]; ok && v != "" {
		return vhosts.Ptr(v)
	}
	return nil
}

func (r *run) backendsFor(layer string, rc routerConfig, services map[string]serviceConfig) []vhosts.Backend {
	if rc.Service == "" {
		return []vhosts.Backend{}
	}
	verbatimRule := rc.Rule

	svc, ok := services[rc.Service]
	if !ok {
		// A service this provider does not declare: it may live in another
		// provider (docker labels, the API). The reference is the fact.
		return []vhosts.Backend{{
			Target:     rc.Service,
			TargetKind: vhosts.TargetUnknown,
			Conditions: conditions(verbatimRule),
			Verbatim:   rc.Service,
		}}
	}

	if svc.LoadBalancer != nil {
		out := make([]vhosts.Backend, 0, len(svc.LoadBalancer.Servers))
		for _, server := range svc.LoadBalancer.Servers {
			raw := server.URL
			if layer != vhosts.LayerHTTP {
				raw = server.Address
			}
			if raw == "" {
				continue
			}
			target, kind, credentials := publishTarget(raw)
			out = append(out, vhosts.Backend{
				Target:      target,
				TargetKind:  kind,
				Conditions:  conditions(verbatimRule),
				Credentials: credentials,
				Verbatim:    target,
			})
		}
		return out
	}

	// Weighted, mirroring and failover name other services. The reference is
	// what the router reaches; the referenced service's servers are its own
	// declaration, and resolving the chain here would be re-implementing
	// traefik's wiring — the same line §6.22 draws for `use_backend`.
	out := []vhosts.Backend{}
	for _, ref := range serviceRefs(svc) {
		out = append(out, vhosts.Backend{
			Target:     ref,
			TargetKind: vhosts.TargetUpstream,
			Conditions: conditions(verbatimRule),
			Verbatim:   ref,
		})
	}
	return out
}

func serviceRefs(svc serviceConfig) []string {
	var out []string
	switch {
	case svc.Weighted != nil:
		for _, s := range svc.Weighted.Services {
			if s.Name != "" {
				out = append(out, s.Name)
			}
		}
	case svc.Mirroring != nil:
		if svc.Mirroring.Service != "" {
			out = append(out, svc.Mirroring.Service)
		}
		for _, m := range svc.Mirroring.Mirrors {
			if m.Name != "" {
				out = append(out, m.Name)
			}
		}
	case svc.Failover != nil:
		if svc.Failover.Service != "" {
			out = append(out, svc.Failover.Service)
		}
		if svc.Failover.Fallback != "" {
			out = append(out, svc.Failover.Fallback)
		}
	}
	return out
}

// rulesFor publishes what decides, verbatim: the matcher, the explicit
// priority, and the middlewares in force. A YAML mapping has no terminator
// line, so the declaration is rendered as the key/value the file spells.
func rulesFor(name string, rc routerConfig) []vhosts.Rule {
	out := []vhosts.Rule{}
	if rc.Rule != "" {
		out = append(out, vhosts.Rule{Kind: "rule", Name: vhosts.Ptr(name), Verbatim: rc.Rule})
	}
	if rc.Priority != nil {
		out = append(out, vhosts.Rule{
			Kind:     "priority",
			Name:     vhosts.Ptr(name),
			Verbatim: "priority: " + strconv.Itoa(*rc.Priority),
		})
	}
	for _, middleware := range rc.Middlewares {
		if middleware == "" {
			continue
		}
		out = append(out, vhosts.Rule{Kind: "middleware", Name: vhosts.Ptr(middleware), Verbatim: middleware})
	}
	return out
}

func conditions(rule string) []string {
	if rule == "" {
		return []string{}
	}
	return []string{rule}
}

func servicesOf(s *httpSection) map[string]serviceConfig {
	if s == nil {
		return nil
	}
	return s.Services
}

func servicesOfL4(s *l4Section) map[string]serviceConfig {
	if s == nil {
		return nil
	}
	return s.Services
}

func tlsOptionMinVersions(doc *dynamicConfig) map[string]string {
	out := make(map[string]string)
	if doc == nil || doc.TLS == nil {
		return out
	}
	for name, option := range doc.TLS.Options {
		if option.MinVersion != "" {
			out[name] = option.MinVersion
		}
	}
	return out
}

// decodeProvider accepts a mapping, and treats an empty value (`docker:`) as an
// empty mapping: that is how traefik enables a provider with no options, not a
// parse failure.
func decodeProvider(node yaml.Node) (providerConfig, bool) {
	var pc providerConfig
	if node.Tag == "!!null" {
		return pc, true
	}
	if node.Kind != yaml.MappingNode {
		return pc, false
	}
	if err := node.Decode(&pc); err != nil {
		return pc, false
	}
	return pc, true
}

// routerLines maps each dynamic section to the line every router key opens on.
// It is the only reason the YAML node tree is kept: `Origin.Line` is what lets a
// human open the audit's finding in the right file at the right offset.
func routerLines(root *yaml.Node) map[string]map[string]int {
	out := make(map[string]map[string]int, 3)
	doc := root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		section := doc.Content[i].Value
		if section != vhosts.LayerHTTP && section != vhosts.LayerTCP && section != vhosts.LayerUDP {
			continue
		}
		body := doc.Content[i+1]
		if body.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(body.Content); j += 2 {
			if body.Content[j].Value != "routers" {
				continue
			}
			routers := body.Content[j+1]
			if routers.Kind != yaml.MappingNode {
				continue
			}
			lines := make(map[string]int, len(routers.Content)/2)
			for k := 0; k+1 < len(routers.Content); k += 2 {
				lines[routers.Content[k].Value] = routers.Content[k].Line
			}
			out[section] = lines
		}
	}
	return out
}
