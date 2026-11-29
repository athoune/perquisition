package vhosts

import (
	"errors"
	"sort"
)

// ProviderReporter is the optional half of Parser for an engine whose
// declarations usually are not a file (traefik). A parser that cannot read a
// configured provider publishes a row with observable:false, which forces
// `partial` — a host whose vhosts live in etcd must not present as a host
// without vhosts (SPECS.md §6.22).
type ProviderReporter interface {
	Providers(*Instance) []Provider
}

// Outcome is what one collect run produced, with the counts the collector
// turns into a status. The split keeps the engine vocabulary out of this
// package: the model publishes facts, the collector names a code.
type Outcome struct {
	Data Data

	Denied       int
	Unparsable   int
	Failed       int
	NotAttempted int
	Budget       bool
	// EnginesNotAttempted names the engines this build carries a discovery
	// ladder for but no parser, in engine order. The collector names them in
	// the status message so a reader does not have to diff sources[].
	EnginesNotAttempted []string
}

// Run discovers every engine, parses every instance, and assembles the data.
// Parsers are visited in engine order, so two runs agree (§1.6).
func Run(env *Env, parsers []Parser) Outcome {
	out := Outcome{Data: Data{
		Servers:      []Server{},
		VirtualHosts: []VirtualHost{},
		Providers:    []Provider{},
	}}

	for _, p := range parsers {
		for _, inst := range p.Discover(env) {
			scope := env.Scope(inst)
			err := p.Parse(scope, inst)
			switch {
			case errors.Is(err, ErrNotAttempted):
				inst.NotAttempted = true
				for _, m := range inst.Main {
					env.Record(m, OutcomeNotAttempted,
						"parser for "+p.Engine()+" is not implemented in this build")
				}
			case errors.Is(err, ErrBudget):
				// ReadFile/Glob already flagged the instance and named the cap.
			case err != nil:
				scope.Report(OutcomeFailed, err.Error())
			}

			inst.Outcome = scope.FinalOutcome()
			if scope.budget || inst.Budget {
				out.Budget = true
			}
			switch inst.Outcome {
			case OutcomeDenied:
				out.Denied++
			case OutcomeUnparsable:
				out.Unparsable++
			case OutcomeFailed:
				out.Failed++
			case OutcomeNotAttempted:
				// Only an engine whose parser does not exist is "not
				// attempted". A read the file budget stopped also records
				// `not_attempted` in sources[], and folding the two would
				// report "no parser for caddy" on a host that merely has a
				// large ladder — the budget flag is already the answer there.
				if inst.NotAttempted {
					out.NotAttempted++
					out.EnginesNotAttempted = append(out.EnginesNotAttempted, inst.Engine)
				}
			}

			id := inst.Engine + ":" + inst.Name
			orderDefaults(inst)
			for i := range inst.Declarations {
				d := &inst.Declarations[i]
				d.Server = id
				// One spelling of a path in this collector's data (§6.22):
				// root-relative, applied here so no parser can publish a
				// leading slash and invite a consumer to open the host's file.
				d.Origin.Path = RelativePath(d.Origin.Path)
				d.Origin.Realpath = RelativePath(d.Origin.Realpath)
				out.Data.VirtualHosts = append(out.Data.VirtualHosts, *d)
			}

			server := Server{
				ID:           id,
				Engine:       inst.Engine,
				Instance:     inst.Name,
				Layout:       nullString(inst.Layout),
				ConfigPaths:  relativeSorted(inst.ConfigPaths),
				Outcome:      inst.Outcome,
				Declarations: len(inst.Declarations),
			}
			out.Data.Servers = append(out.Data.Servers, server)

			if pr, ok := p.(ProviderReporter); ok {
				out.Data.Providers = append(out.Data.Providers, pr.Providers(inst)...)
			}
		}
	}

	sort.Slice(out.Data.Servers, func(i, j int) bool {
		a, b := out.Data.Servers[i], out.Data.Servers[j]
		if a.Engine != b.Engine {
			return a.Engine < b.Engine
		}
		return a.Instance < b.Instance
	})
	sort.Slice(out.Data.VirtualHosts, func(i, j int) bool {
		a, b := out.Data.VirtualHosts[i], out.Data.VirtualHosts[j]
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		if a.Order != b.Order {
			return a.Order < b.Order
		}
		if a.Origin.Path != b.Origin.Path {
			return a.Origin.Path < b.Origin.Path
		}
		return a.Origin.Line < b.Origin.Line
	})
	sort.Slice(out.Data.Providers, func(i, j int) bool {
		a, b := out.Data.Providers[i], out.Data.Providers[j]
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		return a.Type < b.Type
	})
	out.Data.Sources = env.Sources()
	return out
}

// orderDefaults assigns `order` and `default` per listen group. It runs before
// the cross-instance sort because both fields are facts about parse order, and
// sorting first would manufacture a different fact.
//
// `order` is the declaration index within the first listen group a vhost
// belongs to, in declaration order. A vhost listening on three ports has one
// order field and three groups to be indexed in; the first listen in
// declaration order is the one published, and the code says so rather than
// inventing a winner.
func orderDefaults(inst *Instance) {
	type groupKey struct {
		layer   string
		address string
		port    int
		hasPort bool
		proto   string
		socket  string
	}
	type member struct {
		decl, listen int
		active       bool
	}
	keyOf := func(layer string, l Listen) groupKey {
		k := groupKey{layer: layer, address: l.Address, proto: l.Proto}
		if l.Port != nil {
			k.port, k.hasPort = *l.Port, true
		}
		if l.Socket != nil {
			k.socket = *l.Socket
		}
		return k
	}

	counters := make(map[groupKey]int)
	groups := make(map[groupKey][]member)
	declaredDefault := make(map[groupKey]bool)

	for di := range inst.Declarations {
		d := &inst.Declarations[di]
		normaliseHost(d)
		active := d.Enabled == nil || *d.Enabled
		assigned := false
		for li := range d.Listen {
			l := &d.Listen[li]
			// An inet listener with no address is the engine's wildcard.
			if l.Address == "" && l.Socket == nil {
				l.Address = "*"
			}
			k := keyOf(d.Layer, *l)
			if !assigned {
				d.Order = counters[k]
				assigned = true
			}
			counters[k]++
			groups[k] = append(groups[k], member{di, li, active})
			if l.Default && active {
				declaredDefault[k] = true
			}
		}
	}

	for k, members := range groups {
		if declaredDefault[k] {
			continue
		}
		// Only a declaration the engine loads can be the port's default. A
		// disabled vhost that happens to be first answers nothing.
		for _, m := range members {
			if !m.active {
				continue
			}
			inst.Declarations[m.decl].Listen[m.listen].Default = true
			break
		}
	}

	// The published arrays are sorted, the declaration array stays in parse
	// order: names[] (and, for engines that have them, rule order) mean
	// something that sorting would destroy.
	for di := range inst.Declarations {
		sort.SliceStable(inst.Declarations[di].Listen, func(i, j int) bool {
			return listenLess(inst.Declarations[di].Listen[i], inst.Declarations[di].Listen[j])
		})
		sort.SliceStable(inst.Declarations[di].Backends, func(i, j int) bool {
			return inst.Declarations[di].Backends[i].Target < inst.Declarations[di].Backends[j].Target
		})
		sort.SliceStable(inst.Declarations[di].Rules, func(i, j int) bool {
			a, b := inst.Declarations[di].Rules[i], inst.Declarations[di].Rules[j]
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			return a.Verbatim < b.Verbatim
		})
	}
}

// normaliseHost makes every array present in the JSON: a null array reads as
// "not collected", which is the silence §1.3 bans.
func normaliseHost(d *VirtualHost) {
	if d.Names == nil {
		d.Names = []Name{}
	}
	if d.Listen == nil {
		d.Listen = []Listen{}
	}
	if d.Backends == nil {
		d.Backends = []Backend{}
	}
	if d.Rules == nil {
		d.Rules = []Rule{}
	}
	if d.Kind == "" {
		d.Kind = "server"
	}
}

func listenLess(a, b Listen) bool {
	if a.Address != b.Address {
		return a.Address < b.Address
	}
	ap, bp := -1, -1
	if a.Port != nil {
		ap = *a.Port
	}
	if b.Port != nil {
		bp = *b.Port
	}
	if ap != bp {
		return ap < bp
	}
	if a.Proto != b.Proto {
		return a.Proto < b.Proto
	}
	as, bs := "", ""
	if a.Socket != nil {
		as = *a.Socket
	}
	if b.Socket != nil {
		bs = *b.Socket
	}
	return as < bs
}

func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func relativeSorted(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		r := RelativePath(p)
		if seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
