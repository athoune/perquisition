package observability

import (
	"errors"
	"sort"
	"strings"
)

// Outcome is what one collect run produced, with the counts the collector turns
// into a status. The split keeps the engine vocabulary out of this package: the
// model publishes facts, the collector names a code.
type Outcome struct {
	Data Data

	Denied       int
	Unparsable   int
	Failed       int
	NotAttempted int
	// Unread counts the agents published with evidence and no readable
	// declaration: installed, and configured in an argv or an environment this
	// collector may not read (§6.30).
	Unread int
	Budget bool
	// EnginesNotAttempted names the engines this build carries a discovery
	// ladder for but no parser, in engine order.
	EnginesNotAttempted []string
}

// Run discovers every engine, parses every instance, and assembles the data.
// Parsers are visited in engine order, so two runs agree (§1.6).
func Run(env *Env, parsers []Parser) Outcome {
	out := Outcome{Data: Data{
		Agents:    []Agent{},
		Inputs:    []Input{},
		Filters:   []Filter{},
		Outputs:   []Output{},
		Overrides: []Override{},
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
				// ReadFile/Include/Expand already flagged the instance and named
				// the cap.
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
			case OutcomeAbsent:
				if len(inst.Evidence) > 0 {
					out.Unread++
				}
			case OutcomeNotAttempted:
				// Only an engine whose parser does not exist is "not attempted".
				// A read the file budget stopped also records `not_attempted` in
				// sources[], and folding the two would report "no parser for
				// fluent-bit" on a host that merely has a large ladder.
				if inst.NotAttempted {
					out.NotAttempted++
					out.EnginesNotAttempted = append(out.EnginesNotAttempted, inst.Engine)
				}
			}

			id := inst.Engine + ":" + inst.Name
			agent := Agent{
				ID:          id,
				Engine:      inst.Engine,
				Instance:    inst.Name,
				Layout:      nullString(inst.Layout),
				ConfigPaths: relativeSorted(inst.ConfigPaths),
				Outcome:     inst.Outcome,
				ManagedBy:   inst.ManagedBy,
				InForce:     inst.InForce,
				Endpoints:   normaliseEndpoints(inst.Endpoints),
				Evidence:    normaliseEvidence(inst.Evidence),
				Counts: Counts{
					Inputs:  len(inst.Inputs),
					Filters: len(inst.Filters),
					Outputs: len(inst.Outputs),
				},
			}
			if agent.ManagedBy == "" {
				agent.ManagedBy = ManagedUnknown
			}
			out.Data.Agents = append(out.Data.Agents, agent)

			for i := range inst.Inputs {
				in := &inst.Inputs[i]
				in.Agent = id
				in.Origin = relativeOrigin(in.Origin)
				normaliseInput(in)
				out.Data.Inputs = append(out.Data.Inputs, *in)
			}
			for i := range inst.Filters {
				f := &inst.Filters[i]
				f.Agent = id
				out.Data.Filters = append(out.Data.Filters, *f)
			}
			for i := range inst.Outputs {
				o := &inst.Outputs[i]
				o.Agent = id
				o.Origin = relativeOrigin(o.Origin)
				out.Data.Outputs = append(out.Data.Outputs, *o)
			}
			for i := range inst.Overrides {
				// The owning agent is the platform's to stamp, like every other
				// row's: a parser that had to write `<engine>:<instance>` by hand
				// would reimplement the one formula this file owns, and the row
				// would silently carry an empty agent if it forgot.
				inst.Overrides[i].Agent = id
				out.Data.Overrides = append(out.Data.Overrides, inst.Overrides[i])
			}
		}
	}

	sort.Slice(out.Data.Agents, func(i, j int) bool {
		a, b := out.Data.Agents[i], out.Data.Agents[j]
		if a.Engine != b.Engine {
			return a.Engine < b.Engine
		}
		return a.Instance < b.Instance
	})
	sort.Slice(out.Data.Inputs, func(i, j int) bool { return out.Data.Inputs[i].ID < out.Data.Inputs[j].ID })
	sort.Slice(out.Data.Filters, func(i, j int) bool { return out.Data.Filters[i].ID < out.Data.Filters[j].ID })
	sort.Slice(out.Data.Outputs, func(i, j int) bool { return out.Data.Outputs[i].ID < out.Data.Outputs[j].ID })
	sort.Slice(out.Data.Overrides, func(i, j int) bool {
		a, b := out.Data.Overrides[i], out.Data.Overrides[j]
		if a.Agent != b.Agent {
			return a.Agent < b.Agent
		}
		return a.Key < b.Key
	})
	for i := range out.Data.Inputs {
		sortRoutes(out.Data.Inputs[i].Route)
	}
	out.Data.Sources = env.Sources()
	return out
}

// normaliseInput makes every array present and every route interpretable. A null
// array reads as "not collected", which is the silence §1.3 bans; a route with
// neither a target nor a condition is the one shape that would be ambiguous, so
// it is published as `dropped` — nothing is forwarded — which is what the file
// says.
func normaliseInput(in *Input) {
	if in.Tags == nil {
		in.Tags = []string{}
	}
	if in.Route == nil {
		in.Route = []Route{}
	}
	if in.Matches != nil && in.Matches.Paths == nil {
		in.Matches.Paths = []string{}
	}
	if in.Socket != nil {
		in.Socket.Address = normaliseAddress(in.Socket.Address, in.Socket.Socket)
	}
	for i := range in.Route {
		r := &in.Route[i]
		if r.To == nil {
			r.To = []string{}
		}
		if r.Filters == nil {
			r.Filters = []string{}
		}
		if r.Outcome == "" {
			if r.Condition != nil {
				r.Outcome = RouteUnresolved
			} else {
				r.Outcome = RouteDropped
			}
		}
	}
}

// normaliseAddress gives an inet bind the wildcard the engine's own spelling
// means, and leaves every literal address alone: "*" and "0.0.0.0" are two
// different declarations on a dual-stack host, and a collector that merged them
// would publish a claim the file did not make.
func normaliseAddress(address string, socket *string) string {
	if address == "" && socket == nil {
		return "*"
	}
	return address
}

func normaliseEndpoints(in []Endpoint) []Endpoint {
	out := make([]Endpoint, len(in))
	copy(out, in)
	for i := range out {
		out[i].Address = normaliseAddress(out[i].Address, out[i].Socket)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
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
		return ap < bp
	})
	return out
}

func normaliseEvidence(in []Evidence) []Evidence {
	out := make([]Evidence, len(in))
	copy(out, in)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// sortRoutes orders an input's routes. `to` and `filters` are ordered inside a
// route — a filter chain is a sequence — but the routes themselves carry no
// order, so they are sorted and two runs agree.
func sortRoutes(routes []Route) {
	sort.SliceStable(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.Outcome != b.Outcome {
			return a.Outcome < b.Outcome
		}
		return strings.Join(a.To, "\x00") < strings.Join(b.To, "\x00")
	})
}

// relativeOrigin rewrites a declaration's origin to the one spelling this
// collector's data uses: root-relative, applied here so no parser can publish a
// leading slash and invite a consumer to open the host's file.
func relativeOrigin(o Origin) Origin {
	o.Path = RelativePath(o.Path)
	o.Realpath = RelativePath(o.Realpath)
	return o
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
