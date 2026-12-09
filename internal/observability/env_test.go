package observability

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/fsx"
)

// testBudget is the keywords.yaml defaults, spelled here so a test that hits a
// cap can lower one field without touching the others.
func testBudget() Budget {
	return Budget{
		MaxConfigFiles:  4,
		MaxConfigBytes:  4096,
		MaxIncludeDepth: 4,
		MaxDeclarations: 32,
		MaxGlobEntries:  4,
		MaxGlobFiles:    64,
		MaxGlobDepth:    4,
		MaxStatPaths:    4,
	}
}

func testEnv(t *testing.T, files map[string]string, budget Budget) *Env {
	t.Helper()
	dir := enginetest.Tree(t, files)
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("fsx.Open: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return NewEnv(root, config.Observability{}, budget)
}

func TestExpandGlobAndDoubleStar(t *testing.T) {
	env := testEnv(t, map[string]string{
		"/var/log/app/a.log":      "a",
		"/var/log/app/b.log":      "b",
		"/var/log/app/deep/c.log": "c",
		"/var/log/other/d.log":    "d",
		"/var/log/app/skip.gz":    "e",
	}, testBudget())
	scope := env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})

	// One level: `*.log` does not cross the separator, so deep/c.log is out.
	got := scope.Expand("/var/log/app/*.log")
	if got.Outcome != OutcomeRead {
		t.Fatalf("outcome = %q, want read", got.Outcome)
	}
	if got.Count == nil || *got.Count != 2 {
		t.Fatalf("count = %v, want 2", got.Count)
	}
	if len(got.Paths) != 2 || got.Paths[0] != "var/log/app/a.log" {
		t.Fatalf("paths = %v, want the two .log files, root-relative and sorted", got.Paths)
	}

	// `**` stands for zero or more segments, which is what Vector documents.
	got = scope.Expand("/var/log/app/**/*.log")
	if got.Count == nil || *got.Count != 3 {
		t.Fatalf("count = %v, want 3 for **/*.log (a.log, b.log, deep/c.log)", got.Count)
	}
	for _, p := range got.Paths {
		if strings.HasSuffix(p, "/") || strings.HasPrefix(p, "/") {
			t.Fatalf("path %q is not the root-relative spelling this collector publishes", p)
		}
	}
}

func TestExpandReportsOurCaps(t *testing.T) {
	files := map[string]string{}
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		files["/var/log/app/"+n+".log"] = n
	}
	budget := testBudget()
	budget.MaxGlobEntries = 2
	budget.MaxGlobFiles = 64
	env := testEnv(t, files, budget)
	scope := env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})

	got := scope.Expand("/var/log/app/*.log")
	if !got.Truncated {
		t.Fatalf("truncated = false; six files matched a cap of two")
	}
	if got.Count == nil || *got.Count != 2 {
		t.Fatalf("count = %v, want the 2 kept", got.Count)
	}
	if !scope.BudgetHit() {
		t.Fatal("BudgetHit = false; the expansion hit max_glob_entries, which is our limit")
	}
}

func TestExpandDeniedIsNotZero(t *testing.T) {
	env := testEnv(t, map[string]string{"/var/log/app/a.log": "a"}, testBudget())
	scope := env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})

	// A prefix that does not exist is a definite answer: the pattern matches
	// nothing.
	got := scope.Expand("/nonexistent/**/*.log")
	if got.Outcome != OutcomeRead {
		t.Fatalf("outcome = %q for an absent prefix, want read", got.Outcome)
	}
	if got.Count == nil || *got.Count != 0 {
		t.Fatalf("count = %v, want 0", got.Count)
	}
}

func TestExpandRefusesWhatItCannotHonour(t *testing.T) {
	env := testEnv(t, nil, testBudget())
	scope := env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})

	// A relative pattern is the parser's bug: this collector has no cwd.
	if got := scope.Expand("var/log/*.log"); got.Outcome != OutcomeNotAttempted {
		t.Fatalf("outcome = %q for a relative pattern, want not_attempted", got.Outcome)
	}
	// Deeper than the cap: not_attempted plus truncated, so the reader knows a
	// limit of ours is the reason.
	got := scope.Expand("/a/*/*/*/*/*/*/x.log")
	if got.Outcome != OutcomeNotAttempted || !got.Truncated {
		t.Fatalf("outcome = %q truncated = %v, want not_attempted + truncated", got.Outcome, got.Truncated)
	}
}

func TestExistsIsAStatAndTheBudgetIsOurs(t *testing.T) {
	env := testEnv(t, map[string]string{"/var/log/app.log": "x"}, testBudget())
	scope := env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})

	if v := scope.Exists("/var/log/app.log"); v == nil || !*v {
		t.Fatalf("Exists(existing) = %v, want true", v)
	}
	if v := scope.Exists("/var/log/missing.log"); v == nil || *v {
		t.Fatalf("Exists(missing) = %v, want false", v)
	}

	// Spend the budget: the next two answers must be null, and the flag must
	// say a cap of ours is why (AGENTS.md rule 8 — never blame the host).
	budget := testBudget()
	budget.MaxStatPaths = 2
	env = testEnv(t, map[string]string{"/var/log/app.log": "x"}, budget)
	scope = env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})
	_ = scope.Exists("/var/log/app.log")
	_ = scope.Exists("/var/log/app.log")
	if v := scope.Exists("/var/log/app.log"); v != nil {
		t.Fatalf("Exists past max_stat_paths = %v, want null", v)
	}
	if !scope.BudgetHit() {
		t.Fatal("BudgetHit = false; exhausting max_stat_paths is our limit and must be reported")
	}
}

func TestReadFileBudgetNamesTheCap(t *testing.T) {
	env := testEnv(t, map[string]string{
		"/etc/a.conf": "a = 1\n",
		"/etc/b.conf": "b = 2\n",
	}, testBudget())
	inst := &Instance{Engine: EngineVector, Name: InstanceSystem}
	scope := env.Scope(inst)

	budget := testBudget()
	budget.MaxConfigFiles = 1
	env.Budget = budget

	if _, err := scope.ReadFile("/etc/a.conf"); err != nil {
		t.Fatalf("first read: %v", err)
	}
	if _, err := scope.ReadFile("/etc/b.conf"); err != ErrBudget {
		t.Fatalf("second read = %v, want ErrBudget", err)
	}
	var found bool
	for _, s := range env.Sources() {
		if s.Path == "etc/b.conf" && s.Outcome == OutcomeNotAttempted && strings.Contains(s.Detail, "max_config_files=1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("sources = %+v; want etc/b.conf published not_attempted naming our cap", env.Sources())
	}
	if !scope.BudgetHit() {
		t.Fatal("BudgetHit = false after a refused read")
	}
}

func TestReadFileTruncationIsUnparsable(t *testing.T) {
	env := testEnv(t, map[string]string{"/etc/long.conf": strings.Repeat("x", 200)}, testBudget())
	budget := testBudget()
	budget.MaxConfigBytes = 100
	env.Budget = budget
	inst := &Instance{Engine: EngineVector, Name: InstanceSystem}
	scope := env.Scope(inst)

	data, err := scope.ReadFile("/etc/long.conf")
	if err != nil {
		t.Fatalf("ReadFile returned the partial content and no error, got %v", err)
	}
	if len(data) != 100 {
		t.Fatalf("len(data) = %d, want the 100 bytes the cap allows", len(data))
	}
	if got := scope.FinalOutcome(); got != OutcomeUnparsable {
		t.Fatalf("outcome = %q, want unparsable: a truncated read is our limit and it must not pass as a complete parse", got)
	}
}

func TestIDAllocator(t *testing.T) {
	env := testEnv(t, nil, testBudget())
	scope := env.Scope(&Instance{Engine: EngineVector, Name: InstanceSystem})

	// The kind is in the id: Vector has a source and a sink that share a name,
	// and two declarations must not collapse into one id.
	if got := scope.InputID("app"); got != "vector:system:input:app" {
		t.Fatalf("InputID = %q", got)
	}
	if got := scope.OutputID("app"); got != "vector:system:output:app" {
		t.Fatalf("OutputID = %q", got)
	}
	// A second declaration with the same name gets a stable suffix, never a
	// shadowed first row.
	if got := scope.InputID("app"); got != "vector:system:input:app#2" {
		t.Fatalf("second InputID = %q", got)
	}
	// An unnamed declaration is numbered in parse order.
	if got := scope.OutputID(""); got != "vector:system:output:output-1" {
		t.Fatalf("unnamed OutputID = %q", got)
	}
	if got := scope.InputID(""); got != "vector:system:input:input-1" {
		t.Fatalf("unnamed InputID = %q", got)
	}
	// A name that is not JSON-safe is made readable, not dropped.
	if got := scope.InputID("sys log (tcp)"); got != "vector:system:input:sys_log__tcp_" {
		t.Fatalf("slugged InputID = %q", got)
	}
}

// fakeParser is one engine that publishes a fixed set of declarations, so the
// platform's folding rules can be tested without a grammar.
type fakeParser struct {
	instances []*Instance
	parse     func(*Scope, *Instance) error
}

func (f fakeParser) Engine() string                    { return EngineVector }
func (f fakeParser) Discover(*Env) []*Instance         { return f.instances }
func (f fakeParser) Parse(s *Scope, i *Instance) error { return f.parse(s, i) }

func TestRunFoldsAndSorts(t *testing.T) {
	env := testEnv(t, map[string]string{
		"/var/log/app/a.log":      "a",
		"/etc/vector/vector.toml": "data_dir = \"/var/lib/vector\"\n",
	}, testBudget())
	p := fakeParser{
		instances: []*Instance{{
			Engine:    EngineVector,
			Name:      InstanceSystem,
			Main:      []string{"/etc/vector/vector.toml"},
			ManagedBy: ManagedLocal,
			InForce:   Ptr(true),
			Endpoints: []Endpoint{
				{Kind: EndpointAPI, Address: "0.0.0.0", Port: Ptr(8686), Raw: "api.address"},
				{Kind: EndpointAPI, Address: "127.0.0.1", Port: Ptr(8686), Raw: "api.address"},
			},
		}},
		parse: func(s *Scope, inst *Instance) error {
			// A parser reads through the scope, which is what puts the file in
			// config_paths[] and on the source ledger.
			if _, err := s.ReadFile(inst.Main[0]); err != nil {
				return err
			}
			// Allocate the output first: a route names it by id.
			out := s.OutputID("loki")
			flt := s.FilterID("redact")
			inst.Filters = append(inst.Filters, Filter{ID: flt, Kind: "remap", Name: Ptr("redact")})
			inst.Outputs = append(inst.Outputs, Output{
				ID: out, Kind: OutputNetwork, TargetScope: ScopeOffHost,
				Protocol: Ptr("loki"), Auth: Auth{Reference: Reference{Kind: RefEnv, Ref: Ptr("LOKI_PASSWORD")}, Present: Ptr(true)},
				Origin: Origin{Path: "/etc/vector/vector.toml", Realpath: "/etc/vector/vector.toml", Line: 20},
			})
			glob := "/var/log/app/*.log"
			inst.Overrides = append(inst.Overrides, Override{
				Key: "api_key", From: "environment:etc/default/agent",
				Value: Reference{Kind: RefEnv, Ref: Ptr("API_KEY")},
			})
			inst.Inputs = append(inst.Inputs,
				Input{
					ID: s.InputID(""), Kind: InputGlob, Path: &glob,
					Matches: Ptr(s.Expand(glob)), Enabled: Ptr(true),
					Route:  []Route{{To: []string{out}, Filters: []string{flt}}},
					Origin: Origin{Path: "/etc/vector/vector.toml", Realpath: "/etc/vector/vector.toml", Line: 9},
				},
				Input{
					ID: s.InputID("beats"), Kind: InputAgent, Enabled: Ptr(true),
					Route:  []Route{{Condition: Ptr(`if [type] == "app"`)}},
					Origin: Origin{Path: "/etc/vector/vector.toml", Realpath: "/etc/vector/vector.toml", Line: 1},
				},
			)
			return nil
		},
	}

	out := Run(env, []Parser{p})
	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v", out.Data.Agents)
	}
	agent := out.Data.Agents[0]
	if agent.ID != "vector:system" || agent.ManagedBy != ManagedLocal {
		t.Fatalf("agent = %+v", agent)
	}
	if agent.Counts != (Counts{Inputs: 2, Filters: 1, Outputs: 1}) {
		t.Fatalf("counts = %+v", agent.Counts)
	}
	// Endpoints are sorted by (kind, address): the wildcard first, by address,
	// and neither merged with the other.
	if len(agent.Endpoints) != 2 || agent.Endpoints[0].Address != "0.0.0.0" {
		t.Fatalf("endpoints = %+v", agent.Endpoints)
	}
	// Every path in `data` is root-relative, whatever the parser passed.
	if strings.HasPrefix(agent.ConfigPaths[0], "/") {
		t.Fatalf("config_paths = %v, want root-relative", agent.ConfigPaths)
	}
	for _, in := range out.Data.Inputs {
		if strings.HasPrefix(in.Origin.Path, "/") {
			t.Fatalf("origin.path = %q, want root-relative", in.Origin.Path)
		}
	}
	// The conditional route is `unresolved`, never an empty `to` that reads as
	// "forwards nowhere".
	for _, in := range out.Data.Inputs {
		if in.Kind != InputAgent {
			continue
		}
		if len(in.Route) != 1 || in.Route[0].Outcome != RouteUnresolved {
			t.Fatalf("conditional route = %+v, want outcome unresolved", in.Route)
		}
	}
	// An override's owner is stamped by the platform, not by the parser.
	if len(out.Data.Overrides) != 1 || out.Data.Overrides[0].Agent != "vector:system" {
		t.Fatalf("overrides = %+v, want the agent id stamped here", out.Data.Overrides)
	}
	// The password is published as a form and a reference, never as bytes: the
	// row must not carry anything but the variable name.
	o := out.Data.Outputs[0]
	if o.Auth.Kind != RefEnv || o.Auth.Ref == nil || *o.Auth.Ref != "LOKI_PASSWORD" {
		t.Fatalf("auth = %+v", o.Auth)
	}
	if o.Target != nil {
		t.Fatalf("target = %v; an off-host destination must not be published", *o.Target)
	}
	if o.TargetScope != ScopeOffHost {
		t.Fatalf("target_scope = %q, want offhost", o.TargetScope)
	}
	// Arrays are always arrays: a null one reads as "not collected" (§1.3).
	for name, n := range map[string]int{
		"agents": len(out.Data.Agents), "inputs": len(out.Data.Inputs),
		"filters": len(out.Data.Filters), "outputs": len(out.Data.Outputs),
		"overrides": len(out.Data.Overrides), "sources": len(out.Data.Sources),
	} {
		if n == 0 && name == "overrides" {
			continue // an empty overrides list is the normal case
		}
		if n == 0 {
			t.Fatalf("%s is empty; the parser published rows", name)
		}
	}
}

func TestRunNeverPublishesAnUnreadableAgentAsNoAgent(t *testing.T) {
	env := testEnv(t, nil, testBudget())
	p := fakeParser{
		instances: []*Instance{{
			Engine:   EngineVector,
			Name:     InstanceSystem,
			Evidence: []Evidence{{Kind: "binary", Path: "usr/bin/vector"}},
		}},
		parse: func(*Scope, *Instance) error { return nil },
	}
	out := Run(env, []Parser{p})
	if len(out.Data.Agents) != 1 {
		t.Fatalf("agents = %+v; an installed agent with no readable declaration is a row", out.Data.Agents)
	}
	if got := out.Data.Agents[0].Outcome; got != OutcomeAbsent {
		t.Fatalf("outcome = %q, want absent — the declaration is not in the tree, the binary is", got)
	}
	if out.Unread != 1 {
		t.Fatalf("Unread = %d, want 1: the collector must report partial, not ok", out.Unread)
	}
}

// TestListedDirectoryIsNotAReadFile: `sources[]` is a ledger of paths, and a
// configured directory was published with the same `read` outcome as a parsed
// file. The real host showed `etc/vector` sitting between `vector.toml` (absent)
// and `vector.yaml` (read) with nothing to tell them apart.
func TestListedDirectoryIsNotAReadFile(t *testing.T) {
	env := testEnv(t, map[string]string{"/etc/vector/vector.yaml": "data_dir: /var/lib/vector\n"}, testBudget())
	parsers := []Parser{fakeParser{
		instances: SimpleDiscover(env, EngineVector, InstanceSystem, LayoutUpstream,
			[]string{"/etc/vector/vector.yaml"},
			[]string{"/etc/vector"}, []string{"/usr/bin/vector"}),
		parse: func(s *Scope, inst *Instance) error {
			_, err := s.ReadFile(inst.Main[0])
			return err
		},
	}}
	out := Run(env, parsers)

	var dir, file *Source
	for i := range out.Data.Sources {
		s := &out.Data.Sources[i]
		switch s.Path {
		case "etc/vector":
			dir = s
		case "etc/vector/vector.yaml":
			file = s
		}
	}
	if dir == nil || file == nil {
		t.Fatalf("sources = %+v", out.Data.Sources)
	}
	if dir.Detail == "" {
		t.Fatal("a listed directory carries no detail; a consumer cannot tell it from a parsed file")
	}
	if file.Detail != "" {
		t.Fatalf("the file row gained a detail: %q", file.Detail)
	}
}
