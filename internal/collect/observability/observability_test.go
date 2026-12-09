package observability

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	model "github.com/athoune/perquisition/internal/observability"
)

// data decodes the payload back into the model, which is the only way to assert
// on it: the collector hands `any` to the engine.
func data(t *testing.T, res *engine.Result) model.Data {
	t.Helper()
	raw, err := json.Marshal(res.Data)
	if err != nil {
		t.Fatalf("marshal data: %v", err)
	}
	var out model.Data
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal data: %v", err)
	}
	return out
}

// TestEmptyRootIsOkAndSaysSo is the conformance case: no agent anywhere, every
// ladder path consulted and absent, and six empty arrays rather than nulls.
func TestEmptyRootIsOkAndSaysSo(t *testing.T) {
	res := enginetest.Run(t, enginetest.Lookup(t, "observability"), "", enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %q (%v), want ok on a host with no agents", res.Status, res.Error)
	}
	got := data(t, res)
	if len(got.Agents)+len(got.Inputs)+len(got.Filters)+len(got.Outputs)+len(got.Overrides) != 0 {
		t.Fatalf("data = %+v, want no declarations", got)
	}
	if len(got.Sources) == 0 {
		t.Fatal("sources is empty: a ladder that was consulted must publish its rows, absent included")
	}
	raw, err := json.Marshal(res.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{`"agents":[]`, `"inputs":[]`, `"outputs":[]`, `"overrides":[]`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("payload %s does not contain %s: an omitted array reads as 'not collected'", raw, want)
		}
	}
}

// TestDeclaredAgentIsPartialNotAbsent is the branch's own status: this build
// carries the model, the ladder and the registry, and no grammar yet. A host that
// declares a Vector configuration must read as "we could not parse it", never as
// "no agent here".
func TestDeclaredAgentIsPartialNotAbsent(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/vector/vector.toml": "data_dir = \"/var/lib/vector\"\n",
	})
	res := enginetest.Run(t, enginetest.Lookup(t, "observability"), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %q, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotImplemented {
		t.Fatalf("error = %+v, want not_implemented naming the engine", res.Error)
	}
	got := data(t, res)
	if len(got.Agents) != 1 {
		t.Fatalf("agents = %+v, want the vector instance", got.Agents)
	}
	a := got.Agents[0]
	if a.ID != "vector:system" || a.Engine != model.EngineVector {
		t.Fatalf("agent = %+v", a)
	}
	if a.Outcome != model.OutcomeNotAttempted {
		t.Fatalf("outcome = %q, want not_attempted", a.Outcome)
	}
	// config_paths names the files that were *read*, and nothing was: the stub
	// must not publish the ladder path as if it had. The path is still visible,
	// as a not_attempted row on the ledger — a reader can tell which file the
	// ladder found.
	if len(a.ConfigPaths) != 0 {
		t.Fatalf("config_paths = %v, want none: no file was read", a.ConfigPaths)
	}
	var named bool
	for _, s := range got.Sources {
		if s.Path == "etc/vector/vector.toml" && s.Outcome == model.OutcomeNotAttempted {
			named = true
		}
	}
	if !named {
		t.Fatalf("sources = %+v; want the ladder's entry point published not_attempted", got.Sources)
	}
	if a.ManagedBy != model.ManagedUnknown {
		t.Fatalf("managed_by = %q, want unknown when the parser said nothing", a.ManagedBy)
	}
}

// TestBinaryOnlyIsEvidenceNotAbsence: the vector binary is installed and the
// configuration is in an argv §6.1 refuses to read. The row must exist, carry the
// evidence, and force partial — the etcd lesson (§6.26).
func TestBinaryOnlyIsEvidenceNotAbsence(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/usr/bin/vector": "ELF"})
	res := enginetest.Run(t, enginetest.Lookup(t, "observability"), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %q, want partial", res.Status)
	}
	got := data(t, res)
	if len(got.Agents) != 1 {
		t.Fatalf("agents = %+v, want one row with evidence", got.Agents)
	}
	if len(got.Agents[0].Evidence) != 1 || got.Agents[0].Evidence[0].Path != "usr/bin/vector" {
		t.Fatalf("evidence = %+v", got.Agents[0].Evidence)
	}
}

// TestOfflineAnswersTheSame: the whole answer is a file read, so --root must not
// change it.
func TestOfflineAnswersTheSame(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/filebeat/filebeat.yml": "filebeat.inputs: []\n",
	})
	live := enginetest.Run(t, enginetest.Lookup(t, "observability"), dir, enginetest.Options{})
	offline := enginetest.Run(t, enginetest.Lookup(t, "observability"), dir, enginetest.Options{Offline: true})
	if live.Status != offline.Status {
		t.Fatalf("status live=%q offline=%q", live.Status, offline.Status)
	}
	if len(data(t, live).Agents) != len(data(t, offline).Agents) {
		t.Fatal("the same tree published a different number of agents offline")
	}
}
