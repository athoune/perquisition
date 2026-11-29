package all_test

import (
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/vhosts"
	_ "github.com/athoune/perquisition/internal/vhosts/all"
)

// The registry is only worth having if all five engines are behind it. A
// dropped import is invisible: the collector would simply stop mentioning one
// web server, on a host that has it — the silent absence §6.18 exists to forbid.
func TestFiveEnginesAreRegistered(t *testing.T) {
	want := []string{
		vhosts.EngineApache, vhosts.EngineCaddy, vhosts.EngineHaproxy,
		vhosts.EngineNginx, vhosts.EngineTraefik,
	}
	got := vhosts.Parsers()
	if len(got) != len(want) {
		t.Fatalf("%d engines registered, want %d: one import is missing in this package", len(got), len(want))
	}
	for i, p := range got {
		if p.Engine() != want[i] {
			t.Fatalf("engine %d is %q, want %q (Parsers must be sorted and complete)", i, p.Engine(), want[i])
		}
	}
}

// On an empty root every ladder is consulted and no instance is invented. This
// is the `ok` path — a host with no web server is an answer — and it is the one
// a too-eager Discover breaks silently, by turning "nothing here" into "a
// server with no declarations".
//
// The assertion is "each engine looked", not "each engine answered absent":
// an engine that records a second kind of row at discovery (traefik's ExecStart
// hole is one) is still looking, and this test must not have to change when
// that branch lands.
func TestEmptyRootIsConsultedNotInvented(t *testing.T) {
	ctx := enginetest.Context(t, t.TempDir(), enginetest.Options{})
	env := vhosts.NewEnv(ctx.Root, ctx.Config.Vhosts, vhosts.Budget{
		MaxConfigFiles:  8,
		MaxConfigBytes:  64 << 10,
		MaxIncludeDepth: 4,
		MaxDeclarations: 64,
		MaxGlobMatches:  8,
	})

	seen := 0
	for _, p := range vhosts.Parsers() {
		if insts := p.Discover(env); len(insts) != 0 {
			t.Errorf("%s invented %d instance(s) on an empty root", p.Engine(), len(insts))
		}
		now := env.Sources()
		if len(now) == seen {
			t.Errorf("%s consulted no path: its ladder is missing or empty", p.Engine())
		}
		seen = len(now)
	}
	if seen == 0 {
		t.Fatal("no source recorded: an engine that looked and said nothing is silence, not an answer")
	}

	absent := 0
	for _, s := range env.Sources() {
		if s.Path == "" {
			t.Error("a source with no path cannot be audited")
		}
		switch s.Outcome {
		case vhosts.OutcomeRead, vhosts.OutcomeAbsent, vhosts.OutcomeDenied,
			vhosts.OutcomeUnparsable, vhosts.OutcomeNotAttempted, vhosts.OutcomeFailed:
		default:
			t.Errorf("source %q has outcome %q, which is not in the closed list", s.Path, s.Outcome)
		}
		if s.Outcome == vhosts.OutcomeAbsent {
			absent++
		}
	}
	if absent == 0 {
		t.Fatal("nothing was reported absent on an empty root: the ladders did not answer")
	}
}
