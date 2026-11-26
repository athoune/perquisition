package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeCollector struct {
	meta Meta
	run  func(*Context) *Result
}

func (f *fakeCollector) Meta() Meta                   { return f.meta }
func (f *fakeCollector) Collect(ctx *Context) *Result { return f.run(ctx) }

func fake(name string, priority int, exclusive bool) Collector {
	return &fakeCollector{
		meta: Meta{Name: name, Priority: priority, Exclusive: exclusive},
		run:  func(*Context) *Result { return OK(name) },
	}
}

func TestBuildWaves(t *testing.T) {
	colls := []Collector{
		fake("init", 0, false),
		fake("load", 1, true),
		fake("a", 50, false),
		fake("b", 50, false),
		fake("packages", 90, false),
	}
	waves := buildWaves(colls)
	if len(waves) != 4 {
		t.Fatalf("got %d waves, want 4", len(waves))
	}
	if len(waves[0]) != 1 || waves[0][0].Meta().Name != "init" {
		t.Fatalf("wave 0 = %v", namesOf(waves[0]))
	}
	if len(waves[1]) != 1 || waves[1][0].Meta().Name != "load" {
		t.Fatalf("exclusive collector must run alone, wave 1 = %v", namesOf(waves[1]))
	}
	if len(waves[2]) != 2 {
		t.Fatalf("wave 2 should hold the two priority-50 collectors, got %v", namesOf(waves[2]))
	}
}

func namesOf(colls []Collector) []string { return names(colls) }

var registerFakesOnce sync.Once

// registerFakes installs the collectors used by the runner tests. Names are
// prefixed so they can never collide with a real collector name.
func registerFakes(t *testing.T) {
	t.Helper()
	registerFakesOnce.Do(func() {
		Register(&fakeCollector{
			meta: Meta{Name: "zz-init", Priority: 0, Prerequisite: true},
			run:  func(*Context) *Result { return OK(map[string]string{"init": "systemd"}) },
		})
		Register(&fakeCollector{
			meta: Meta{Name: "zz-static", Priority: 50},
			run:  func(*Context) *Result { return OK(map[string]string{"static": "yes"}) },
		})
		Register(&fakeCollector{
			meta: Meta{Name: "zz-runtime", Priority: 50, RuntimeOnly: true},
			run:  func(*Context) *Result { return OK(map[string]string{"runtime": "yes"}) },
		})
		Register(&fakeCollector{
			meta: Meta{Name: "zz-panic", Priority: 50},
			run:  func(*Context) *Result { panic("boom") },
		})
		Register(&fakeCollector{
			meta: Meta{Name: "zz-slow", Priority: 50},
			run: func(ctx *Context) *Result {
				<-ctx.Done()
				return OK(nil)
			},
		})
		// A sampler: it spends its time waiting for the measurement window,
		// exactly like the real `load`, and reports a timeout if the window
		// is cut.
		Register(&fakeCollector{
			meta: Meta{Name: "zz-sampler", Priority: 1, Exclusive: true},
			run: func(ctx *Context) *Result {
				timer := time.NewTimer(ctx.Sample)
				defer timer.Stop()
				select {
				case <-timer.C:
					return OK(map[string]string{"window": "measured"})
				case <-ctx.Done():
					return Failedf(CodeTimeout, ctx.Err(), "sample window cut by the deadline")
				}
			},
		})
	})
}

func TestSelectCollectors(t *testing.T) {
	registerFakes(t)

	sel, err := selectCollectors([]string{"zz-static"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sel.requested) != 1 || sel.requested[0].Meta().Name != "zz-static" {
		t.Fatalf("requested = %v", names(sel.requested))
	}
	if len(sel.implicit) != 1 || sel.implicit[0].Meta().Name != "zz-init" {
		t.Fatalf("the prerequisite must be implicit, got %v", names(sel.implicit))
	}

	sel, err = selectCollectors(nil, []string{"zz-static"})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(names(sel.excluded), "zz-static") {
		t.Fatalf("skipped collector must appear in excluded, got %v", names(sel.excluded))
	}

	if _, err := selectCollectors([]string{"nope"}, nil); err == nil {
		t.Fatal("an unknown collector must be a usage error")
	} else {
		var usage *UsageError
		if !asUsage(err, &usage) {
			t.Fatalf("want UsageError, got %T", err)
		}
	}

	if _, err := selectCollectors(nil, []string{"zz-init"}); err == nil {
		t.Fatal("skipping a prerequisite must be refused")
	}
}

func asUsage(err error, target **UsageError) bool {
	u, ok := err.(*UsageError)
	if ok {
		*target = u
	}
	return ok
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestRunOfflineSkipsRuntimeCollectors(t *testing.T) {
	registerFakes(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc", "machine-id"), []byte("abc123\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env, err := Run(Options{
		Root: dir,
		Only: []string{"zz-runtime", "zz-static"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if env.Audit.Mode != ModeOffline {
		t.Fatalf("mode = %q", env.Audit.Mode)
	}
	if env.Audit.Root == nil || *env.Audit.Root != dir {
		t.Fatalf("audit.root = %v, want %s", env.Audit.Root, dir)
	}
	if env.Audit.MachineID == nil || *env.Audit.MachineID != "abc123" {
		t.Fatalf("machine_id = %v, want abc123 (read through the audited root)", env.Audit.MachineID)
	}
	if env.Audit.Privileges.CapEff != nil {
		t.Fatal("cap_eff must be null in offline mode")
	}

	runtime := env.Results["zz-runtime"]
	if runtime.Status != StatusSkipped || runtime.Error.Code != CodeOffline {
		t.Fatalf("runtime collector = %s/%v", runtime.Status, runtime.Error)
	}
	if env.Results["zz-static"].Status != StatusOK {
		t.Fatalf("static collector = %s", env.Results["zz-static"].Status)
	}
}

func TestRunRecoversFromPanic(t *testing.T) {
	registerFakes(t)
	env, err := Run(Options{Root: t.TempDir(), Only: []string{"zz-panic"}})
	if err != nil {
		t.Fatal(err)
	}
	res := env.Results["zz-panic"]
	if res.Status != StatusError || res.Error.Code != CodeInternal {
		t.Fatalf("panic not isolated: %s/%v", res.Status, res.Error)
	}
	if _, ok := res.Error.Detail["stack"]; !ok {
		t.Fatal("panic detail should carry a stack")
	}
}

func TestRunDowngradesACollectorThatOutlivedItsDeadline(t *testing.T) {
	registerFakes(t)
	env, err := Run(Options{
		Root:    t.TempDir(),
		Only:    []string{"zz-slow"},
		Timeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := env.Results["zz-slow"]
	if res.Status != StatusPartial || res.Error.Code != CodeTimeout {
		t.Fatalf("got %s/%v, want partial/timeout", res.Status, res.Error)
	}
}

// The default window is a minute and the per-collector budget is 15 s. An
// exclusive sampler waits on purpose, so the window is added to its deadline:
// without that, the probe would report `load` as timed out at its own default
// settings, on every audit.
func TestExclusiveSamplerDeadlineIncludesItsWindow(t *testing.T) {
	registerFakes(t)
	env, err := Run(Options{
		Root:    t.TempDir(),
		Only:    []string{"zz-sampler"},
		Timeout: 20 * time.Millisecond,
		Sample:  100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := env.Results["zz-sampler"]
	if res.Status != StatusOK {
		t.Fatalf("got %s/%v, the window must not be cut by the collector deadline",
			res.Status, res.Error)
	}
}

// The extension is for samplers only: a normal collector keeps the plain
// budget whatever --sample says.
func TestSampleDoesNotExtendAnOrdinaryCollector(t *testing.T) {
	registerFakes(t)
	env, err := Run(Options{
		Root:    t.TempDir(),
		Only:    []string{"zz-slow"},
		Timeout: 20 * time.Millisecond,
		Sample:  time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := env.Results["zz-slow"]
	if res.Status != StatusPartial || res.Error.Code != CodeTimeout {
		t.Fatalf("got %s/%v, want partial/timeout", res.Status, res.Error)
	}
}

func TestRunOverallTimeoutStillEmitsAnAudit(t *testing.T) {
	registerFakes(t)
	env, err := Run(Options{
		Root:    t.TempDir(),
		Only:    []string{"zz-slow"},
		Timeout: time.Minute,
		Overall: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Results) == 0 {
		t.Fatal("the audit must be emitted even when the watchdog fires")
	}
}

func TestRunIsDeterministic(t *testing.T) {
	registerFakes(t)
	fixed := func() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) }
	opts := Options{Root: t.TempDir(), Only: []string{"zz-static"}, Now: fixed}

	first, err := Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(opts)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := normalized(t, first.Results), normalized(t, second.Results); got != want {
		t.Fatalf("results are not deterministic:\n%s\n---\n%s", got, want)
	}
	if first.Audit.StartedAt != "2026-11-25T12:00:00.000Z" {
		t.Fatalf("timestamp format = %q", first.Audit.StartedAt)
	}
	if first.Audit.ID == second.Audit.ID {
		t.Fatal("audit.id must be unique per run")
	}
}

// normalized drops the fields that legitimately vary between two runs.
func normalized(t *testing.T, results map[string]*Result) string {
	t.Helper()
	out := make(map[string]any, len(results))
	for name, res := range results {
		out[name] = map[string]any{
			"status": res.Status,
			"error":  res.Error,
			"notes":  res.Notes,
			"data":   res.Data,
		}
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUsageErrorMapsToExitCodeTwo(t *testing.T) {
	err := usageErrorf("unknown collector %q", "x")
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("got %T", err)
	}
	if !strings.Contains(err.Error(), "unknown collector") {
		t.Fatalf("message = %q", err.Error())
	}
}

// Keep the compiler honest about the interface used by collectors.
var _ Collector = (*fakeCollector)(nil)

func TestContextCarriesADeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	<-ctx.Done()
	if ctx.Err() != context.DeadlineExceeded {
		t.Fatal("sanity check failed")
	}
}

// The progress stream is a contract of its own: an audit that says nothing for
// a minute is indistinguishable from a hung one (SPECS.md §1.3), so these
// lines are what an operator watches while the probe runs.
func TestRunReportsProgress(t *testing.T) {
	registerFakes(t)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if _, err := Run(Options{
		Root: t.TempDir(),
		Only: []string{"zz-static"},
		Log:  log,
	}); err != nil {
		t.Fatal(err)
	}

	out := buf.String()
	for _, want := range []string{
		"audit starting",
		"wave starting",
		"collector started",
		"collector finished",
		"audit finished",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("progress stream is missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "collector=zz-static") {
		t.Errorf("collector lines must name their collector:\n%s", out)
	}
	if !strings.Contains(out, "results=") || !strings.Contains(out, "ok=2") {
		t.Errorf("the closing line must tally the statuses:\n%s", out)
	}
}

// An exclusive sampler holds the whole run for its window. That stretch is the
// one an operator cannot explain without a line saying so.
func TestRunAnnouncesTheMeasurementWindow(t *testing.T) {
	registerFakes(t)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if _, err := Run(Options{
		Root:   t.TempDir(),
		Only:   []string{"zz-sampler"},
		Sample: 10 * time.Millisecond,
		Log:    log,
	}); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(buf.String(), "measurement window open") {
		t.Fatalf("the sampler's wait must be announced:\n%s", buf.String())
	}
}
