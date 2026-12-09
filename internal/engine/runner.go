package engine

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/athoune/perquisition/internal/buildinfo"
	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/execx"
	"github.com/athoune/perquisition/internal/facts"
	"github.com/athoune/perquisition/internal/fsx"
)

// Options configures one audit run.
type Options struct {
	// Root is the audited directory. Empty means the live host.
	Root string
	// Only selects collectors by name. Empty means all of them.
	Only []string
	// Skip removes collectors by name.
	Skip []string
	// Sample is the measurement window handed to sampled collectors.
	Sample time.Duration
	// Timeout overrides the per-collector deadline from keywords.yaml.
	Timeout time.Duration
	// Overall is an optional watchdog over the whole run. When it fires, the
	// audit is still emitted: unfinished collectors report a timeout.
	Overall time.Duration
	// RawPkgDB enables --collect-raw-pkgdb.
	RawPkgDB bool
	// Log receives human diagnostics. Nil discards them.
	Log *slog.Logger
	// Now is a test seam.
	Now func() time.Time
}

// UsageError marks a request the operator has to fix (unknown collector name,
// skipping a prerequisite). main maps it to exit code 2 (SPECS.md §3).
type UsageError struct{ Message string }

func (e *UsageError) Error() string { return e.Message }

func usageErrorf(format string, args ...any) *UsageError {
	return &UsageError{Message: fmt.Sprintf(format, args...)}
}

// selection is the resolved collector set, split so the envelope can show why a
// collector is missing.
type selection struct {
	requested []Collector
	implicit  []Collector
	excluded  []Collector
}

// all returns the collectors to run, in scheduling order.
func (s *selection) all() []Collector {
	out := make([]Collector, 0, len(s.requested)+len(s.implicit))
	out = append(out, s.requested...)
	out = append(out, s.implicit...)
	sort.Slice(out, func(i, j int) bool {
		mi, mj := out[i].Meta(), out[j].Meta()
		if mi.Priority != mj.Priority {
			return mi.Priority < mj.Priority
		}
		return mi.Name < mj.Name
	})
	return out
}

// Run performs the audit and returns the envelope. An error means no audit can
// be produced at all (unopenable root, broken embedded config, bad selection);
// everything else is reported inside the envelope, because a partial audit is
// still evidence (SPECS.md §1.3).
func Run(opts Options) (*Envelope, error) {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	applyMemoryLimit()

	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}

	rootDir := opts.Root
	if rootDir == "" {
		rootDir = "/"
	}
	root, err := fsx.Open(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	sel, err := selectCollectors(opts.Only, opts.Skip)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = cfg.Collector.Timeout.Or(15 * time.Second)
	}

	base := context.Background()
	if opts.Overall > 0 {
		var cancel context.CancelFunc
		base, cancel = context.WithTimeout(base, opts.Overall)
		defer cancel()
	}

	r := &runner{
		root:     root,
		cfg:      cfg,
		offline:  !root.Live(),
		sample:   opts.Sample,
		timeout:  timeout,
		rawPkgDB: opts.RawPkgDB,
		log:      log,
		facts:    facts.NewSet(),
		base:     base,
		sem:      make(chan struct{}, parallelism()),
		exec: &execx.Runner{
			Offline: !root.Live(),
			Path:    cfg.Exec.Path,
			Timeout: cfg.Exec.Timeout.Or(execx.DefaultTimeout),
			Log:     log,
		},
	}

	colls := sel.all()
	log.Info("audit starting",
		"collectors", len(colls),
		"sample", opts.Sample,
		"per_collector", timeout,
		"offline", r.offline,
		"slots", cap(r.sem))

	started := now()
	results := r.execute(colls)

	env := r.envelope(started, now(), results, sel)
	log.Info("audit finished", "duration_ms", env.Audit.DurationMS, "results", tally(results))
	return env, nil
}

// tally is the one-line shape of an audit for the STDERR progress stream:
// "ok=11 partial=2 skipped=1". A map is deliberately avoided — slog sorts
// attribute keys, not map entries, so the line would not be stable.
func tally(results map[string]*Result) string {
	counts := map[string]int{}
	for _, res := range results {
		counts[string(res.Status)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	return strings.Join(parts, " ")
}

type runner struct {
	root     *fsx.Root
	cfg      *config.Keywords
	exec     *execx.Runner
	facts    *facts.Set
	offline  bool
	sample   time.Duration
	timeout  time.Duration
	rawPkgDB bool
	log      *slog.Logger
	base     context.Context
	sem      chan struct{}
}

// execute runs the collectors wave by wave.
//
// Collectors with the same Priority form a wave and run concurrently; an
// Exclusive collector gets a wave of its own. That gives `load` the quiet
// machine it measures (SPECS.md §13, collector finding 7) without any collector
// knowing about the scheduler.
func (r *runner) execute(colls []Collector) map[string]*Result {
	results := make(map[string]*Result, len(colls))
	for _, wave := range buildWaves(colls) {
		// One line per wave is what makes the silent stretches explainable:
		// the operator sees which collectors are running now, and which are
		// still queued behind them.
		r.log.Info("wave starting",
			"priority", wave[0].Meta().Priority,
			"collectors", strings.Join(names(wave), " "))
		out := make([]*Result, len(wave))
		var wg sync.WaitGroup
		for i, c := range wave {
			wg.Add(1)
			go func(i int, c Collector) {
				defer wg.Done()
				out[i] = r.runOne(c)
			}(i, c)
		}
		wg.Wait()
		for i, c := range wave {
			results[c.Meta().Name] = out[i]
		}
	}
	return results
}

func buildWaves(colls []Collector) [][]Collector {
	var waves [][]Collector
	for i := 0; i < len(colls); {
		priority := colls[i].Meta().Priority
		var group []Collector
		alone := false
		j := i
		for j < len(colls) && colls[j].Meta().Priority == priority {
			if colls[j].Meta().Exclusive {
				alone = true
			}
			group = append(group, colls[j])
			j++
		}
		if alone {
			for _, c := range group {
				waves = append(waves, []Collector{c})
			}
		} else {
			waves = append(waves, group)
		}
		i = j
	}
	return waves
}

// deadline is how long one collector may take.
//
// An exclusive sampler spends its budget waiting for a measurement window on
// purpose, so that window is added to the deadline instead of being counted
// against it. Without this, the default one-minute sample against the 15 s
// per-collector budget would report `load` as timed out on every single audit —
// the probe would fail at its own default settings.
func (r *runner) deadline(meta Meta) time.Duration {
	if meta.Exclusive && r.sample > 0 {
		return r.timeout + r.sample
	}
	return r.timeout
}

func (r *runner) runOne(c Collector) *Result {
	meta := c.Meta()

	// Offline mode is enforced here, once, rather than in every collector: a
	// runtime collector that forgets the rule would silently audit the
	// operator's machine instead of the image (SPECS.md §4).
	if r.offline && meta.RuntimeOnly {
		return Skipped(CodeOffline, "offline mode: runtime data unavailable")
	}

	// The slot is acquired before the clock starts: queueing behind other
	// collectors is the engine's cost, not the collector's budget.
	queued := time.Now()
	r.sem <- struct{}{}
	defer func() { <-r.sem }()
	if wait := time.Since(queued); wait > 5*time.Millisecond {
		r.log.Debug("queued for a collector slot",
			"collector", meta.Name,
			"wait_ms", wait.Milliseconds())
	}

	if err := r.base.Err(); err != nil {
		return Skippedf(CodeTimeout, "not started: overall timeout: %v", err)
	}

	// The two lines a long audit lives on: that this collector started (and
	// when), and that an exclusive sampler is deliberately holding the run
	// for its measurement window. Without them the run is a silence that
	// looks exactly like a hang.
	r.log.Info("collector started", "collector", meta.Name, "deadline", r.deadline(meta))
	if meta.Exclusive && r.sample > 0 {
		r.log.Info("measurement window open: waiting",
			"collector", meta.Name,
			"window", r.sample)
	}

	ctx, cancel := context.WithTimeout(r.base, r.deadline(meta))
	defer cancel()

	cctx := &Context{
		Context:  ctx,
		Root:     r.root,
		Offline:  r.offline,
		Exec:     r.exec,
		Config:   r.cfg,
		Sample:   r.sample,
		Log:      r.log.With("collector", meta.Name),
		Facts:    r.facts,
		RawPkgDB: r.rawPkgDB,
	}

	start := time.Now()
	res := r.guard(c, cctx)
	elapsed := time.Since(start)
	if res == nil {
		res = Failedf(CodeInternal, nil, "collector %s returned no result", meta.Name)
	}
	res.DurationMS = elapsed.Milliseconds()

	// A collector that returned ok while its deadline was firing did not
	// actually finish. Downgrading is the honest reading.
	if ctx.Err() == context.DeadlineExceeded && res.Status == StatusOK {
		res = Partialf(CodeTimeout, res.Data, "collector %s hit its %s deadline", meta.Name, r.deadline(meta))
		res.DurationMS = elapsed.Milliseconds()
	}

	if err := res.Validate(); err != nil {
		r.log.Warn("collector violated the result contract",
			"collector", meta.Name, "error", err)
		res = Failedf(CodeInternal, err, "collector %s violated the result contract", meta.Name)
		res.DurationMS = elapsed.Milliseconds()
	}

	// Info, not Debug: this is the line that says an audit is alive. The
	// per-command detail stays at Debug, behind -verbose.
	r.log.Info("collector finished",
		"collector", meta.Name,
		"status", res.Status,
		"duration_ms", res.DurationMS)
	return res
}

// guard isolates a collector: a panic becomes an error result, never a dead
// audit (SPECS.md §1.3). The stack is kept, truncated, because a panic in a
// released binary is otherwise unreproducible.
func (r *runner) guard(c Collector, ctx *Context) (res *Result) {
	defer func() {
		if p := recover(); p != nil {
			stack := debug.Stack()
			if len(stack) > 4096 {
				stack = stack[:4096]
			}
			name := c.Meta().Name
			res = &Result{
				Status: StatusError,
				Error: &Error{
					Code:    CodeInternal,
					Message: fmt.Sprintf("collector %s panicked", name),
					Detail: map[string]any{
						"panic": fmt.Sprint(p),
						"stack": string(stack),
					},
				},
			}
			r.log.Error("collector panicked", "collector", name, "panic", p)
		}
	}()
	return c.Collect(ctx)
}

// selectCollectors resolves --only/--skip. Prerequisites are always added: a
// collector that publishes facts must not be optional, or every consumer would
// have to handle its absence.
func selectCollectors(only, skip []string) (*selection, error) {
	all := Registered()
	if len(all) == 0 {
		return nil, fmt.Errorf("engine: no collector registered (is internal/collect/all imported?)")
	}

	known := make(map[string]bool, len(all))
	for _, c := range all {
		known[c.Meta().Name] = true
	}
	skipSet := make(map[string]bool, len(skip))
	for _, name := range skip {
		if !known[name] {
			return nil, usageErrorf("unknown collector %q (known: %v)", name, Names())
		}
		skipSet[name] = true
	}
	want := make(map[string]bool, len(only))
	for _, name := range only {
		if !known[name] {
			return nil, usageErrorf("unknown collector %q (known: %v)", name, Names())
		}
		want[name] = true
	}
	if len(only) == 0 {
		for name := range known {
			want[name] = true
		}
	}

	sel := &selection{}
	for _, c := range all {
		meta := c.Meta()
		selected := want[meta.Name] && !skipSet[meta.Name]
		if selected {
			sel.requested = append(sel.requested, c)
			continue
		}
		if meta.Prerequisite {
			if skipSet[meta.Name] {
				return nil, usageErrorf("collector %q is a prerequisite and cannot be skipped", meta.Name)
			}
			sel.implicit = append(sel.implicit, c)
			continue
		}
		sel.excluded = append(sel.excluded, c)
	}
	if len(sel.requested) == 0 {
		return nil, usageErrorf("no collector selected")
	}
	return sel, nil
}

func (r *runner) envelope(started, finished time.Time, results map[string]*Result, sel *selection) *Envelope {
	env := &Envelope{
		SchemaVersion: SchemaVersion,
		Probe: Probe{
			Name:         buildinfo.Name,
			Version:      ProbeVersion(buildinfo.Version),
			Commit:       buildinfo.Commit,
			BuiltAt:      buildinfo.BuiltAt,
			ConfigSHA256: config.SHA256(),
		},
		Audit: Audit{
			ID:             newAuditID(),
			Mode:           ModeLive,
			StartedAt:      Timestamp(started),
			FinishedAt:     Timestamp(finished),
			DurationMS:     finished.Sub(started).Milliseconds(),
			Hostname:       hostname(),
			MachineID:      machineID(r.root),
			BootID:         bootID(r.offline),
			Kernel:         kernelRelease(),
			Arch:           runtime.GOARCH,
			Privileges:     privileges(r.offline),
			SampleWindowMS: r.sample.Milliseconds(),
			PeakRSSBytes:   peakRSSBytes(),
			Requested:      names(sel.requested),
			Implicit:       names(sel.implicit),
			Excluded:       names(sel.excluded),
		},
		Results: results,
	}
	if r.offline {
		env.Audit.Mode = ModeOffline
		dir := r.root.Dir()
		env.Audit.Root = &dir
	}
	if init, ok := r.facts.Init(); ok {
		container := init.IsContainer
		env.Audit.Container = &container
		system := init.InitSystem
		env.Audit.InitSystem = &system
	}
	// Never an empty array in JSON: `null` and `[]` mean different things to a
	// consumer, and "nothing was excluded" is a fact.
	if env.Audit.Implicit == nil {
		env.Audit.Implicit = []string{}
	}
	if env.Audit.Excluded == nil {
		env.Audit.Excluded = []string{}
	}
	return env
}

func names(colls []Collector) []string {
	out := make([]string, 0, len(colls))
	for _, c := range colls {
		out = append(out, c.Meta().Name)
	}
	sort.Strings(out)
	return out
}

// parallelism bounds concurrent collectors. Beyond a handful, the audit becomes
// its own load and the `load` numbers stop describing the host.
func parallelism() int {
	n := runtime.GOMAXPROCS(0)
	if n < 2 {
		return 2
	}
	if n > 8 {
		return 8
	}
	return n
}
