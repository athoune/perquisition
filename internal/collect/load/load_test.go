package load

import (
	"strings"
	"testing"
	"time"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

const statWithSteal = `cpu  100 0 50 800 20 5 5 20 0 0
cpu0 50 0 25 400 10 2 3 10 0 0
cpu1 50 0 25 400 10 3 2 10 0 0
intr 12345
ctxt 999
`

const statWithoutSteal = `cpu  100 0 50 800 20 5 5
cpu0 100 0 50 800 20 5 5
`

const pressureCPU = `some avg10=1.50 avg60=0.75 avg300=0.10 total=9876
`

const pressureIO = `some avg10=0.10 avg60=0.05 avg300=0.01 total=100
full avg10=0.02 avg60=0.01 avg300=0.00 total=50
`

func TestCollectorReportsStealAndSinceBoot(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/stat":            statWithSteal,
		"/proc/loadavg":         "0.52 0.58 0.59 2/1234 56789\n",
		"/proc/uptime":          "12345.67 34567.89\n",
		"/proc/pressure/cpu":    pressureCPU,
		"/proc/pressure/io":     pressureIO,
		"/proc/pressure/memory": pressureIO,
	})

	c := enginetest.Lookup(t, "load")
	// Sample 0: the test must not sleep, and the since-boot numbers are the
	// ones that make a steal value interpretable anyway.
	res := enginetest.Run(t, c, dir, enginetest.Options{Sample: 0})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := res.Data.(data)
	if out.UptimeSeconds == nil || *out.UptimeSeconds != 12345.67 {
		t.Errorf("uptime = %v", out.UptimeSeconds)
	}
	if out.LoadAvg == nil || out.LoadAvg.One != 0.52 {
		t.Errorf("loadavg = %v", out.LoadAvg)
	}
	if out.Stat == nil || out.Stat.CPUs != 2 {
		t.Fatalf("stat = %+v", out.Stat)
	}
	if out.Stat.Window != nil {
		t.Error("window must be null when sampling is disabled")
	}
	if out.Stat.SinceBoot == nil || out.Stat.SinceBoot.Steal == nil {
		t.Fatal("since_boot.steal must be reported when the kernel has 8 fields")
	}
	if got := *out.Stat.SinceBoot.Steal; got < 1.9 || got > 2.1 {
		t.Errorf("steal = %.2f, want ~2%% (20 of 1000 jiffies)", got)
	}
	if out.Pressure == nil || out.Pressure.CPU == nil || out.Pressure.IO.Full == nil {
		t.Errorf("pressure = %+v", out.Pressure)
	}
	if !hasNote(res, "sampling disabled") {
		t.Errorf("missing note about --sample 0: %v", res.Notes)
	}
}

func TestCollectorHandlesKernelsWithoutSteal(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/stat":    statWithoutSteal,
		"/proc/loadavg": "1.00 2.00 3.00 1/100 999\n",
	})

	c := enginetest.Lookup(t, "load")
	res := enginetest.Run(t, c, dir, enginetest.Options{Sample: 0})
	if res.Status != engine.StatusOK {
		t.Fatalf("a missing steal field is not an error, got %s", res.Status)
	}
	out := res.Data.(data)
	if out.Stat.SinceBoot.Steal != nil {
		t.Error("steal must be null, not 0, when the kernel does not report it")
	}
	if !hasNote(res, "PSI unavailable") {
		t.Errorf("missing PSI note: %v", res.Notes)
	}
}

// The sample window exists to measure the host, so the collector must be the
// only thing running. Its exclusivity is declared in Meta and enforced by the
// engine; this test pins the declaration.
func TestCollectorIsExclusive(t *testing.T) {
	c := enginetest.Lookup(t, "load")
	meta := c.Meta()
	if !meta.Exclusive {
		t.Error("load must be Exclusive or the sample measures the audit itself")
	}
	if !meta.RuntimeOnly {
		t.Error("load reads /proc: it is runtime-only and must be skipped by --root")
	}
	if meta.Priority >= 50 {
		t.Error("load must run before the fan-out")
	}
}

func TestNoProcIsAnError(t *testing.T) {
	c := enginetest.Lookup(t, "load")
	res := enginetest.Run(t, c, t.TempDir(), enginetest.Options{Sample: 0})
	if res.Status != engine.StatusError || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
}

func TestSampleWindowIsBoundedByTheDeadline(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/stat":    statWithSteal,
		"/proc/loadavg": "0.00 0.00 0.00 1/1 1\n",
	})
	c := enginetest.Lookup(t, "load")
	start := time.Now()
	res := enginetest.Run(t, c, dir, enginetest.Options{
		Sample:  5 * time.Second,
		Timeout: 100 * time.Millisecond,
	})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("collector outlived its deadline by %s", elapsed)
	}
	if res.Status != engine.StatusOK {
		t.Fatalf("the since-boot data is still valid, got %s", res.Status)
	}
	if !hasNote(res, "interrupted") {
		t.Errorf("missing interruption note: %v", res.Notes)
	}
}

func hasNote(res *engine.Result, substr string) bool {
	for _, note := range res.Notes {
		if strings.Contains(note.Message, substr) {
			return true
		}
	}
	return false
}
