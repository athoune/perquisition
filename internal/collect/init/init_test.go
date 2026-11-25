package init

import (
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func TestDetectsOpenRCFromArtifacts(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/runlevels/default/networking": "",
		"/etc/runlevels/boot/bootmisc":      "",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	out := res.Data.(data)
	if out.InitSystem != openrc {
		t.Fatalf("init_system = %q, want openrc", out.InitSystem)
	}
	if out.IsContainer {
		t.Fatal("no container marker in this fixture")
	}
}

func TestDetectsDocker(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/.dockerenv":    "",
		"/etc/runlevels": "",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	out := res.Data.(data)
	if !out.IsContainer {
		t.Fatal("/.dockerenv must be a container signal")
	}
	if len(out.Signals) == 0 {
		t.Fatal("signals must explain the verdict")
	}
}

// /proc/1/sched prints the PID in the initial namespace: anything but 1 means
// this PID 1 is not the host's. It is the heuristic that survives cgroup v2.
func TestDetectsContainerFromSchedPID(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/1/sched": "nginx (4242, #threads: 4)\n",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if !res.Data.(data).IsContainer {
		t.Fatal("a host PID different from 1 must be a container signal")
	}
}

func TestUnknownHostIsStillOK(t *testing.T) {
	res := enginetest.Run(t, &collector{}, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if got := res.Data.(data).InitSystem; got != unknown {
		t.Fatalf("init_system = %q, want unknown", got)
	}
}

// Offline mode is partial, not ok: /proc is missing, and pretending the
// detection is complete would hide the gap from the local phase.
func TestOfflineModeIsPartialAndPublishesFacts(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/runlevels": "",
	})
	ctx := enginetest.Context(t, dir, enginetest.Options{Offline: true})
	res := (&collector{}).Collect(ctx)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeOffline {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
	fact, ok := ctx.Facts.Init()
	if !ok {
		t.Fatal("init must publish its facts even when partial")
	}
	if fact.InitSystem != openrc {
		t.Fatalf("fact init_system = %q", fact.InitSystem)
	}
}
