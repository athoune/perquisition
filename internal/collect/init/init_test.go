package init

import (
	"strings"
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

// A pod on a cgroup v1 node carries its container in the cgroup path, and that
// is the spelling the code looks for. This pins the parser against a shape
// taken from the format, not from a measurement: it proves we read `kubepods`
// when it is there, and nothing about whether a given orchestrator writes it.
func TestDetectsPodFromKubepodsCgroup(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/1/cgroup": "12:pids:/kubepods/besteffort/pod3f2a/9c1d\n" +
			"11:memory:/kubepods/besteffort/pod3f2a/9c1d\n" +
			"0::/\n",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	out := res.Data.(data)
	if !out.IsContainer {
		t.Fatal("a kubepods cgroup path must be a container signal")
	}
	if !contains(out.Signals, "cgroup:kubepods") {
		t.Errorf("signals = %v, want cgroup:kubepods to explain the verdict", out.Signals)
	}
}

// The other half of the same question, and the one that protects the audit: on
// a cgroup v2 host `/proc/1/cgroup` is a path under the unified hierarchy
// (`0::/init.scope` here, `0::/` inside a pod with a private cgroup namespace),
// and none of the needles may match it. A false positive here would tell the
// local phase that a server is a container.
func TestCgroupV2PathAloneIsNotAContainer(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/1/cgroup": "0::/init.scope\n",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	out := res.Data.(data)
	if out.IsContainer {
		t.Fatalf("is_container = true with signals %v, want false: a v2 path is not a runtime", out.Signals)
	}
	for _, s := range out.Signals {
		if strings.HasPrefix(s, "cgroup:") {
			t.Errorf("signal %q matched a v2 path", s)
		}
	}
}

// An overlay rootfs is what a KVM guest built from an image looks like, and it
// is the shape two audits of the reference host had: `mount:overlay` fired as
// a signal while `is_container` stayed false. Weak evidence, recorded and not
// decisive (§5), and this test is what keeps it that way.
func TestOverlayRootfsAloneIsNotAContainer(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/self/mountinfo": "123 45 0:50 / / rw,relatime - overlay overlay " +
			"rw,lowerdir=/var/lib/docker/overlay2/l/ABCD,upperdir=/var/lib/docker/overlay2/EFGH/diff\n",
	})
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	out := res.Data.(data)
	if out.IsContainer {
		t.Fatalf("is_container = true with signals %v, want false", out.Signals)
	}
	if !contains(out.Signals, "mount:overlay") {
		t.Errorf("signals = %v, want the overlay recorded even though it decides nothing", out.Signals)
	}
}

// contains is local to these tests: the collector has no use for it.
func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
