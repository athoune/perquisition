// Unit tests for the shared scanners of internal/svc.
//
// Their job is narrower than the collectors' own fixtures: openrc, systemd and
// init already prove end-to-end that the extraction changed nothing (SPECS.md
// §12). These tests pin the package's contract directly — the ladder, the
// shapes, the budgets — so the future callers (§6.19 supervisors, §6.18
// container interiors) do not have to rediscover it from collector tests.
package svc_test

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/svc"
)

// ---- init detection (SPECS.md §5) ---------------------------------------

// The ladder in one table: PID 1 when /proc answered, artifacts when it did
// not, and "unknown" — never a guess — when neither did (SPECS.md §5).
func TestInitSystem(t *testing.T) {
	tree := func(paths ...string) map[string]string {
		files := map[string]string{}
		for _, p := range paths {
			files[p] = ""
		}
		return files
	}
	cases := []struct {
		name   string
		comm   *string
		files  map[string]string
		want   string
		signal string
	}{
		{name: "pid1 systemd", comm: strPtr("systemd"), want: svc.Systemd, signal: "pid1=systemd"},
		{name: "pid1 openrc-init", comm: strPtr("openrc-init"), want: svc.OpenRC, signal: "pid1=openrc-init"},
		{name: "pid1 init plus runlevels", comm: strPtr("init"),
			files: tree("/etc/runlevels/default/networking"), want: svc.OpenRC, signal: "pid1=init;/etc/runlevels"},
		{name: "pid1 init plus busybox", comm: strPtr("init"),
			files: tree("/bin/busybox"), want: svc.Busybox, signal: "pid1=init;busybox"},
		{name: "pid1 init alone", comm: strPtr("init"), want: svc.Sysvinit, signal: "pid1=init"},
		{name: "artifact systemd", comm: nil,
			files: tree("/run/systemd/system"), want: svc.Systemd, signal: "/run/systemd/system"},
		{name: "artifact openrc", comm: nil,
			files: tree("/etc/runlevels/default/networking"), want: svc.OpenRC, signal: "/etc/runlevels"},
		{name: "artifact sysvinit", comm: nil, files: tree("/etc/inittab"),
			want: svc.Sysvinit, signal: "/etc/inittab"},
		{name: "artifact busybox", comm: nil, files: tree("/usr/bin/busybox"),
			want: svc.Busybox, signal: "busybox binary"},
		// A PID 1 we cannot name falls through to artifacts, and an image with
		// nothing at all is "unknown", not any of the five (§5).
		{name: "unnamed pid1 with no artifact", comm: strPtr("runit"),
			want: svc.Unknown, signal: "no init artifact"},
		{name: "no pid1, no artifact", comm: nil, want: svc.Unknown, signal: "no init artifact"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := enginetest.Context(t, enginetest.Tree(t, tc.files), enginetest.Options{})
			var signals []string
			got := svc.InitSystem(ctx, tc.comm, &signals)
			if got != tc.want {
				t.Errorf("InitSystem = %q, want %q (signals %v)", got, tc.want, signals)
			}
			if len(signals) != 1 || signals[0] != tc.signal {
				t.Errorf("signals = %v, want [%s]", signals, tc.signal)
			}
		})
	}
}

// A nil comm (proc/1/comm was unreadable) is a missing fact, never a panic.
func TestInitSystemNilComm(t *testing.T) {
	ctx := enginetest.Context(t, "", enginetest.Options{})
	var signals []string
	if got := svc.InitSystem(ctx, nil, &signals); got != svc.Unknown {
		t.Errorf("InitSystem = %q, want unknown", got)
	}
}

// ---- OpenRC runlevels (SPECS.md §6.2) -----------------------------------

// The should-run set: levels in ReadDir order, a stacked runlevel recognised
// as such, a dangling symlink kept as a service (a broken one, not a level),
// and a stray file ignored.
func TestScanRunlevels(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":  "",
		"/etc/init.d/crond": "",
		// metrics has no init script: its enabled symlink dangles.
		"/etc/runlevels/NOTES": "a stray file next to the levels",
	})
	symlink := func(target, link string) { enginetest.Symlink(t, dir, target, link) }
	symlink("/etc/init.d/sshd", "/etc/runlevels/boot/sshd")
	symlink("/etc/init.d/crond", "/etc/runlevels/default/crond")
	symlink("/etc/init.d/missing", "/etc/runlevels/default/metrics")
	symlink("/etc/runlevels/boot", "/etc/runlevels/default/boot") // stacked

	ctx := enginetest.Context(t, dir, enginetest.Options{})
	scan, err := svc.ScanRunlevels(ctx)
	if err != nil {
		t.Fatalf("ScanRunlevels: %v", err)
	}
	if scan.Truncated || scan.Unreadable != 0 {
		t.Errorf("Truncated=%v Unreadable=%d, want false/0", scan.Truncated, scan.Unreadable)
	}
	var levels []string
	for _, lv := range scan.Levels {
		levels = append(levels, lv.Name)
	}
	if got, want := strings.Join(levels, ","), "boot,default"; got != want {
		t.Errorf("levels = %s, want %s (the stray file is not a level)", got, want)
	}
	for _, lv := range scan.Levels {
		if lv.Name != "default" {
			continue
		}
		if got, want := strings.Join(lv.Services, ","), "crond,metrics"; got != want {
			t.Errorf("default services = %s, want %s (dangling kept)", got, want)
		}
		if got, want := strings.Join(lv.Stacked, ","), "boot"; got != want {
			t.Errorf("default stacked = %s, want %s", got, want)
		}
	}
	if got, want := strings.Join(scan.Enabled["sshd"], ","), "boot"; got != want {
		t.Errorf("sshd enabled in %q, want %q", scan.Enabled["sshd"], want)
	}
	if _, ok := scan.Enabled["NOTES"]; ok {
		t.Error("a stray file next to the runlevels is not a level and enables nothing")
	}
}

// No /etc/runlevels at all: the error is about that directory, and the scan is
// empty — the collector turns it into its own message (§1.3).
func TestScanRunlevelsAbsent(t *testing.T) {
	ctx := enginetest.Context(t, enginetest.Tree(t, nil), enginetest.Options{})
	scan, err := svc.ScanRunlevels(ctx)
	if err == nil {
		t.Fatal("want an error when /etc/runlevels does not exist")
	}
	if len(scan.Levels) != 0 || len(scan.Enabled) != 0 {
		t.Errorf("scan = %+v, want empty", scan)
	}
}

// ---- systemd unit files (SPECS.md §6.1 source 6) -------------------------

// A top-level .service is installed, a *.wants/ entry is enabled, an absent
// configured directory is skipped, and both lists are sorted.
func TestScanUnitFiles(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/systemd/system/zeta.service":                        "",
		"/etc/systemd/system/alpha.service":                       "",
		"/etc/systemd/system/multi-user.target.wants/app.service": "",
		"/lib/systemd/system/vendor.service":                      "",
		// /run/systemd/system and /usr/lib/systemd/system are absent here:
		// the /lib vs /usr/lib pair is exactly the case that must not double.
	})
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	scan := svc.ScanUnitFiles(ctx)
	if scan.Stats.Truncated || scan.Stats.Unreadable != 0 {
		t.Errorf("Truncated=%v Unreadable=%d, want false/0", scan.Stats.Truncated, scan.Stats.Unreadable)
	}
	if got, want := strings.Join(scan.Installed, ","), "alpha.service,vendor.service,zeta.service"; got != want {
		t.Errorf("installed = %s, want %s (sorted)", got, want)
	}
	if !scan.Enabled["app.service"] {
		t.Errorf("enabled = %v, want app.service", scan.Enabled)
	}
	if scan.Enabled["alpha.service"] {
		t.Error("a top-level unit file is installed, not enabled")
	}
	if got, want := strings.Join(scan.Stats.Dirs, ","), "/etc/systemd/system,/lib/systemd/system"; got != want {
		t.Errorf("dirs = %s, want %s (only the directories that exist)", got, want)
	}
	if scan.Stats.Files != 3 {
		t.Errorf("files = %d, want 3 (two here, one in /lib)", scan.Stats.Files)
	}

	// Deterministic: same tree, same scan (SPECS.md §1.6).
	again := svc.ScanUnitFiles(ctx)
	if strings.Join(again.Installed, ",") != strings.Join(scan.Installed, ",") {
		t.Error("two scans of the same tree disagreed")
	}
}

// A context without keywords.yaml (possible in a direct embedding) yields no
// configured directories rather than a default guess: the auditor tunes them.
func TestUnitDirsWithoutConfig(t *testing.T) {
	ctx := enginetest.Context(t, "", enginetest.Options{})
	ctx.Config = nil
	if dirs := svc.UnitDirs(ctx); dirs != nil {
		t.Errorf("UnitDirs = %v, want nil", dirs)
	}
	scan := svc.ScanUnitFiles(ctx)
	if len(scan.Installed) != 0 || len(scan.Enabled) != 0 {
		t.Errorf("scan = %+v, want empty", scan)
	}
}

func strPtr(s string) *string { return &s }
