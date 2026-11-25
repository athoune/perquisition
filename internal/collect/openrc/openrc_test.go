package openrc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/facts"
)

// collect runs the collector with the same contract checks as
// enginetest.Run, plus two powers a collector test needs: the init fact is
// set explicitly (this collector gates on it), and the context can be mutated
// before the run (fake exec PATH, output cap).
//
// The exec PATH is always pinned to an empty directory unless mutate says
// otherwise: on a host that actually has OpenRC installed, a default PATH
// would run the *host's* rc-status against the *host's* runlevels and quietly
// turn a fixture test into a machine-dependent one.
func collect(t *testing.T, dir, initSystem string, opts enginetest.Options, mutate func(*engine.Context)) *engine.Result {
	t.Helper()
	c := enginetest.Lookup(t, "openrc")
	ctx := enginetest.Context(t, dir, opts)
	ctx.Facts.SetInit(facts.Init{InitSystem: initSystem})
	ctx.Exec.Path = []string{t.TempDir()}
	if mutate != nil {
		mutate(ctx)
	}
	res := c.Collect(ctx)
	if res == nil {
		t.Fatal("Collect returned nil")
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("invalid result: %v", err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatalf("result is not JSON-marshalable: %v", err)
	}
	return res
}

// fakeBin installs an executable script named name in a fresh directory and
// returns that directory (to be used as the exec PATH). When record is
// non-empty the script is given that path, so a test can assert on argv.
func fakeBin(t *testing.T, name, script, record string) string {
	t.Helper()
	dir := t.TempDir()
	script = strings.ReplaceAll(script, "{{record}}", record)
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
	return dir
}

// rcStatusScript wraps a transcript in a fake rc-status that prints it.
func rcStatusScript(transcript string) string {
	lines := strings.Split(strings.TrimRight(transcript, "\n"), "\n")
	var b strings.Builder
	b.WriteString("#!/bin/sh\nprintf '%s\\n' \\\n")
	for i, l := range lines {
		b.WriteString("\t'" + l + "'")
		if i < len(lines)-1 {
			b.WriteString(" \\\n")
		} else {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func noteText(res *engine.Result) string {
	var b strings.Builder
	for _, n := range res.Notes {
		b.WriteString(n.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestMetaIsNoLongerAStub(t *testing.T) {
	meta := enginetest.Lookup(t, "openrc").Meta()
	if meta.Stub {
		t.Fatal("Meta.Stub must be false once Collect is implemented")
	}
	if meta.Summary == "" {
		t.Fatal("Meta.Summary is required for --list-collectors")
	}
	if meta.RuntimeOnly || meta.Prerequisite || meta.Exclusive {
		t.Fatalf("unexpected Meta flags: %+v", meta)
	}
}

func TestGateSkipsHostsThatAreNotOpenRC(t *testing.T) {
	cases := []struct {
		initSystem string
		wantStatus engine.Status
		wantCode   engine.Code
	}{
		{"", engine.StatusSkipped, engine.CodeNotFound},
		{"systemd", engine.StatusSkipped, engine.CodeNotFound},
		{"sysvinit", engine.StatusSkipped, engine.CodeNotFound},
		// SPECS.md §6.2: legacy busybox without OpenRC is an explicit skip.
		{"busybox", engine.StatusSkipped, engine.CodeUnsupported},
	}
	for _, tc := range cases {
		res := collect(t, "", tc.initSystem, enginetest.Options{}, nil)
		if res.Status != tc.wantStatus || res.Error.Code != tc.wantCode {
			t.Errorf("init_system=%q: got %s/%s, want %s/%s",
				tc.initSystem, res.Status, res.Error.Code, tc.wantStatus, tc.wantCode)
		}
	}
	if msg := collect(t, "", "systemd", enginetest.Options{}, nil).Error.Message; !strings.Contains(msg, "systemd") {
		t.Errorf("skip message should name the init system, got %q", msg)
	}
}

// Detection claims OpenRC but the tree offers nothing: that is an error, not a
// skip — the init collector only says "openrc" when it saw evidence.
func TestOpenRCFactWithEmptyTreeFails(t *testing.T) {
	res := collect(t, "", "openrc", enginetest.Options{}, nil)
	if res.Status != engine.StatusError || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want error/not_found", res.Status, res.Error)
	}
}

// The full file-fallback path: runlevels drive should-run, /run/openrc drives
// state, and an enabled service with no marker is stopped (OpenRC's own
// default), which is exactly what makes it a violation.
func TestRunlevelsAndFileFallback(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":     "#!/sbin/openrc-run\n",
		"/etc/init.d/crond":    "#!/sbin/openrc-run\n",
		"/etc/init.d/netmount": "#!/sbin/openrc-run\n",
		"/etc/init.d/hostname": "#!/sbin/openrc-run\n",
		"/etc/init.d/procfs":   "#!/sbin/openrc-run\n",
		// metrics intentionally has no init script: a dangling enabled
		// symlink is a broken service, not a stacked runlevel.
		"/run/openrc/softlevel": "default\n",
	})
	symlink := func(target, link string) { enginetest.Symlink(t, dir, target, link) }
	for _, lv := range [][2]string{
		{"sysinit", "hostname"}, {"sysinit", "procfs"},
		{"boot", "sshd"},
		{"default", "crond"}, {"default", "netmount"}, {"default", "metrics"},
	} {
		symlink("/etc/init.d/"+lv[1], "/etc/runlevels/"+lv[0]+"/"+lv[1])
	}
	symlink("/etc/init.d/metrics", "/etc/runlevels/default/metrics") // dangling
	symlink("/etc/runlevels/boot", "/etc/runlevels/default/boot")    // stacked runlevel
	symlink("/etc/init.d/hostname", "/run/openrc/started/hostname")
	symlink("/etc/init.d/procfs", "/run/openrc/started/procfs")
	symlink("/etc/init.d/crond", "/run/openrc/started/crond")
	symlink("/etc/init.d/netmount", "/run/openrc/failed/netmount")

	res := collect(t, dir, "openrc", enginetest.Options{}, nil)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)
	if out.StateSource != stateRunOpenRC {
		t.Errorf("state_source = %q, want %q", out.StateSource, stateRunOpenRC)
	}
	if out.CurrentRunlevel == nil || *out.CurrentRunlevel != "default" {
		t.Errorf("current_runlevel = %v", out.CurrentRunlevel)
	}

	var gotLevels []string
	for _, lv := range out.Runlevels {
		gotLevels = append(gotLevels, lv.Name)
	}
	if want := "boot,default,sysinit"; strings.Join(gotLevels, ",") != want {
		t.Errorf("runlevels = %v, want %s", gotLevels, want)
	}
	for _, lv := range out.Runlevels {
		if lv.Name == "default" {
			if want := "crond,metrics,netmount"; strings.Join(lv.Services, ",") != want {
				t.Errorf("default services = %v, want %s", lv.Services, want)
			}
			if strings.Join(lv.Stacked, ",") != "boot" {
				t.Errorf("default stacked = %v", lv.Stacked)
			}
		}
	}

	var gotServices []string
	byName := map[string]service{}
	for _, s := range out.Services {
		gotServices = append(gotServices, s.Name)
		byName[s.Name] = s
	}
	if want := "crond,hostname,metrics,netmount,procfs,sshd"; strings.Join(gotServices, ",") != want {
		t.Errorf("services = %v, want %s", gotServices, want)
	}
	if s := byName["sshd"]; !s.Enabled || s.State != "stopped" || strings.Join(s.Runlevels, ",") != "boot" {
		t.Errorf("sshd = %+v", s)
	}
	if s := byName["crond"]; !s.Enabled || s.State != "started" {
		t.Errorf("crond = %+v", s)
	}
	// The dangling symlink still resolves as a service and is judged from
	// /run/openrc like any other enabled entry.
	if s := byName["metrics"]; !s.Enabled || s.State != "stopped" {
		t.Errorf("metrics = %+v", s)
	}

	var gotViolations []string
	for _, v := range out.Violations {
		gotViolations = append(gotViolations, v.Name)
		if v.Cause != nil {
			t.Errorf("violation %s has a cause without a runnable rc-service: %v", v.Name, *v.Cause)
		}
	}
	if want := "metrics,netmount,sshd"; strings.Join(gotViolations, ",") != want {
		t.Errorf("violations = %v, want %s", gotViolations, want)
	}
	if len(out.Failed) != 1 || out.Failed[0].Name != "netmount" || out.Failed[0].State != "failed" {
		t.Errorf("failed = %+v", out.Failed)
	}

	// Deterministic output: same fixture, same bytes (SPECS.md §1.6).
	again := collect(t, dir, "openrc", enginetest.Options{}, nil)
	a, _ := json.Marshal(res.Data)
	b, _ := json.Marshal(again.Data)
	if string(a) != string(b) {
		t.Error("two runs on the same fixture produced different JSON")
	}
}

// Runlevels exist but there is no runtime state anywhere: partial with an
// explicit machine-readable reason, never ok-with-empty-state, and nothing
// judged.
func TestMissingRuntimeStateIsPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		// Regular files are fine here: a runlevel entry is a service whether
		// or not it is a symlink, and there is deliberately no /run/openrc.
		"/etc/init.d/sshd":             "",
		"/etc/runlevels/default/sshd":  "",
		"/etc/runlevels/default/crond": "",
	})
	res := collect(t, dir, "openrc", enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want partial/not_found", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "runtime state unavailable") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if out.StateSource != stateNone {
		t.Errorf("state_source = %q", out.StateSource)
	}
	if len(out.Services) != 2 {
		t.Errorf("services = %d, want both enabled ones listed with unknown state", len(out.Services))
	}
	if len(out.Violations) != 0 {
		t.Errorf("nothing may be judged without state, got %v", out.Violations)
	}
	if !strings.Contains(noteText(res), "no reported state") {
		t.Errorf("expected an unknown-state note, got %v", res.Notes)
	}
}

func TestParseRCStatus(t *testing.T) {
	out := "" +
		" * Caching service dependencies ... [ ok ]\n" +
		"Runlevel: default\n" +
		" crond                      [  started  ]\n" +
		" sshd                       [  stopped  ]\n" +
		" netmount                   [  started 1 day(s) 02:03:04 (7) ]\n" +
		"Runlevel: boot\n" +
		" syslogd                    [  started  ]\n" +
		"Dynamic Runlevel: manual\n" +
		" leftover                   [  unsupervised ]\n" +
		"Dynamic Runlevel: hotplugged\n" +
		" net.wlan0                  [  crashed  ]\n" +
		"Runlevel: default\n" +
		" sshd                       [  started  ]\n" // duplicate: first occurrence wins

	got := parseRCStatus(out)
	want := map[string]string{
		"crond":     "started",
		"sshd":      "stopped", // first wins, deterministically
		"netmount":  "started", // uptime suffix stripped
		"syslogd":   "started",
		"leftover":  "unsupervised",
		"net.wlan0": "crashed",
	}
	for name, st := range want {
		if got[name] != st {
			t.Errorf("%s = %q, want %q", name, got[name], st)
		}
	}
	if len(got) != len(want) {
		t.Errorf("parsed %d services (%v), want %d", len(got), got, len(want))
	}
	// Chatter and headers must not become services.
	for _, noise := range []string{"*", "Caching", "Runlevel:", "Dynamic"} {
		if _, ok := got[noise]; ok {
			t.Errorf("%q was parsed as a service", noise)
		}
	}
}

// The live path: rc-status answers in one exec, -a covers every runlevel, and
// the argv is asserted so a flag regression cannot pass silently.
func TestRCStatusExecPath(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":             "",
		"/etc/init.d/crond":            "",
		"/etc/init.d/syslogd":          "",
		"/etc/runlevels/default/sshd":  "",
		"/etc/runlevels/default/crond": "",
		"/etc/runlevels/boot/syslogd":  "",
	})
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	bin := fakeBin(t, "rc-status", `#!/bin/sh
printf '%s\n' "$@" > "{{record}}"
printf '%s\n' \
	' * Caching service dependencies ... [ ok ]' \
	'Runlevel: default' \
	' crond                      [  started  ]' \
	' sshd                       [  stopped  ]' \
	'Runlevel: boot' \
	' syslogd                    [  started  ]' \
	'Dynamic Runlevel: manual' \
	' leftover                   [  started  ]'
`, argsFile)

	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{bin}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes=%v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)
	if out.StateSource != stateRCStatus {
		t.Errorf("state_source = %q", out.StateSource)
	}
	if out.CurrentRunlevel != nil {
		t.Errorf("current_runlevel must be null without softlevel, got %v", out.CurrentRunlevel)
	}
	if len(out.Services) != 4 {
		t.Errorf("services = %d (%v), want 4", len(out.Services), out.Services)
	}
	if len(out.Violations) != 1 || out.Violations[0].Name != "sshd" {
		t.Errorf("violations = %+v", out.Violations)
	}
	argv, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("rc-status was not executed: %v", err)
	}
	if got := strings.TrimSpace(string(argv)); got != "-a\n-C" {
		t.Errorf("rc-status argv = %q, want -a -C", got)
	}
}

// Causes come from `rc-service <unit> status`, tailing both streams: stopped
// prints on stdout (einfo), crashed on stderr (eerror).
func TestCauseIsRCServiceStatusTail(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":            "",
		"/etc/runlevels/default/sshd": "",
	})
	statusBin := fakeBin(t, "rc-status", rcStatusScript("Runlevel: default\n sshd [ stopped ]"), "")
	argsFile := filepath.Join(t.TempDir(), "rc-service-args.txt")
	serviceBin := fakeBin(t, "rc-service", `#!/bin/sh
printf '%s\n' "$@" >> "{{record}}"
printf '%s\n' ' * status: stopped'
printf '%s\n' ' * daemon not running' >&2
`, argsFile)

	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin, serviceBin}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Violations) != 1 {
		t.Fatalf("violations = %+v", out.Violations)
	}
	cause := out.Violations[0].Cause
	if cause == nil {
		t.Fatal("violation has no cause")
	}
	if !strings.Contains(*cause, "status: stopped") || !strings.Contains(*cause, "daemon not running") {
		t.Errorf("cause = %q, want both streams", *cause)
	}
	argv, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(argv)); got != "sshd\nstatus" {
		t.Errorf("rc-service argv = %q, want \"sshd status\"", got)
	}
}

// The cause round is bounded: a host with everything broken must not spend
// the collector deadline on serial execs.
func TestCauseBudgetIsBounded(t *testing.T) {
	var transcript strings.Builder
	transcript.WriteString("Runlevel: default\n")
	services := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"}
	tree := map[string]string{}
	for _, s := range services {
		tree["/etc/init.d/"+s] = ""
		tree["/etc/runlevels/default/"+s] = ""
		transcript.WriteString(" " + s + " [ stopped ]\n")
	}
	dir := enginetest.Tree(t, tree)
	statusBin := fakeBin(t, "rc-status", rcStatusScript(transcript.String()), "")
	serviceBin := fakeBin(t, "rc-service", "#!/bin/sh\nprintf '%s\\n' ' * status: stopped'\n", "")

	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin, serviceBin}
	})
	out := res.Data.(data)
	if len(out.Violations) != len(services) {
		t.Fatalf("violations = %d, want %d", len(out.Violations), len(services))
	}
	withCause := 0
	for _, v := range out.Violations {
		if v.Cause != nil {
			withCause++
		}
	}
	if withCause != maxCauseLookups {
		t.Errorf("causes attached = %d, want the budget %d", withCause, maxCauseLookups)
	}
	if !strings.Contains(noteText(res), "budget") {
		t.Errorf("expected a budget note, got %v", res.Notes)
	}
}

// Offline mode: nothing on the host side may execute (the marker files prove
// it), but the audited tree still answers through /run/openrc.
func TestOfflineNeverExecutes(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":            "",
		"/etc/init.d/crond":           "",
		"/etc/runlevels/default/sshd": "",
		// crond is enabled but has no marker: a violation we would love to
		// explain with rc-service — offline forbids it, by design.
		"/etc/runlevels/default/crond": "",
		"/run/openrc/softlevel":        "default\n",
		"/run/openrc/started/sshd":     "",
	})
	ranStatus := filepath.Join(t.TempDir(), "ran-status")
	ranService := filepath.Join(t.TempDir(), "ran-service")
	statusBin := fakeBin(t, "rc-status", "#!/bin/sh\nprintf x > "+ranStatus+"\n", "")
	serviceBin := fakeBin(t, "rc-service", "#!/bin/sh\nprintf x > "+ranService+"\n", "")

	res := collect(t, dir, "openrc", enginetest.Options{Offline: true}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin, serviceBin}
	})
	if _, err := os.Stat(ranStatus); err == nil {
		t.Error("rc-status was executed in offline mode")
	}
	if _, err := os.Stat(ranService); err == nil {
		t.Error("rc-service was executed in offline mode")
	}
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes=%v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)
	if out.StateSource != stateRunOpenRC {
		t.Errorf("state_source = %q", out.StateSource)
	}
	if len(out.Violations) != 1 || out.Violations[0].Name != "crond" || out.Violations[0].Cause != nil {
		t.Errorf("violations = %+v, want crond without a cause", out.Violations)
	}
	notes := noteText(res)
	if !strings.Contains(notes, "offline mode: rc-status") {
		t.Errorf("expected an offline rc-status note, got %v", notes)
	}
	if !strings.Contains(notes, "causes not collected") {
		t.Errorf("expected an offline cause note, got %v", notes)
	}
}

// A truncated rc-status stream is a budget, not a silently smaller truth; the
// state still comes from the files, so the degradation stays explicit.
func TestTruncatedRCStatusIsBudgetPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":            "",
		"/etc/runlevels/default/sshd": "",
		"/run/openrc/softlevel":       "default\n",
		"/run/openrc/started/sshd":    "",
	})
	statusBin := fakeBin(t, "rc-status", rcStatusScript("Runlevel: default\n sshd [ started ]"), "")
	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin}
		ctx.Exec.MaxOutput = 8 // cut the stream mid-header
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.StateSource != stateRunOpenRC {
		t.Errorf("truncated rc-status must fall back to files, got source %q", out.StateSource)
	}
}

// Enabled, reported by no source: unknown is unknown — never a violation,
// never an ok-with-a-hole either (SPECS.md §1.3).
func TestEnabledServiceWithoutStateIsIncomplete(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":                "",
		"/etc/init.d/netmount":            "",
		"/etc/runlevels/default/sshd":     "",
		"/etc/runlevels/default/netmount": "",
	})
	statusBin := fakeBin(t, "rc-status", rcStatusScript("Runlevel: default\n sshd [ started ]"), "")
	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Violations) != 0 {
		t.Errorf("netmount must not be judged, got %v", out.Violations)
	}
	for _, s := range out.Services {
		if s.Name == "netmount" && s.State != "" {
			t.Errorf("netmount state = %q, want unknown", s.State)
		}
	}
}

// The init collector answers "unknown" when it found no evidence either way.
// That is not the same fact as "this host is not OpenRC", and the skip must not
// dress it up as one — a wrong negative sends someone to a server at 3 a.m.
func TestUnknownInitIsNotAVerdict(t *testing.T) {
	res := collect(t, "", "unknown", enginetest.Options{}, nil)
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want skipped/not_found", res.Status, res.Error)
	}
	msg := res.Error.Message
	if !strings.Contains(msg, "unknown") {
		t.Errorf("the message must repeat the fact, got %q", msg)
	}
	if strings.Contains(msg, "not the init system") {
		t.Errorf("unknown is not a verdict about OpenRC, got %q", msg)
	}
}

// A null current_runlevel has three possible reasons, and the reader must be
// told which one it is: absent/unreadable is not "no runlevel set".
func TestUnreadableSoftlevelIsExplained(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes; the unreadable case needs a non-root runner")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/init.d/sshd":            "",
		"/etc/runlevels/default/sshd": "",
		"/run/openrc/softlevel":       "default\n",
	})
	soft := filepath.Join(dir, "run", "openrc", "softlevel")
	if err := os.Chmod(soft, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(soft, 0o644) })

	statusBin := fakeBin(t, "rc-status", rcStatusScript("Runlevel: default\n sshd [ started ]"), "")
	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin}
	})
	out := res.Data.(data)
	if out.CurrentRunlevel != nil {
		t.Errorf("current_runlevel = %v, want null", out.CurrentRunlevel)
	}
	if !strings.Contains(noteText(res), "softlevel is absent or unreadable") {
		t.Errorf("the null needs a reason, got %v", res.Notes)
	}
}

// The cause budget is spent where it buys the most: crashing services first,
// then the stopped ones, alphabetically inside each group. A host with three
// failures must never explain three ordinary stopped services and leave the
// crashes without a cause.
func TestCauseBudgetPrefersFailedServices(t *testing.T) {
	stopped := []string{"alpha-stop", "bravo-stop", "charlie-stop"}
	failed := []string{"xray-fail", "yankee-fail", "zulu-fail"}

	tree := map[string]string{}
	transcript := "Runlevel: default\n"
	for _, name := range append(append([]string{}, stopped...), failed...) {
		tree["/etc/init.d/"+name] = ""
		tree["/etc/runlevels/default/"+name] = ""
	}
	for _, name := range stopped {
		transcript += " " + name + " [ stopped ]\n"
	}
	for _, name := range failed {
		transcript += " " + name + " [ failed ]\n"
	}
	dir := enginetest.Tree(t, tree)

	statusBin := fakeBin(t, "rc-status", rcStatusScript(transcript), "")
	serviceBin := fakeBin(t, "rc-service", `#!/bin/sh
printf ' * %s: not running\n' "$1"
`, "")

	res := collect(t, dir, "openrc", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{statusBin, serviceBin}
	})
	out := res.Data.(data)

	causeOf := map[string]string{}
	for _, f := range append(append([]finding{}, out.Failed...), out.Violations...) {
		if f.Cause != nil {
			causeOf[f.Name] = *f.Cause
		}
	}
	for _, name := range failed {
		if _, ok := causeOf[name]; !ok {
			t.Errorf("failed service %s got no cause; the budget went to ordinary stopped services", name)
		}
	}
	// Two slots left: the alphabetically first stopped services.
	for _, name := range []string{"alpha-stop", "bravo-stop"} {
		if _, ok := causeOf[name]; !ok {
			t.Errorf("%s should have received one of the remaining cause slots", name)
		}
	}
	if _, ok := causeOf["charlie-stop"]; ok {
		t.Error("charlie-stop must be the one left without a cause, not a failed service")
	}
	if n := strings.Count(noteText(res), "failed services first"); n != 1 {
		t.Errorf("the budget note must say where the slots went, got %v", res.Notes)
	}
}
