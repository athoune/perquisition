package systemd

import (
	"encoding/json"
	"errors"
	"fmt"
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
// otherwise: on a host that actually runs systemd, a default PATH would run
// the *host's* systemctl against the *host's* units and quietly turn a
// fixture test into a machine-dependent one.
func collect(t *testing.T, dir, initSystem string, opts enginetest.Options, mutate func(*engine.Context)) *engine.Result {
	t.Helper()
	c := enginetest.Lookup(t, "systemd")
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

// scTranscripts is one fake systemctl's answers. Empty means "print nothing".
// The fail* switches reproduce the branches where one source answers and the
// other refuses: that is where a collector is tempted to guess.
type scTranscripts struct {
	units      string
	activators string
	unitFiles  string
	failed     string
	show       string
	status     string

	failShow       bool // every `systemctl show` call fails
	failExtShow    bool // `show` fails only when it asks for NRestarts
	failUnitFiles  bool // `list-unit-files` fails
	failActivators bool // the timer/socket/path listing fails
	failStatus     bool // `systemctl status` fails (the journal's fallback)
	// refuseUnit makes `show` fail when its argv carries this unit, with the
	// exact refusal systemd prints for a name it cannot load (a template,
	// a stale unit file). The refusal returns nothing, for every unit.
	refuseUnit string
	argv       string // where the fake records its argv, when non-empty
}

// fakeSystemctl installs a systemctl that answers from files and returns its
// directory (to be used as the exec PATH). The dispatch mirrors the argv of
// §6.1.1–6.1.5, so a flag regression in the collector changes which file is
// read and breaks the test.
//
// Scripts only ever call builtins and /bin/cat: execx fixes PATH to the
// configured directories, so an unqualified `cat` would not resolve.
func fakeSystemctl(t *testing.T, o scTranscripts) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("units.txt", o.units)
	write("activators.txt", o.activators)
	write("unit_files.txt", o.unitFiles)
	write("failed.txt", o.failed)
	write("show.txt", o.show)
	write("status.txt", o.status)

	fail := func(msg string) string {
		return `echo '` + msg + `' >&2; exit 1`
	}
	activatorsArm := `exec /bin/cat "` + dir + `/activators.txt"`
	if o.failActivators {
		activatorsArm = fail("Failed to list units: No medium found")
	}
	ufsArm := `exec /bin/cat "` + dir + `/unit_files.txt"`
	if o.failUnitFiles {
		ufsArm = fail("Failed to enumerate unit files: No medium found")
	}
	statusArm := `exec /bin/cat "` + dir + `/status.txt"`
	if o.failStatus {
		statusArm = fail("Failed to get properties: No medium found")
	}
	showArm := `exec /bin/cat "` + dir + `/show.txt"`
	if o.refuseUnit != "" {
		// The refusal is name-triggered and total: systemctl exits 1 and
		// prints nothing at all, for every unit in the batch.
		showArm = `case "$*" in *` + o.refuseUnit + `*) ` +
			fail("Failed to get properties: Unit name "+o.refuseUnit+" is neither a valid invocation ID nor unit name.") +
			` ;; esac
  ` + showArm
	}
	switch {
	case o.failShow:
		showArm = fail("Failed to connect to bus: No medium found")
	case o.failExtShow:
		// Only the extended property set is refused, the way an old systemd
		// refuses a property it does not have.
		showArm = `case "$*" in *NRestarts*) ` + fail("Invalid property specifier") + ` ;; esac
  ` + showArm
	}
	record := ":"
	if o.argv != "" {
		record = `printf '%s\n' "$*" >> "` + o.argv + `"`
	}
	script := `#!/bin/sh
` + record + `
case "$1" in
  list-units)
    case "$2" in
      --type=service) exec /bin/cat "` + dir + `/units.txt" ;;
      *) ` + activatorsArm + ` ;;
    esac ;;
  list-unit-files) ` + ufsArm + ` ;;
  --failed) exec /bin/cat "` + dir + `/failed.txt" ;;
  show) ` + showArm + ` ;;
  status) ` + statusArm + ` ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatalf("write systemctl: %v", err)
	}
	return dir
}

// fakeJournalctl installs a journalctl that prints transcript, or refuses
// like a non-root reader when fail is set. When argv is non-empty it also
// records its own arguments, for the -b assertion of §13 finding 3.
func fakeJournalctl(t *testing.T, transcript string, fail bool, argv string) string {
	t.Helper()
	dir := t.TempDir()
	body := "#!/bin/sh\n"
	if argv != "" {
		body += "printf '%s\\n' \"$*\" >> \"" + argv + "\"\n"
	}
	if fail {
		body += "echo 'Failed to open journal file: Permission denied' >&2\nexit 1\n"
	} else {
		body += "exec /bin/cat \"" + filepath.Join(dir, "journal.txt") + "\"\n"
	}
	if !fail {
		if err := os.WriteFile(filepath.Join(dir, "journal.txt"), []byte(transcript), 0o644); err != nil {
			t.Fatalf("write journal transcript: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(body), 0o755); err != nil {
		t.Fatalf("write journalctl: %v", err)
	}
	return dir
}

func noteText(res *engine.Result) string {
	var b strings.Builder
	for _, n := range res.Notes {
		b.WriteString(n.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

func namesOf(list []finding) []string {
	out := make([]string, 0, len(list))
	for _, f := range list {
		out = append(out, f.Name)
	}
	return out
}

// The §6.1.1–6.1.3 transcripts of the live tests: ten services in the ten
// states the should-run rule has to tell apart.
const (
	unitsTranscript = `
  banner.service        loaded inactive dead    Banner unit
  cleanup.service       loaded inactive dead    Cleanup oneshot
  cond.service          loaded inactive dead    Conditional unit
  cron.service          loaded active  running  Regular background program processing
  loop.service          loaded activating auto-restart Loop unit
  mail.service          loaded failed  failed   Mail unit
  masked.service        masked inactive dead    Masked unit
  sshd.service          loaded active  running  OpenSSH server daemon
  static.service        loaded inactive dead    Static unit
  web.service           loaded inactive dead    Web unit
`
	unitFilesTranscript = `
banner.service enabled    enabled
cleanup.service enabled   enabled
cond.service enabled      enabled
cron.service enabled      enabled
loop.service enabled      enabled
mail.service enabled      enabled
masked.service masked     enabled
sshd.service enabled      enabled
static.service static     indirect
web.service enabled       enabled
`
	failedTranscript = `
  mail.service          loaded failed  failed   Mail unit
`
	activatorsTranscript = `
  web.timer             loaded active  waiting  Web timer
`
	journalTranscript = `
Nov 25 21:00:00 host systemd[1]: mail.service: Main process exited, code=exited, status=1/FAILURE
Nov 25 21:00:00 host systemd[1]: Failed to start Mail unit.
`
	statusTranscript = `
mail.service - Mail unit
     Loaded: loaded (/usr/lib/systemd/system/mail.service; enabled)
     Active: failed (Result: exit-code)
`
)

// showTranscript carries one property block per unit §6.1.4 has to inspect.
const showTranscript = `
Id=banner.service
ActiveState=inactive
SubState=dead
UnitFileState=enabled
Type=oneshot
RemainAfterExit=yes
Result=success
ExecMainStatus=0
ExecMainCode=0
ConditionResult=yes
FragmentPath=/usr/lib/systemd/system/banner.service
NeedDaemonReload=no
NRestarts=0

Id=cleanup.service
ActiveState=inactive
SubState=dead
UnitFileState=enabled
Type=oneshot
RemainAfterExit=no
Result=success
ExecMainStatus=0
ExecMainCode=0
ConditionResult=yes
FragmentPath=/usr/lib/systemd/system/cleanup.service
NeedDaemonReload=no
NRestarts=0

Id=cond.service
ActiveState=inactive
SubState=dead
UnitFileState=enabled
Type=simple
RemainAfterExit=no
Result=success
ConditionResult=no
FragmentPath=/usr/lib/systemd/system/cond.service
NeedDaemonReload=no
NRestarts=0

Id=loop.service
ActiveState=activating
SubState=auto-restart
UnitFileState=enabled
Type=simple
RemainAfterExit=no
Result=exit-code
ExecMainStatus=1
ExecMainCode=256
StatusText=crashed on start
ConditionResult=yes
FragmentPath=/usr/lib/systemd/system/loop.service
NeedDaemonReload=no
NRestarts=7

Id=mail.service
ActiveState=failed
SubState=failed
UnitFileState=enabled
Type=forking
RemainAfterExit=no
Result=exit-code
ExecMainStatus=1
ExecMainCode=256
StatusText=delivery failed
ConditionResult=yes
FragmentPath=/usr/lib/systemd/system/mail.service
NeedDaemonReload=no
NRestarts=0

Id=web.service
ActiveState=inactive
SubState=dead
UnitFileState=enabled
Type=simple
RemainAfterExit=no
Result=success
ConditionResult=yes
FragmentPath=/usr/lib/systemd/system/web.service
NeedDaemonReload=no
NRestarts=0

Id=cron.service
ActiveState=active
SubState=running
UnitFileState=enabled
Type=simple
MainPID=640
ControlGroup=/system.slice/cron.service

Id=sshd.service
ActiveState=active
SubState=running
UnitFileState=enabled
Type=notify
MainPID=688
ControlGroup=/system.slice/sshd.service
`

// liveTranscripts is the happy-path fixture: everything systemctl answers.
func liveTranscripts() scTranscripts {
	return scTranscripts{
		units:      unitsTranscript,
		unitFiles:  unitFilesTranscript,
		failed:     failedTranscript,
		activators: activatorsTranscript,
		show:       showTranscript,
		status:     statusTranscript,
	}
}

func TestMetaIsNoLongerAStub(t *testing.T) {
	meta := enginetest.Lookup(t, "systemd").Meta()
	if meta.Stub {
		t.Fatal("Meta.Stub must be false once Collect is implemented")
	}
	if meta.Summary == "" {
		t.Fatal("Meta.Summary is required for --list-collectors")
	}
	if meta.RuntimeOnly || meta.Prerequisite || meta.Exclusive {
		t.Fatalf("unexpected Meta flags: %+v", meta)
	}
	if !meta.Privileged {
		t.Error("the journal cause of §6.1.5 needs root: Meta.Privileged must say so (§7 \"no*\")")
	}
	if meta.Priority != 50 {
		t.Errorf("Priority = %d, want 50 (normal wave)", meta.Priority)
	}
}

func TestGateSkipsHostsThatAreNotSystemd(t *testing.T) {
	cases := []struct {
		initSystem string
		wantCode   engine.Code
		notVerdict bool
	}{
		{"", engine.CodeNotFound, false},
		{"openrc", engine.CodeNotFound, false},
		{"sysvinit", engine.CodeNotFound, false},
		{"busybox", engine.CodeNotFound, false},
		// §5: "unknown" is the init collector's honest no-op, not a verdict
		// about systemd — the skip must not dress it up as one.
		{"unknown", engine.CodeNotFound, true},
	}
	for _, tc := range cases {
		res := collect(t, "", tc.initSystem, enginetest.Options{}, nil)
		if res.Status != engine.StatusSkipped || res.Error.Code != tc.wantCode {
			t.Errorf("init_system=%q: got %s/%s, want skipped/%s",
				tc.initSystem, res.Status, res.Error.Code, tc.wantCode)
		}
		msg := res.Error.Message
		if tc.notVerdict {
			if !strings.Contains(msg, "unknown") {
				t.Errorf("the message must repeat the fact, got %q", msg)
			}
			if strings.Contains(msg, "not the init system") {
				t.Errorf("unknown is not a verdict about systemd, got %q", msg)
			}
		} else if tc.initSystem != "" && !strings.Contains(msg, tc.initSystem) {
			t.Errorf("the message should name the init system, got %q", msg)
		}
	}
}

// Detection claims systemd but neither the manager nor any unit directory
// exists: that is an error, not a skip — the init collector only says
// "systemd" when it saw evidence.
func TestSystemdFactWithNothingToReadFails(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, nil)
	if res.Status != engine.StatusError || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want error/not_found", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "exec PATH") {
		t.Errorf("the message must say why nothing was read, got %q", res.Error.Message)
	}
}

// The full live path: every §6.1 source answers, and the rule separates the
// ten services exactly the way the spec says it must.
func TestShouldRunRule(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "systemctl-argv.txt")
	journalArgv := filepath.Join(t.TempDir(), "journalctl-argv.txt")
	bins := []string{
		fakeSystemctl(t, scTranscripts{
			units:      unitsTranscript,
			unitFiles:  unitFilesTranscript,
			failed:     failedTranscript,
			activators: activatorsTranscript,
			show:       showTranscript,
			status:     statusTranscript,
			argv:       argvFile,
		}),
		fakeJournalctl(t, journalTranscript, false, journalArgv),
	}

	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)
	if out.Source != sourceSystemctl {
		t.Fatalf("source = %q, want %q", out.Source, sourceSystemctl)
	}
	if out.UnitScan != nil {
		t.Error("unit_file_scan must be null when no file scan ran")
	}

	if want := "banner.service,cleanup.service,cond.service,cron.service,loop.service,mail.service,masked.service,sshd.service,static.service,web.service"; strings.Join(serviceNames(out), ",") != want {
		t.Errorf("services = %v, want %s", serviceNames(out), want)
	}

	// §6.1's rule: banner (oneshot with RemainAfterExit) and mail (enabled
	// and failed) are violations; cleanup (completed oneshot), static,
	// masked, cron/sshd (running) and web (active trigger) are not.
	if want := "banner.service,loop.service,mail.service"; strings.Join(namesOf(out.Violations), ",") != want {
		t.Errorf("violations = %v, want %s", namesOf(out.Violations), want)
	}
	// loop is a crash loop (§13 finding 1), not an inactive unit.
	for _, v := range out.Violations {
		switch v.Name {
		case "loop.service":
			if v.Reason != reasonCrashLoop {
				t.Errorf("loop reason = %q, want %q", v.Reason, reasonCrashLoop)
			}
			if v.NRestarts == nil || *v.NRestarts != 7 {
				t.Errorf("loop n_restarts = %v, want 7", v.NRestarts)
			}
		case "mail.service":
			// Enabled *and* failed: the reason names the state the finding
			// itself reports ("failed"), never "inactive".
			if v.Reason != reasonEnabledFailed {
				t.Errorf("mail reason = %q, want %q", v.Reason, reasonEnabledFailed)
			}
		}
	}
	if want := "mail.service"; strings.Join(namesOf(out.Failed), ",") != want {
		t.Errorf("failed = %v, want %s", namesOf(out.Failed), want)
	}
	if want := "cond.service"; strings.Join(namesOf(out.Conditions), ",") != want {
		t.Errorf("condition_unmet = %v, want %s", namesOf(out.Conditions), want)
	}
	if !strings.Contains(noteText(res), "active timer, socket or path") {
		t.Errorf("the trigger exclusion must be visible in a note, got %v", res.Notes)
	}

	// Causes come from the journal tail, with -b so the cause cannot be from
	// an earlier boot (§13 finding 3).
	for _, f := range out.Failed {
		if f.Cause == nil || !strings.Contains(*f.Cause, "Failed to start Mail unit") {
			t.Errorf("failed %s has no journal cause: %v", f.Name, f.Cause)
		}
	}

	// Every argv the spec mandates, asserted so a flag regression cannot pass.
	argv, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("systemctl was not executed: %v", err)
	}
	for _, want := range []string{
		"list-units --type=service --all --no-legend --no-pager --plain",
		"list-unit-files --type=service --type=timer --type=socket --type=path --no-legend --no-pager --plain",
		"--failed --no-legend --no-pager",
		"list-units --type=timer,socket,path --all --no-legend --no-pager --plain",
		"-p RemainAfterExit",
		"-p NRestarts",
		"-p Listen",   // the socket half of the trigger inventory (§6.1)
		"web.service", // the unit behind the active trigger
	} {
		if !strings.Contains(string(argv), want) {
			t.Errorf("systemctl argv %q does not contain %q", string(argv), want)
		}
	}
	jargv, err := os.ReadFile(journalArgv)
	if err != nil {
		t.Fatalf("journalctl was not executed: %v", err)
	}
	if !strings.Contains(string(jargv), "-b -n 40 --no-pager -u mail.service") {
		t.Errorf("journalctl argv = %q, want \"-b -n 40 --no-pager -u mail.service\"", string(jargv))
	}

	// Deterministic output: same fixture, same bytes (§1.6).
	again := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	a, _ := json.Marshal(res.Data)
	b, _ := json.Marshal(again.Data)
	if string(a) != string(b) {
		t.Error("two runs on the same fixture produced different JSON")
	}
}

func serviceNames(d data) []string {
	out := make([]string, 0, len(d.Services))
	for _, s := range d.Services {
		out = append(out, s.Name)
	}
	return out
}

// Offline: unit files still answer, nothing executes, and the degradation is
// an explicit offline_mode — never an ok result with a silent runtime hole.
func TestOfflineReadsUnitFilesAndNeverExecutes(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/usr/lib/systemd/system/cron.service":   "[Unit]\nDescription=cron\n",
		"/usr/lib/systemd/system/static.service": "[Unit]\nDescription=static\n",
		"/etc/systemd/system/old.service":        "[Unit]\nDescription=old\n",
	})
	symlink := func(target, link string) { enginetest.Symlink(t, dir, target, link) }
	symlink("/usr/lib/systemd/system/cron.service", "/etc/systemd/system/multi-user.target.wants/cron.service")
	// Dangling on purpose: an enabled unit whose file is gone is broken, and
	// hiding it would hide the breakage.
	symlink("/usr/lib/systemd/system/gone.service", "/etc/systemd/system/multi-user.target.wants/gone.service")
	symlink("/dev/null", "/etc/systemd/system/masked.service")

	// Both helpers are on the PATH and both would leave a trace: offline
	// mode must not so much as resolve them (SPECS.md §4).
	ranSystemctl := filepath.Join(t.TempDir(), "ran-systemctl")
	ranJournal := filepath.Join(t.TempDir(), "ran-journal")
	bins := []string{
		fakeMarker(t, "systemctl", ranSystemctl),
		fakeMarker(t, "journalctl", ranJournal),
	}

	res := collect(t, dir, "systemd", enginetest.Options{Offline: true}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	for _, marker := range []string{ranSystemctl, ranJournal} {
		if _, err := os.Stat(marker); err == nil {
			t.Errorf("a helper was executed in offline mode: %s", marker)
		}
	}
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeOffline {
		t.Fatalf("got %s/%v, want partial/offline_mode", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Source != sourceUnitFiles {
		t.Errorf("source = %q, want %q", out.Source, sourceUnitFiles)
	}
	if out.UnitScan == nil {
		t.Fatal("unit_file_scan must describe the scan that answered")
	}
	if out.UnitScan.Files != 4 || len(out.UnitScan.Dirs) != 2 || out.UnitScan.Truncated {
		t.Errorf("scan = %+v, want 4 files in 2 directories, untruncated", out.UnitScan)
	}
	if len(out.Violations) != 0 || len(out.Failed) != 0 {
		t.Errorf("nothing may be judged without runtime state: violations=%v failed=%v",
			out.Violations, out.Failed)
	}
	if !strings.Contains(noteText(res), "installed and enabled state only") {
		t.Errorf("the fallback's blind spot must be a note, got %v", res.Notes)
	}

	byName := map[string]service{}
	for _, s := range out.Services {
		byName[s.Name] = s
	}
	if want := "cron.service,gone.service,masked.service,old.service,static.service"; strings.Join(serviceNames(out), ",") != want {
		t.Errorf("services = %v, want %s", serviceNames(out), want)
	}
	for _, name := range []string{"cron.service", "gone.service"} {
		s := byName[name]
		if s.UnitFileState == nil || *s.UnitFileState != "enabled" {
			t.Errorf("%s unit_file_state = %v, want enabled", name, s.UnitFileState)
		}
	}
	for _, name := range []string{"masked.service", "old.service", "static.service"} {
		if s := byName[name]; s.UnitFileState != nil {
			t.Errorf("%s unit_file_state = %v, want null (no wants symlink)", name, *s.UnitFileState)
		}
		if s := byName[name]; s.ActiveState != nil {
			t.Errorf("%s active_state = %v, want null without runtime state", name, *s.ActiveState)
		}
	}
}

// fakeMarker installs a helper that would touch a file if it ever ran.
func fakeMarker(t *testing.T, name, marker string) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n> " + marker + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return dir
}

// Live mode without systemctl in the PATH: the same file fallback, but the
// reason is the missing helper rather than offline mode.
func TestFileFallbackWithoutSystemctl(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/systemd/system/multi-user.target.wants/cron.service": "x",
		"/usr/lib/systemd/system/cron.service":                     "x",
	})
	res := collect(t, dir, "systemd", enginetest.Options{}, nil)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want partial/not_found", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "not in the exec PATH") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if out.Source != sourceUnitFiles || len(out.Services) != 1 {
		t.Errorf("source=%q services=%d, want unit_files with the one unit", out.Source, len(out.Services))
	}
}

// A loaded transient service has no unit-file state: no source can say
// whether it should run, so it is reported as a gap instead of being judged
// either way (SPECS.md §1.3).
func TestTransientServiceIsNotJudged(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  cron.service   loaded active running  Regular background program processing
  runme.service  loaded inactive dead   Transient unit
`,
			unitFiles:  "cron.service enabled enabled\n",
			activators: "",
			show:       "",
		})}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "have no unit file") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Violations) != 0 || len(out.Failed) != 0 {
		t.Errorf("nothing may be judged without a unit-file state, got violations=%v failed=%v",
			out.Violations, out.Failed)
	}
}

// `systemctl show` is where Type, RemainAfterExit and ConditionResult come
// from. When it fails, the two findings that do not need it — a failed unit
// and a crash loop — are still reported from list-units, and the candidates
// that do need it are counted instead of guessed.
func TestShowFailureKeepsTheListUnitsFindings(t *testing.T) {
	bins := []string{fakeSystemctl(t, scTranscripts{
		units: `
  banner.service        loaded inactive dead    Banner unit
  loop.service          loaded activating auto-restart Loop unit
  mail.service          loaded failed  failed   Mail unit
`,
		unitFiles: `
banner.service enabled enabled
loop.service enabled   enabled
mail.service enabled   enabled
`,
		failed:     failedTranscript,
		activators: "",
		failShow:   true,
	})}
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeExecFailed {
		t.Fatalf("got %s/%v, want partial/exec_failed", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "systemctl show failed") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if want := "mail.service"; strings.Join(namesOf(out.Failed), ",") != want {
		t.Errorf("failed = %v, want %s (list-units knows it without show)", namesOf(out.Failed), want)
	}
	// The crash loop needs only the SUB column of list-units. mail's
	// should-run half needs show (the oneshot exception of §6.1) and is
	// counted as a gap instead of guessed; failed[] still carries it.
	if want := "loop.service"; strings.Join(namesOf(out.Violations), ",") != want {
		t.Errorf("violations = %v, want %s", namesOf(out.Violations), want)
	}
	if !strings.Contains(noteText(res), "were not judged") {
		t.Errorf("the unjudged candidates must be a note, got %v", res.Notes)
	}
}

// Non-root: the journal refuses, systemctl status still explains the unit,
// and §7 wants that degradation machine-readable all the same.
func TestJournalPermissionDeniedIsPartial(t *testing.T) {
	bins := []string{
		fakeSystemctl(t, liveTranscripts()),
		fakeJournalctl(t, "", true, ""),
	}
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "journal unreadable without root") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Failed) != 1 || out.Failed[0].Cause == nil {
		t.Fatalf("failed = %+v, want the status tail as a cause", out.Failed)
	}
	if !strings.Contains(*out.Failed[0].Cause, "Active: failed") {
		t.Errorf("cause = %q, want the systemctl status tail", *out.Failed[0].Cause)
	}
}

// No journalctl at all: the cause is the status tail, and the reader is told
// which half of §6.1.5 could not run.
func TestJournalAbsentFallsBackToStatus(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, liveTranscripts())}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want partial/not_found", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "journalctl is not in the exec PATH") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Failed) != 1 || out.Failed[0].Cause == nil ||
		!strings.Contains(*out.Failed[0].Cause, "Active: failed") {
		t.Errorf("failed = %+v, want the status tail as a cause", out.Failed)
	}
}

// The cause round is bounded: a host with everything broken must not spend
// the collector deadline on serial execs, and the cut is reported.
func TestCauseBudgetIsBounded(t *testing.T) {
	units := []string{"aa", "bb", "cc", "dd", "ee", "ff"}
	var unitLines, fileLines, failedLines, showLines strings.Builder
	for _, n := range units {
		name := n + ".service"
		unitLines.WriteString(fmt.Sprintf("  %s loaded failed failed Unit\n", name))
		fileLines.WriteString(fmt.Sprintf("%s enabled enabled\n", name))
		failedLines.WriteString(fmt.Sprintf("  %s loaded failed failed Unit\n", name))
		showLines.WriteString(fmt.Sprintf("Id=%s\nActiveState=failed\nSubState=failed\nUnitFileState=enabled\nType=simple\n\n", name))
	}
	bins := []string{
		fakeSystemctl(t, scTranscripts{
			units:      unitLines.String(),
			unitFiles:  fileLines.String(),
			failed:     failedLines.String(),
			activators: "",
			show:       showLines.String(),
		}),
		fakeJournalctl(t, journalTranscript, false, ""),
	}
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	out := res.Data.(data)
	if len(out.Failed) != len(units) {
		t.Fatalf("failed = %d, want all %d", len(out.Failed), len(units))
	}
	withCause := 0
	for _, f := range out.Failed {
		if f.Cause != nil {
			withCause++
		}
	}
	if withCause != maxCauseLookups {
		t.Errorf("causes attached = %d, want the budget %d", withCause, maxCauseLookups)
	}
	// Failed units come first and are sorted inside their group: the one left
	// without a cause is the last of the failed group, never a lesser finding.
	if out.Failed[len(out.Failed)-1].Cause != nil {
		t.Error("ff.service should be the one left without a cause")
	}
	if !strings.Contains(noteText(res), "cause budget") {
		t.Errorf("expected a budget note, got %v", res.Notes)
	}
}

// A listing cut by our own exec output cap is our budget, not a small host.
func TestTruncatedListingIsOurBudget(t *testing.T) {
	// The first line of every listing fits inside the cap, the rest does not:
	// the parse still answers, and the result must say the stream was cut by
	// *our* cap instead of pretending the host printed this little
	// (AGENTS.md, hard rule 8).
	units := "a.service loaded inactive dead A\n" + strings.Repeat("x", 4096)
	ufs := "a.service enabled enabled\n" + strings.Repeat("y", 4096)
	show := "Id=a.service\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\n" +
		"Type=simple\nRemainAfterExit=no\nConditionResult=yes\n" + strings.Repeat("z", 4096)

	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:     units,
			unitFiles: ufs,
			show:      show,
		})}
		ctx.Exec.MaxOutput = 256
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "exec output cap") {
		t.Errorf("the message must name our own limit, got %q", res.Error.Message)
	}
}

func TestParseUnitRows(t *testing.T) {
	out := "" +
		"UNIT LOAD ACTIVE SUB DESCRIPTION\n" +
		"  sshd.service loaded active running OpenSSH server daemon\n" +
		"  a.service    not-found inactive dead A very long description with (parentheses)\n" +
		"  b.service    loaded failed failed Failure\n" +
		"  b.service    loaded active running Duplicate\n" +
		"123 loaded units listed. Pass --all to see inactive units too.\n" +
		"  not-a-unit   loaded active running\n"

	got := parseUnitRows(out)
	want := map[string]row{
		"sshd.service": {load: "loaded", active: "active", sub: "running"},
		"a.service":    {load: "not-found", active: "inactive", sub: "dead"},
		"b.service":    {load: "loaded", active: "failed", sub: "failed"}, // first wins
	}
	for name, r := range want {
		if got[name] != r {
			t.Errorf("%s = %+v, want %+v", name, got[name], r)
		}
	}
	if len(got) != len(want) {
		t.Errorf("parsed %d units (%v), want %d", len(got), got, len(want))
	}
	for _, noise := range []string{"UNIT", "123", "not-a-unit"} {
		if _, ok := got[noise]; ok {
			t.Errorf("%q was parsed as a unit", noise)
		}
	}
}

func TestParseUnitFiles(t *testing.T) {
	out := "" +
		"UNIT FILE STATE VENDOR PRESET\n" +
		"sshd.service enabled enabled\n" +
		"foo.service disabled enabled\n" +
		"bar.service masked enabled\n" +
		"5 unit files installed.\n"
	got := parseUnitFiles(out)
	want := map[string]string{"sshd.service": "enabled", "foo.service": "disabled", "bar.service": "masked"}
	for name, st := range want {
		if got[name] != st {
			t.Errorf("%s = %q, want %q", name, got[name], st)
		}
	}
	if len(got) != len(want) {
		t.Errorf("parsed %d unit files (%v), want %d", len(got), got, len(want))
	}
}

func TestParseShow(t *testing.T) {
	out := "" +
		"Id=a.service\n" +
		"ActiveState=failed\n" +
		"Type=forking\n" +
		"RemainAfterExit=no\n" +
		"ExecMainStatus=1\n" +
		"StatusText=\n" +
		"ConditionResult=yes\n" +
		"\n" +
		"Id=b.timer\n" +
		"ActiveState=active\n" +
		"SubState=waiting\n" +
		"Type=\n" +
		"\n" +
		"OrphanLineWithoutEquals\n" +
		"RemainAfterExit=maybe\n"

	det, _, unparsed, noDelimiter := parseShow(out)
	if noDelimiter {
		t.Fatal("an identity line was present, so nothing may be reported as unattributable")
	}
	if len(det) != 2 {
		t.Fatalf("parsed %d units (%v), want 2", len(det), det)
	}
	a := det["a.service"]
	if a == nil || a.ActiveState != "failed" || a.Type == nil || *a.Type != "forking" {
		t.Fatalf("a.service = %+v", a)
	}
	if a.RemainAfterExit == nil || *a.RemainAfterExit {
		t.Errorf("RemainAfterExit = %v, want false", a.RemainAfterExit)
	}
	if a.ExecMainStatus == nil || *a.ExecMainStatus != 1 {
		t.Errorf("ExecMainStatus = %v, want 1", a.ExecMainStatus)
	}
	if a.StatusText != nil {
		t.Errorf("StatusText = %v, want null for an empty value", *a.StatusText)
	}
	b := det["b.timer"]
	if b == nil || b.Type != nil {
		t.Errorf("b.timer Type = %v, want null (a timer has no Type)", b)
	}
	// One orphan line and one unparsable boolean: both reported, neither
	// guessed (SPECS.md §1.3).
	if unparsed != 2 {
		t.Errorf("unparsed = %d, want 2", unparsed)
	}
}

func TestUfsEnabled(t *testing.T) {
	for state, want := range map[string]bool{
		"enabled": true, "enabled-runtime": true, "linked": true, "linked-runtime": true,
		"disabled": false, "static": false, "masked": false, "indirect": false,
		"alias": false, "generated": false, "transient": false, "bad": false, "": false,
	} {
		if got := ufsEnabled(state); got != want {
			t.Errorf("ufsEnabled(%q) = %v, want %v", state, got, want)
		}
	}
}

// The timer/socket/path listing is the only way to apply §13 finding 2's
// exclusion. When it fails, judging would put healthy, timer-activated
// services into should_run_violations — a wrong positive Phase 2 branches on.
// So the candidates are counted instead (SPECS.md §1.3).
func TestTriggerListingFailureDoesNotInventViolations(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  banner.service   loaded inactive dead    Banner unit
  cron.service     loaded active  running  Cron
`,
			unitFiles: `
banner.service enabled enabled
cron.service enabled   enabled
`,
			activators:     "",
			failActivators: true,
			show: "Id=banner.service\nActiveState=inactive\nSubState=dead\n" +
				"UnitFileState=enabled\nType=simple\nRemainAfterExit=no\nConditionResult=yes\n",
		})}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "could not be checked against timer/socket/path activation") {
		t.Errorf("message = %q", res.Error.Message)
	}
	if !strings.Contains(noteText(res), "timer/socket/path states are unavailable") {
		t.Errorf("the reason the listing was unusable must be a note, got %v", res.Notes)
	}
	out := res.Data.(data)
	if len(out.Violations) != 0 {
		t.Errorf("nothing may be judged without the activation listing, got %v", out.Violations)
	}
}

// Our own output cap cuts a stream mid-line. The fragment that remains is
// ours, not the host's: `de` is not a SubState and `en` is not a
// UnitFileState (AGENTS.md rule 8, the kernelmodules precedent).
func TestFragmentCutByOurCapIsNotAFact(t *testing.T) {
	line1 := "a.service loaded inactive dead Alpha unit\n"
	// Cut lands inside b's SUB column: without dropping the fragment, the
	// parser would report sub_state "de" as something the host said.
	line2 := "b.service loaded inactive de rest of a deliberately long description\n"
	ufs := "a.service enabled enabled\nb.service enabled enabled\n"
	cut := len(line1) + len("b.service loaded inactive de")
	show := "Id=a.service\nActiveState=inactive\nSubState=dead\nType=simple\n" +
		"UnitFileState=enabled\nRemainAfterExit=no\nConditionResult=yes\n"

	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: line1 + line2, unitFiles: ufs, show: show,
		})}
		ctx.Exec.MaxOutput = cut
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded (our cap must be named)", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "exec output cap") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if got := strings.Join(serviceNames(out), ","); got != "a.service,b.service" {
		t.Errorf("services = %v, want a.service and b.service (b from the complete unit-file lines)", got)
	}
	for _, s := range out.Services {
		if s.SubState != nil && *s.SubState == "de" {
			t.Errorf("%s sub_state = %q: a fragment cut by our cap is not a state", s.Name, *s.SubState)
		}
		if s.UnitFileState != nil && *s.UnitFileState == "en" {
			t.Errorf("%s unit_file_state = %q: a fragment cut by our cap is not a state", s.Name, *s.UnitFileState)
		}
		if s.Name == "b.service" && (s.ActiveState != nil || s.LoadState != nil) {
			t.Errorf("b.service got runtime state (%s / %s) from a line our cap cut",
				*s.LoadState, *s.ActiveState)
		}
	}
	if len(out.Violations) == 1 && out.Violations[0].Name == "b.service" {
		t.Error("b.service must never be judged: its runtime line never reached us whole")
	}
}

// list-unit-files failing must not stop the rule where `systemctl show`
// already answered: the enabled half of a failed unit comes from show, and
// the failure is ours to report, never "these units have no unit-file state".
func TestUnitFileListingFailureJudgesFromShow(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  banner.service   loaded inactive dead    Banner unit
  cron.service     loaded active  running  Cron
  mail.service     loaded failed  failed   Mail
`,
			failUnitFiles: true,
			failed:        "  mail.service loaded failed failed Mail\n",
			show: "Id=mail.service\nActiveState=failed\nSubState=failed\n" +
				"UnitFileState=enabled\nType=forking\nConditionResult=yes\n",
		})}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeExecFailed {
		t.Fatalf("got %s/%v, want partial/exec_failed", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "systemctl list-unit-files failed") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if want := "mail.service"; strings.Join(namesOf(out.Violations), ",") != want {
		t.Errorf("violations = %v, want %s (enabled from `systemctl show`)", namesOf(out.Violations), want)
	}
	if len(out.Violations) == 1 && out.Violations[0].Reason != reasonEnabledFailed {
		t.Errorf("reason = %q, want %q", out.Violations[0].Reason, reasonEnabledFailed)
	}
	// The failure is our failed exec: it must not be described as a property
	// of the units themselves.
	if strings.Contains(noteText(res), "transient, alias or unmanaged") {
		t.Errorf("the gap note blamed the host for our failed listing: %v", res.Notes)
	}
}

// A unit directory that exists but refuses us is a permission, never an
// nonexistence (AGENTS.md rule 8).
func TestUnreadableUnitDirectoryIsNotANonexistence(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes; the unreadable case needs a non-root runner")
	}
	dir := enginetest.Tree(t, map[string]string{"/etc/keep": ""})
	locked := filepath.Join(dir, "etc", "systemd", "system")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	res := collect(t, dir, "systemd", enginetest.Options{}, nil)
	if res.Status != engine.StatusError || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want error/permission_denied", res.Status, res.Error)
	}
	msg := res.Error.Message
	if !strings.Contains(msg, "could be read") {
		t.Errorf("message must report the refusal, got %q", msg)
	}
	if strings.Contains(msg, "no unit directory exists") {
		t.Errorf("message claims a nonexistence the host did not report: %q", msg)
	}
}

// systemctl --failed reports timers, mounts and paths too: their failure
// belongs in failed[], and only services are candidates for the should-run
// rule (it needs Type).
func TestFailedNonServiceUnitIsReportedOnce(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, scTranscripts{
				units:      "  cron.service loaded active running Cron\n",
				unitFiles:  "cron.service enabled enabled\n",
				failed:     "  foo.timer loaded failed failed Timer\n",
				activators: "",
			}),
			fakeJournalctl(t, journalTranscript, false, ""),
		}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes=%v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)
	if want := "foo.timer"; strings.Join(namesOf(out.Failed), ",") != want {
		t.Errorf("failed = %v, want %s", namesOf(out.Failed), want)
	}
	if len(out.Violations) != 0 {
		t.Errorf("a failed timer is not a service candidate, got %v", out.Violations)
	}
}

// Old systemd refuses a property it does not have (NRestarts is v235). The
// §6.1.4 set is retried alone rather than losing every property.
func TestShowExtendedPropertySetRejected(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, scTranscripts{
				units: `
  banner.service   loaded inactive dead    Banner unit
  cron.service     loaded active  running  Cron
`,
				unitFiles: `
banner.service enabled enabled
cron.service enabled   enabled
`,
				failExtShow: true,
				show: "Id=banner.service\nActiveState=inactive\nSubState=dead\n" +
					"UnitFileState=enabled\nType=simple\nRemainAfterExit=no\nConditionResult=yes\n",
			}),
			fakeJournalctl(t, journalTranscript, false, ""),
		}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes=%v", res.Status, res.Error, res.Notes)
	}
	if !strings.Contains(noteText(res), "NRestarts is unknown") {
		t.Errorf("the refused property set must be disclosed, got %v", res.Notes)
	}
	out := res.Data.(data)
	if want := "banner.service"; strings.Join(namesOf(out.Violations), ",") != want {
		t.Errorf("violations = %v, want %s", namesOf(out.Violations), want)
	}
	for _, v := range out.Violations {
		if v.NRestarts != nil {
			t.Errorf("n_restarts = %d, want null: this systemd does not report it", *v.NRestarts)
		}
	}
}

// An empty journal is an answer, not a failure: the status fallback carries
// the cause and the result stays ok, with the swap disclosed.
func TestEmptyJournalFallsBackToStatus(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, liveTranscripts()),
			fakeJournalctl(t, "-- No entries --\n", false, ""),
		}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes=%v", res.Status, res.Error, res.Notes)
	}
	notes := noteText(res)
	if !strings.Contains(notes, "had no entries for 3 unit(s)") {
		t.Errorf("the swap must be disclosed, got %v", res.Notes)
	}
	out := res.Data.(data)
	if len(out.Failed) != 1 || out.Failed[0].Cause == nil ||
		!strings.Contains(*out.Failed[0].Cause, "Active: failed") {
		t.Errorf("failed = %+v, want the status tail as a cause", out.Failed)
	}
}

// When the fallback also fails, no note may claim the cause came from it:
// two contradictory facts in one result is exactly what §1.3 forbids.
func TestEmptyJournalWithFailedStatusClaimsNothing(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, scTranscripts{
				units: `
  mail.service     loaded failed  failed   Mail
  cron.service     loaded active  running  Cron
`,
				unitFiles: `
mail.service enabled enabled
cron.service enabled   enabled
`,
				failed:     "  mail.service loaded failed failed Mail\n",
				activators: "",
				show: "Id=mail.service\nActiveState=failed\nSubState=failed\n" +
					"UnitFileState=enabled\nType=forking\nConditionResult=yes\n",
				failStatus: true,
			}),
			fakeJournalctl(t, "-- No entries --\n", false, ""),
		}
	})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	notes := noteText(res)
	if strings.Contains(notes, "their cause is the") {
		t.Errorf("a note claims a cause the fallback did not produce: %v", res.Notes)
	}
	if !strings.Contains(res.Error.Message, "no cause text came back") {
		t.Errorf("message = %q", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Failed) != 1 || out.Failed[0].Cause != nil {
		t.Errorf("failed = %+v, want it reported with a null cause", out.Failed)
	}
}

// systemd refuses `systemctl show getty@.service` outright — "Unit name … is
// neither a valid invocation ID nor unit name" (systemd/systemd#19305) — and
// that one refusal used to cost *every* unit in the batch its properties. A
// template is a unit file, never a runnable unit: it must not be shown, not be
// judged, and not be reported as a gap.
func TestTemplateUnitsAreNeitherShownNorJudged(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, scTranscripts{
				units: `
  banner.service        loaded inactive dead    Banner unit
  cron.service     loaded active  running  Cron
`,
				unitFiles: `
banner.service enabled enabled
cron.service enabled   enabled
getty@.service enabled enabled
`,
				refuseUnit: "getty@.service",
				show: "Id=banner.service\nActiveState=inactive\nSubState=dead\n" +
					"UnitFileState=enabled\nType=simple\nRemainAfterExit=no\nConditionResult=yes\n",
				argv: argvFile,
			}),
			fakeJournalctl(t, journalTranscript, false, ""),
		}
	})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes=%v: a template must not fail the batch",
			res.Status, res.Error, res.Notes)
	}
	if n := noteText(res); !strings.Contains(n, "template") || !strings.Contains(n, "getty@.service") {
		t.Errorf("the skipped templates must be named in a note, got %v", res.Notes)
	}

	out := res.Data.(data)
	installed := false
	for _, s := range out.Services {
		if s.Name != "getty@.service" {
			continue
		}
		installed = true
		if s.UnitFileState == nil || *s.UnitFileState != "enabled" {
			t.Errorf("unit_file_state = %v, want enabled: it is installed", s.UnitFileState)
		}
	}
	if !installed {
		t.Error("the template must stay in services[]: list-unit-files reports it")
	}
	findings := strings.Join(append(namesOf(out.Violations), namesOf(out.Failed)...), ",")
	if strings.Contains(findings, "getty@.service") {
		t.Errorf("a template can never be a finding, got %q", findings)
	}

	raw, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	shown := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "getty@.service") {
			t.Errorf("systemctl show was called with the template: %q", line)
		}
		if strings.HasPrefix(line, "show ") {
			shown = true
		}
	}
	if !shown {
		t.Error("the real units must still reach systemctl show")
	}
}

// One name systemd refuses must not cost every other unit its properties: the
// batch is retried without it, and the unit it took down becomes an ordinary
// gap instead of a total failure. Before this, one refused name returned
// nothing at all and left every enabled unit unjudged.
func TestARefusedUnitNameDoesNotLoseTheWholeBatch(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, scTranscripts{
				units: `
  banner.service        loaded inactive dead    Banner unit
  web.service      loaded inactive dead    Web unit
`,
				unitFiles: `
banner.service enabled enabled
web.service    enabled enabled
`,
				refuseUnit: "web.service",
				show: "Id=banner.service\nActiveState=inactive\nSubState=dead\n" +
					"UnitFileState=enabled\nType=simple\nRemainAfterExit=no\nConditionResult=yes\n",
			}),
			fakeJournalctl(t, journalTranscript, false, ""),
		}
	})

	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data (only web.service is lost)",
			res.Status, res.Error)
	}
	notes := noteText(res)
	if !strings.Contains(notes, "refused web.service") || !strings.Contains(notes, "retried without it") {
		t.Errorf("the dropped unit must be disclosed, got %v", res.Notes)
	}
	out := res.Data.(data)
	if want := "banner.service"; strings.Join(namesOf(out.Violations), ",") != want {
		t.Errorf("violations = %v, want %s: the accepted names must keep their properties",
			namesOf(out.Violations), want)
	}
	if strings.Contains(strings.Join(namesOf(out.Violations), ","), "web.service") {
		t.Error("the refused unit has no properties and must not be judged")
	}
}

func TestRefusedUnitPicksTheLongestMatchingName(t *testing.T) {
	err := errors.New("Failed to get properties: Unit name bar@foo.service is neither a valid invocation ID nor unit name.")
	if got := refusedUnit(err, []string{"foo.service", "bar@foo.service"}); got != "bar@foo.service" {
		t.Errorf("got %q, want the longest name present in the message", got)
	}
	if got := refusedUnit(err, []string{"missing.service"}); got != "" {
		t.Errorf("got %q, want empty: the failure is not about a name we sent", got)
	}
	if got := refusedUnit(nil, []string{"foo.service"}); got != "" {
		t.Errorf("got %q, want empty for a nil error", got)
	}
}

// `Id=` is the delimiter systemd really prints. Asking for a property called
// `Name` returned nothing on a real host: blocks arrived, none could be
// attributed, and 18 enabled units came back "have no systemctl show
// properties" while `systemctl show` exited 0. The fixtures now spell what
// systemd spells, and this test pins the contract.
func TestParseShowAttributesByIdentityLine(t *testing.T) {
	det, _, unparsed, noDelimiter := parseShow("" +
		"Id=web.service\n" +
		"ActiveState=inactive\n" +
		"SubState=dead\n" +
		"\n" +
		"Id=app.service\n" +
		"ActiveState=active\n")
	if noDelimiter {
		t.Fatal("Id= lines are the delimiter: nothing may be unattributable")
	}
	if len(det) != 2 || det["web.service"] == nil || det["app.service"] == nil {
		t.Fatalf("det = %v, want both units", det)
	}
	if det["web.service"].ActiveState != "inactive" {
		t.Errorf("web.service active_state = %q", det["web.service"].ActiveState)
	}
	if unparsed != 0 {
		t.Errorf("unparsed = %d, want 0", unparsed)
	}
}

// The failure the real host produced must be reported, not absorbed: the
// collector's note is what tells an operator the blind spot is ours.
func TestParseShowWithoutAnIdentityLineIsReported(t *testing.T) {
	det, _, unparsed, noDelimiter := parseShow("ActiveState=inactive\nSubState=dead\n")
	if len(det) != 0 {
		t.Fatalf("det = %v, want nothing attached", det)
	}
	if !noDelimiter {
		t.Fatal("properties without any identity line must be reported as unattributable")
	}
	if unparsed != 0 {
		t.Errorf("unparsed = %d, want 0: the lines were readable, only unattributable", unparsed)
	}
	// An empty output is an answer too, but not this failure.
	if _, _, _, noDelim := parseShow(""); noDelim {
		t.Error("an empty output has no identity line to miss")
	}
}

// `Name=` was the first implementation's own invention, kept as a tolerated
// spelling so an old transcript still parses instead of silently emptying.
func TestParseShowToleratesTheNameSpelling(t *testing.T) {
	det, _, _, noDelimiter := parseShow("Name=web.service\nActiveState=inactive\n")
	if noDelimiter {
		t.Fatal("Name= must still count as an identity line")
	}
	if det["web.service"] == nil || det["web.service"].ActiveState != "inactive" {
		t.Fatalf("det = %v", det)
	}
}

// The request half of the same bug: the fixtures prove the *parser* accepts
// Id=, this proves we *ask* for it. A `systemctl show -p Name` on a real host
// returned blocks with no identity line at all, because systemd has no `Name`
// property — and the fake never noticed, since it only cats a transcript.
func TestShowAsksForTheIdentityPropertyItCanAttribute(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{
			fakeSystemctl(t, scTranscripts{
				units:     "  banner.service  loaded inactive dead  Banner\n",
				unitFiles: "banner.service enabled enabled\n",
				show: "Id=banner.service\nActiveState=inactive\nSubState=dead\n" +
					"UnitFileState=enabled\nType=simple\nRemainAfterExit=no\nConditionResult=yes\n",
				argv: argvFile,
			}),
			fakeJournalctl(t, journalTranscript, false, ""),
		}
	})

	raw, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	var showLine string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "show ") {
			showLine = line
			break
		}
	}
	if showLine == "" {
		t.Fatalf("systemctl show was never called:\n%s", raw)
	}
	if !strings.Contains(showLine, "-p Id") {
		t.Errorf("show must ask for the identity property Id: %q", showLine)
	}
	if strings.Contains(showLine, "-p Name") {
		t.Errorf("systemctl has no Name property; asking for it produced undelimited blocks: %q", showLine)
	}
	if res.Status != engine.StatusOK {
		t.Errorf("status = %s (%v), want ok with attributed properties", res.Status, res.Error)
	}
}

// §13 finding 10, closed: the properties that make `services[]` an inventory
// come from a batch that covers the units which *run*, not only the ones the
// should-run rule has to judge.
//
// `dbus.service` is the case that produced the finding: `static`, active, and
// therefore in no candidate set. Before this change its row published null for
// both fields while the manager held a pid — a unit that runs, described as if
// it did not.
func TestInventoryCoversAStaticActiveUnit(t *testing.T) {
	bins := []string{fakeSystemctl(t, scTranscripts{
		units: `
  dbus.service     loaded active   running D-Bus System Message Bus
  oneshot.service  loaded inactive dead    Static oneshot
`,
		unitFiles: `
dbus.service    static   static
oneshot.service static   static
`,
		failed:     "",
		activators: "",
		show: `
Id=dbus.service
ActiveState=active
SubState=running
UnitFileState=static
Type=notify
MainPID=812
ControlGroup=/system.slice/dbus.service

Id=oneshot.service
ActiveState=inactive
SubState=dead
UnitFileState=static
Type=oneshot
MainPID=0
ControlGroup=/system.slice/oneshot.service
`,
	})}

	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)
	byName := map[string]service{}
	for _, s := range out.Services {
		byName[s.Name] = s
	}

	dbus := byName["dbus.service"]
	if dbus.MainPID == nil || *dbus.MainPID != 812 {
		t.Errorf("dbus main_pid = %v, want 812: an active static unit holds a process", derefInt(dbus.MainPID))
	}
	if dbus.ControlGroup == nil || *dbus.ControlGroup != "/system.slice/dbus.service" {
		t.Errorf("dbus control_group = %v", derefStr(dbus.ControlGroup))
	}

	// systemd prints MainPID=0 for "this unit holds no process", and §6.1
	// publishes null for that. The cgroup path is still there: the unit owns
	// one whether or not it is running right now.
	oneshot := byName["oneshot.service"]
	if oneshot.MainPID != nil {
		t.Errorf("oneshot main_pid = %d, want null (systemd printed 0)", *oneshot.MainPID)
	}
	if oneshot.ControlGroup == nil || *oneshot.ControlGroup != "/system.slice/oneshot.service" {
		t.Errorf("oneshot control_group = %v, want the unit's cgroup path", derefStr(oneshot.ControlGroup))
	}
	if len(out.Violations) != 0 {
		t.Errorf("violations = %v: a static unit is never a should-run candidate", namesOf(out.Violations))
	}
}

// The inventory fields stay out of the findings. `detail` is flattened into
// every violation, so putting the pid there would have published
// `main_pid: null` on every crashed unit as though the crash were the cause.
func TestFindingsDoNotGrowTheInventoryFields(t *testing.T) {
	bins := []string{fakeSystemctl(t, scTranscripts{
		units:      unitsTranscript,
		unitFiles:  unitFilesTranscript,
		failed:     failedTranscript,
		activators: activatorsTranscript,
		show:       showTranscript,
		status:     statusTranscript,
	}), fakeJournalctl(t, journalTranscript, false, "")}

	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = bins
	})
	out := res.Data.(data)
	if len(out.Violations) == 0 {
		t.Fatal("the fixture must produce violations, or this test asserts nothing")
	}
	raw, err := json.Marshal(out.Violations)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{"main_pid", "control_group"} {
		if strings.Contains(string(raw), `"`+key+`"`) {
			t.Errorf("findings carry %q: it belongs to services[] only (§6.1)", key)
		}
	}

	// …while the inventory does carry them, for the units that run.
	byName := map[string]service{}
	for _, s := range out.Services {
		byName[s.Name] = s
	}
	for _, name := range []string{"cron.service", "sshd.service"} {
		if byName[name].MainPID == nil {
			t.Errorf("%s main_pid = null: a running unit must be placed in the graph", name)
		}
	}
}

func derefInt(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func derefStr(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// The order systemd 252 really prints with this collector's own property list
// (source 4): `MainPID` and `ControlGroup` BEFORE `Id=`, `ActiveState` after.
//
//	line  Systemd prints   which block it belongs to
//	────  ───────────────   ─────────────────────────
//	1     MainPID=0         pq-failed  ← its own block's head
//	2     Id=pq-failed.service
//	3     ActiveState=failed
//	4     MainPID=211       pq-long    ← ditto
//	5     Id=pq-long.service
//
// A parser that attaches lines as they stream credits block 4's pid and cgroup
// to pq-failed — and those two fields are the join of §3.1 (§6.1's inventory
// half). Measured on a fixture container, where pq-failed published
// MainPID 211 and control_group /system.slice/pq-long.service while pq-long
// published null for both. Silent, because every other property comes after
// `Id=` and lands correctly.
func TestParseShowKeepsPropertiesWithTheirOwnIdentityLine(t *testing.T) {
	out := "" +
		"Type=simple\n" +
		"MainPID=0\n" +
		"ControlGroup=\n" +
		"Id=pq-failed.service\n" +
		"ActiveState=failed\n" +
		"SubState=failed\n" +
		"UnitFileState=enabled\n" +
		"\n" +
		"Type=simple\n" +
		"MainPID=211\n" +
		"ControlGroup=/system.slice/pq-long.service\n" +
		"Id=pq-long.service\n" +
		"ActiveState=active\n" +
		"SubState=running\n" +
		"UnitFileState=enabled\n"

	det, refs, unparsed, noDelimiter := parseShow(out)
	if noDelimiter {
		t.Fatal("identity lines are present; nothing may be reported as unattributable")
	}
	if len(det) != 2 || len(refs) != 2 {
		t.Fatalf("det=%v refs=%v, want two units", det, refs)
	}

	failed := det["pq-failed.service"]
	if failed == nil || failed.ActiveState != "failed" || failed.SubState != "failed" {
		t.Fatalf("pq-failed = %+v", failed)
	}
	if failed.Type == nil || *failed.Type != "simple" {
		t.Errorf("pq-failed type = %v, want simple — its block's head must not be dropped", failed.Type)
	}
	long := det["pq-long.service"]
	if long == nil || long.ActiveState != "active" || long.SubState != "running" {
		t.Fatalf("pq-long = %+v", long)
	}

	// The join itself: each unit holds its own pid and cgroup, or neither.
	if ref := refs["pq-failed.service"]; ref == nil || ref.mainPID != nil || ref.controlGroup != nil {
		t.Fatalf("pq-failed runtime = %+v, want no pid and no cgroup: systemd reports MainPID=0 and an empty ControlGroup for it", ref)
	}
	ref := refs["pq-long.service"]
	if ref == nil {
		t.Fatal("pq-long has no runtime block")
	}
	if ref.mainPID == nil || *ref.mainPID != 211 {
		t.Errorf("pq-long main_pid = %v, want 211", ref.mainPID)
	}
	if ref.controlGroup == nil || *ref.controlGroup != "/system.slice/pq-long.service" {
		t.Errorf("pq-long control_group = %v, want its own slice", ref.controlGroup)
	}
	if unparsed != 0 {
		t.Errorf("unparsed = %d, want 0: every line was readable", unparsed)
	}
}

// §6.1's inventory half for the activation units: one row per .timer/.socket/
// .path, whatever its state, sorted by (kind, name), with the socket's Listen
// values decoded. This is what lets a consumer explain a `disabled` service
// that is nonetheless `active` — §6.9's ssh case — instead of reporting a false
// `disabled`.
func TestTriggersArePublishedSortedWithTheirListeners(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  banner.service   loaded active  running  Banner unit
`,
			unitFiles: `
banner.service enabled enabled
`,
			activators: `
  pq-echo.socket   loaded active   listening Listens for a service
  pq-tick.timer    loaded active   waiting   Never fires
  pq-hook.path     loaded active   waiting   Watches a directory
`,
			show: "Id=banner.service\nActiveState=active\nSubState=running\n" +
				"UnitFileState=enabled\nType=simple\nConditionResult=yes\n" +
				"\n" +
				"Listen=127.0.0.1:9876 (Stream)\n" +
				"Listen=127.0.0.1:9877 (Datagram)\n" +
				"Listen=@pq-abstract (SequentialPacket)\n" +
				"Listen=/tmp/pq.sock (Quadruple)\n" +
				"ControlGroup=/system.slice/pq-echo.socket\n" +
				"Id=pq-echo.socket\n" +
				"ActiveState=active\nSubState=listening\nUnitFileState=enabled\n" +
				"\n" +
				"ControlGroup=/system.slice/pq-tick.timer\n" +
				"Id=pq-tick.timer\n" +
				"ActiveState=active\nSubState=waiting\nUnitFileState=static\n" +
				"\n" +
				"ControlGroup=/system.slice/pq-hook.path\n" +
				"Id=pq-hook.path\n" +
				"ActiveState=active\nSubState=waiting\nUnitFileState=static\n",
		})}
	})
	out := res.Data.(data)
	if len(out.Triggers) != 3 {
		t.Fatalf("triggers = %+v, want the three activation units", out.Triggers)
	}
	for i, want := range []struct{ kind, name string }{
		{"path", "pq-hook.path"},
		{"socket", "pq-echo.socket"},
		{"timer", "pq-tick.timer"},
	} {
		if out.Triggers[i].Kind != want.kind || out.Triggers[i].Name != want.name {
			t.Fatalf("triggers[%d] = %s/%s, want %s/%s (sorted by kind, then name)",
				i, out.Triggers[i].Kind, out.Triggers[i].Name, want.kind, want.name)
		}
	}

	sock := out.Triggers[1]
	if sock.ActiveState == nil || *sock.ActiveState != "active" ||
		sock.SubState == nil || *sock.SubState != "listening" {
		t.Errorf("socket state = %v/%v, want active/listening", sock.ActiveState, sock.SubState)
	}
	if sock.UnitFileState == nil || *sock.UnitFileState != "enabled" {
		t.Errorf("socket unit_file_state = %v, want enabled", sock.UnitFileState)
	}
	if sock.ControlGroup == nil || *sock.ControlGroup != "/system.slice/pq-echo.socket" {
		t.Errorf("socket control_group = %v", sock.ControlGroup)
	}
	if len(sock.Listens) != 4 {
		t.Fatalf("listens = %+v, want the four Listen lines", sock.Listens)
	}
	wantListens := []struct{ addr, proto string }{
		{"127.0.0.1:9876", "stream"},
		{"127.0.0.1:9877", "dgram"},
		{"@pq-abstract", "seqpacket"},
		{"/tmp/pq.sock", ""}, // an unknown spelling keeps the address, null proto
	}
	if len(sock.Listens) != len(wantListens) {
		t.Fatalf("listens = %+v", sock.Listens)
	}
	for i, w := range wantListens {
		got := sock.Listens[i]
		if got.Address != w.addr {
			t.Errorf("listens[%d].address = %q, want %q (verbatim)", i, got.Address, w.addr)
		}
		switch {
		case w.proto == "" && got.Proto != nil:
			t.Errorf("listens[%d].proto = %q, want null: the spelling is not one we decode", i, *got.Proto)
		case w.proto != "" && (got.Proto == nil || *got.Proto != w.proto):
			t.Errorf("listens[%d].proto = %v, want %q", i, got.Proto, w.proto)
		}
	}

	// A timer carries no listeners at all — `[]` there would read as "it
	// listens to nothing", which is not a fact about a timer.
	if out.Triggers[2].Listens != nil {
		t.Errorf("timer listens = %+v, want absent", out.Triggers[2].Listens)
	}

	// The shape reaches the envelope: `triggers` always, `listens` only on a
	// socket.
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"triggers":[`) {
		t.Errorf("output lacks a triggers array: %s", b)
	}
	if !strings.Contains(string(b), `"listens":[`) {
		t.Errorf("output lacks the socket's listens: %s", b)
	}
}

// When `systemctl show` refuses, the listing still knows the state: the row is
// published with what the listing said and null everywhere else, and the
// failure is named (SPECS.md §1.3, AGENTS rule 8).
func TestActivationUnitsWithoutPropertiesKeepTheListing(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  banner.service   loaded active  running  Banner unit
`,
			unitFiles: `
banner.service enabled enabled
`,
			activators: `
  pq-echo.socket   loaded active listening Listens for a service
`,
			failShow: true,
		})}
	})
	out := res.Data.(data)
	if len(out.Triggers) != 1 {
		t.Fatalf("triggers = %+v, want the socket from the listing", out.Triggers)
	}
	trig := out.Triggers[0]
	if trig.ActiveState == nil || *trig.ActiveState != "active" {
		t.Errorf("active_state = %v, want the listing's active", trig.ActiveState)
	}
	if trig.UnitFileState != nil || trig.ControlGroup != nil {
		t.Errorf("unit_file_state/control_group = %v/%v, want null: show did not answer",
			trig.UnitFileState, trig.ControlGroup)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "activation units") {
			noted = true
		}
	}
	if !noted {
		t.Errorf("notes = %v, want the unanswered show named", res.Notes)
	}
}

// Our own cap, named as ours: a host with more activation units than the show
// budget keeps the first ones alphabetically and says so (§1.4, AGENTS rule 8).
func TestTriggerShowBudgetIsOurs(t *testing.T) {
	var listing strings.Builder
	listing.WriteString("\n")
	for i := 0; i < maxShowUnits+10; i++ {
		fmt.Fprintf(&listing, "  pq-%03d.timer   loaded active waiting   Timer %d\n", i, i)
	}
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:      "\n  banner.service   loaded active running Banner unit\n",
			unitFiles:  "\nbanner.service enabled enabled\n",
			activators: listing.String(),
		})}
	})
	out := res.Data.(data)
	if len(out.Triggers) != maxShowUnits {
		t.Fatalf("triggers = %d, want the %d-unit budget", len(out.Triggers), maxShowUnits)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "show budget") && strings.Contains(n.Message, "activation units") {
			noted = true
		}
	}
	if !noted {
		t.Errorf("notes = %v, want our cap named", res.Notes)
	}
}

// The trigger batch must ask systemctl for the activation units themselves —
// a regression that passed the service names would return nothing and publish
// empty rows that look like an answer.
func TestTriggersAskSystemctlForTheActivationUnits(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "systemctl-argv.txt")
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:      "\n  banner.service   loaded active running Banner unit\n",
			unitFiles:  "\nbanner.service enabled enabled\n",
			activators: "\n  pq-echo.socket loaded active listening Listens\n",
			show:       "Id=pq-echo.socket\nActiveState=active\n",
			argv:       argvFile,
		})}
	})
	out := res.Data.(data)
	if len(out.Triggers) != 1 {
		t.Fatalf("triggers = %+v", out.Triggers)
	}
	body, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read argv: %v", err)
	}
	var asked bool
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "show ") && strings.Contains(line, "pq-echo.socket") {
			asked = true
		}
	}
	if !asked {
		t.Errorf("systemctl was never asked for pq-echo.socket; argv = %s", body)
	}
}

// A timer systemd has never loaded is still a timer this host declares:
// `list-units` only knows what is in memory, `list-unit-files` knows what is
// installed, and triggers[] is the union — the way services[] already is.
//
// Found on a live container rather than in a fixture: a socket unit with no
// matching .service never loads, so it answers `is-active` and appears in
// list-unit-files while `list-units --type=socket --all` omits it entirely.
func TestInstalledButUnloadedTriggersArePublished(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:      "\n  banner.service   loaded active running Banner unit\n",
			unitFiles:  "\nbanner.service enabled enabled\npq-sleeper.timer enabled enabled\n",
			activators: "",
		})}
	})
	out := res.Data.(data)
	if len(out.Triggers) != 1 {
		t.Fatalf("triggers = %+v, want the installed timer the runtime listing does not know", out.Triggers)
	}
	trig := out.Triggers[0]
	if trig.Name != "pq-sleeper.timer" || trig.Kind != "timer" {
		t.Fatalf("trigger = %s/%s", trig.Kind, trig.Name)
	}
	if trig.ActiveState != nil || trig.SubState != nil {
		t.Errorf("states = %v/%v, want null: nothing is loaded, so nothing said",
			trig.ActiveState, trig.SubState)
	}
	if trig.UnitFileState == nil || *trig.UnitFileState != "enabled" {
		t.Errorf("unit_file_state = %v, want enabled from the unit-file listing", trig.UnitFileState)
	}
}

// A template is a unit *file*, never a unit — and on a real host five of them
// (`pg_dump@.timer`, `mdadm-last-resort@.timer`, …) were enough to make
// `systemctl show` refuse the whole activation batch, which cost every socket
// its `listens[]`. They are filtered before the call, exactly as the service
// half filters them, so the batch is never poisoned by a name systemd will not
// load.
func TestTriggerTemplatesAreNotPublishedOrShown(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "systemctl-argv.txt")
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:      "\n  banner.service loaded active running Banner\n",
			unitFiles:  "\nbanner.service enabled enabled\npg_dump@.timer enabled enabled\n",
			activators: "\n  pg_dump@.timer  loaded inactive dead Never instantiated\n  pq-echo.socket loaded active listening Listens\n",
			show: "Listen=/tmp/pq-echo.sock (Stream)\nId=pq-echo.socket\n" +
				"ActiveState=active\nSubState=listening\nUnitFileState=enabled\n",
			argv: argvFile,
		})}
	})
	out := res.Data.(data)
	if len(out.Triggers) != 1 {
		t.Fatalf("triggers = %+v, want only the instantiated socket", out.Triggers)
	}
	if out.Triggers[0].Name != "pq-echo.socket" {
		t.Errorf("trigger = %s, want pq-echo.socket", out.Triggers[0].Name)
	}
	if len(out.Triggers[0].Listens) != 1 {
		t.Errorf("listens = %+v, want the one decoded from Listen", out.Triggers[0].Listens)
	}
	body, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read argv: %v", err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "show ") && strings.Contains(line, "pg_dump@.timer") {
			t.Errorf("systemctl show was asked for a template: %s", line)
		}
	}
}

// A count is not a lead. A host reporting `partial` because "31 loaded
// services have no unit-file state" tells an operator that something was not
// judged and nothing about what — observed on a real audit, where the number
// was the only thing the message gave. The first few are named now, bounded,
// and the rest are a `systemctl list-units --all` away.
func TestUnjudgedUnitsAreNamed(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  orphan.service   loaded inactive dead    Transient unit
  other.service    loaded active  running Other
`,
			// orphan.service is loaded but not installed: nothing says whether
			// it should run, so the rule refuses to judge it.
			unitFiles:  "\nother.service enabled enabled\n",
			activators: "",
		})}
	})
	if res.Status != engine.StatusPartial || res.Error == nil ||
		res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "orphan.service") {
		t.Errorf("message = %q, want the unjudged unit named", res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, "e.g.") {
		t.Errorf("message = %q, want the list introduced as a sample", res.Error.Message)
	}
}

// §6.1 judges an instance from `list-units`, and `list-unit-files` only lists
// the template: `modprobe@configfs.service` has no file of its own, and
// systemd answers its unit-file state with `modprobe@.service`'s. Leaving that
// empty made eight instances unjudged on a real host (`modprobe@*` and
// `sshd@sshd-keygen`) — a gap of ours, not a fact about the host.
func TestInstanceInheritsTemplateUnitFileState(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:      "\n  pqmod@configfs.service loaded inactive dead Modprobe configfs\n",
			unitFiles:  "\npqmod@.service static static\n",
			activators: "",
		})}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a static instance is not a gap", res.Status, res.Error)
	}
	out := res.Data.(data)
	var got *service
	for i := range out.Services {
		if out.Services[i].Name == "pqmod@configfs.service" {
			got = &out.Services[i]
		}
	}
	if got == nil {
		t.Fatalf("services = %v, want the instance published", serviceNames(out))
	}
	if got.UnitFileState == nil || *got.UnitFileState != "static" {
		t.Errorf("unit_file_state = %v, want static from pqmod@.service", got.UnitFileState)
	}
}

// The same resolution has to reach the rule, not only the row: an instance of
// an *enabled* template is a candidate like any other unit, which is exactly
// what §6.1 promises when it says instances are judged from `list-units`.
func TestInstanceOfEnabledTemplateIsJudged(t *testing.T) {
	journalArgv := filepath.Join(t.TempDir(), "journalctl-argv.txt")
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units:     "\n  pqgetty@tty9.service loaded inactive dead Getty on tty9\n",
			unitFiles: "\npqgetty@.service enabled enabled\n",
			show: "Id=pqgetty@tty9.service\nActiveState=inactive\nSubState=dead\n" +
				"UnitFileState=enabled\nType=simple\nConditionResult=yes\nNRestarts=0\n",
			activators: "",
		}), fakeJournalctl(t, journalTranscript, false, journalArgv)}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	for _, v := range out.Violations {
		if v.Name == "pqgetty@tty9.service" && v.Reason == reasonEnabledInactive {
			return
		}
	}
	t.Fatalf("violations = %+v, want pqgetty@tty9.service as enabled_inactive", out.Violations)
}

// A unit the manager keeps with no file at all is `load_state=not-found`, and
// that is systemd's own word for a fact about the host — a `Wants=` or a
// leftover symlink naming a unit that is not installed. There is no service to
// judge, and nothing of ours is missing, so it must not make the result
// `partial`: a real Debian server read "incomplete" for 23 such names while
// every question §6.1 asks had been answered.
func TestNotFoundUnitIsAFactNotAGap(t *testing.T) {
	res := collect(t, "", "systemd", enginetest.Options{}, func(ctx *engine.Context) {
		ctx.Exec.Path = []string{fakeSystemctl(t, scTranscripts{
			units: `
  cron.service    loaded    active running Regular background program processing
  pqgone.service  not-found inactive dead Dangling reference
`,
			unitFiles:  "cron.service enabled enabled\n",
			activators: "",
		})}
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a dangling name is not our gap", res.Status, res.Error)
	}
	out := res.Data.(data)
	var notes string
	for _, n := range res.Notes {
		notes += n.Message + "\n"
	}
	if !strings.Contains(notes, "pqgone.service") {
		t.Errorf("notes = %q, want the dangling unit named", notes)
	}
	if !strings.Contains(notes, "not-found") {
		t.Errorf("notes = %q, want the manager's own word for the state", notes)
	}
	if len(out.Violations) != 0 || len(out.Failed) != 0 {
		t.Errorf("nothing may be judged without a unit file, got violations=%v failed=%v",
			out.Violations, out.Failed)
	}
	// The row still publishes the fact, with the state that explains it.
	for _, svc := range out.Services {
		if svc.Name != "pqgone.service" {
			continue
		}
		if svc.LoadState == nil || *svc.LoadState != "not-found" {
			t.Errorf("load_state = %v, want not-found", svc.LoadState)
		}
		return
	}
	t.Errorf("services = %v, want the dangling unit published", serviceNames(out))
}
