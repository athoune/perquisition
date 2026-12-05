// Tests for the supervisor declaration ladders of SPECS.md §6.19: the four
// managers internal/svc answers for today (supervisord, s6/runit, dinit and
// the @reboot cron), their source records, and the budgets they share.
//
// The collectors that will publish this data do not exist yet — this package
// is the prerequisite §12 asks for — so the contract is pinned here, against
// fixture trees, exactly as the collectors' fixtures pin theirs.
package svc_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/svc"
)

func ctxFor(t *testing.T, tree map[string]string) *engine.Context {
	t.Helper()
	return enginetest.Context(t, enginetest.Tree(t, tree), enginetest.Options{})
}

// instance returns the row a kind published under a name.
func instance(t *testing.T, scan svc.Scan, kind, name string) svc.Instance {
	t.Helper()
	for _, in := range scan.Instances {
		if in.Kind == kind && in.Instance == name {
			return in
		}
	}
	t.Fatalf("no %s/%s instance in %+v", kind, name, scan.Instances)
	return svc.Instance{}
}

// program returns a declaration by name.
func program(t *testing.T, in svc.Instance, name string) svc.Program {
	t.Helper()
	for _, p := range in.Declared {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no %q declared in %+v", name, in.Declared)
	return svc.Program{}
}

// source returns one sources[] row and its outcome.
func source(t *testing.T, scan svc.Scan, path string) svc.Outcome {
	t.Helper()
	for _, s := range scan.Sources {
		if s.Path == path {
			return s.Outcome
		}
	}
	t.Fatalf("path %q was never consulted (sources: %+v)", path, scan.Sources)
	return ""
}

func names(in svc.Instance) string {
	var out []string
	for _, p := range in.Declared {
		out = append(out, p.Name)
	}
	return strings.Join(out, ",")
}

// ---- supervisord ---------------------------------------------------------

// The full ladder: main config, [include] one level through the glob, and the
// include directory consulted again by the configured walk (one source row,
// one declaration — Merge deduplicates both).
func TestSupervisordLadder(t *testing.T) {
	scan := svc.Supervisord(ctxFor(t, map[string]string{
		"/etc/supervisor/supervisord.conf": `
[unix_http_server]
file=/run/supervisor.sock

[include]
files = /etc/supervisor/conf.d/*.ini

[program:app]
command=/usr/local/bin/app --config /etc/app.conf
autostart=true
autorestart=unexpected
user=www-data
numprocs=2
`,
		"/etc/supervisor/conf.d/worker.ini": `
[program:worker]
command=python3 /srv/worker.py
autostart = false
`,
		// Not an include file: the ladder names *.ini (and the *.conf the
		// Debian packaging uses), not every file in the directory.
		"/etc/supervisor/conf.d/notes.txt": "not an ini",
	}))

	in := instance(t, scan, svc.KindSupervisord, "default")
	if in.Outcome != svc.OutcomeRead {
		t.Errorf("outcome = %q, want read", in.Outcome)
	}
	if got, want := strings.Join(in.ConfigPaths, ","), "etc/supervisor/supervisord.conf,etc/supervisor/conf.d/worker.ini"; got != want {
		t.Errorf("config_paths = %s, want %s", got, want)
	}
	if got, want := names(in), "app,worker"; got != want {
		t.Fatalf("declared = %s, want %s (sorted)", got, want)
	}

	app := program(t, in, "app")
	if app.CommandExe == nil || *app.CommandExe != "/usr/local/bin/app" {
		t.Errorf("app command_exe = %v, want argv0 only", app.CommandExe)
	}
	if !app.Expected || app.Evidence != "autostart=true" {
		t.Errorf("app expected/evidence = %v/%q", app.Expected, app.Evidence)
	}
	if app.User == nil || *app.User != "www-data" {
		t.Errorf("app user = %v, want www-data", app.User)
	}
	if app.Processes == nil || *app.Processes != 2 {
		t.Errorf("app processes = %v, want 2", app.Processes)
	}

	worker := program(t, in, "worker")
	if worker.Expected || worker.Evidence != "autostart=false" {
		t.Errorf("worker expected/evidence = %v/%q, want false/autostart=false", worker.Expected, worker.Evidence)
	}
	if worker.CommandExe == nil || *worker.CommandExe != "python3" {
		t.Errorf("worker command_exe = %v", worker.CommandExe)
	}
	if worker.User != nil || worker.Processes != nil {
		t.Errorf("worker user/processes = %v/%v, want nil (the keys are absent, §1.3)", worker.User, worker.Processes)
	}

	// Every configured path consulted: the two main configs and two dirs.
	if o := source(t, scan, "etc/supervisor/supervisord.conf"); o != svc.OutcomeRead {
		t.Errorf("main config = %q", o)
	}
	if o := source(t, scan, "etc/supervisord.conf"); o != svc.OutcomeAbsent {
		t.Errorf("other packaging = %q, want absent", o)
	}
	// The include directory is consulted twice (glob, walk) and appears once.
	reads := 0
	for _, s := range scan.Sources {
		if s.Path == "etc/supervisor/conf.d" {
			reads++
		}
	}
	if reads != 1 {
		t.Errorf("etc/supervisor/conf.d appears %d times in sources[], want 1: %v", reads, scan.Sources)
	}
	if o := source(t, scan, "etc/supervisord.d"); o != svc.OutcomeAbsent {
		t.Errorf("empty packaging dir = %q, want absent", o)
	}
}

// A ${ENV} that reaches argv0 is reported as unparsable rather than expanded
// (§6.19's status rule): the program keeps what is certain and command_exe
// stays null.
func TestSupervisordEnvCommandIsUnparsable(t *testing.T) {
	scan := svc.Supervisord(ctxFor(t, map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:spawn]\ncommand=${APP_HOME}/bin/spawn\n",
	}))
	in := instance(t, scan, svc.KindSupervisord, "default")
	if in.Outcome != svc.OutcomeUnparsable {
		t.Errorf("outcome = %q, want unparsable", in.Outcome)
	}
	spawn := program(t, in, "spawn")
	if spawn.CommandExe != nil {
		t.Errorf("command_exe = %v, want null: ${ENV} is never expanded", *spawn.CommandExe)
	}
	if !spawn.Expected {
		t.Error("the autostart verdict is certain and must survive")
	}
}

// autostart is the only key whose value cannot be published when it cannot be
// read: Expected is a bool, so the program is dropped and the file says so.
func TestSupervisordUnreadableAutostartDropsTheProgram(t *testing.T) {
	scan := svc.Supervisord(ctxFor(t, map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:odd]\ncommand=/bin/odd\nautostart=perhaps\n",
	}))
	in := instance(t, scan, svc.KindSupervisord, "default")
	if in.Outcome != svc.OutcomeUnparsable {
		t.Errorf("outcome = %q, want unparsable", in.Outcome)
	}
	if len(in.Declared) != 0 {
		t.Errorf("declared = %v, want empty: an expected we cannot read is never guessed", in.Declared)
	}
}

// A host with a populated include directory and no main config at all still
// declares: silent absence is the bug §1.3 exists to prevent.
func TestSupervisordDirectoryFallback(t *testing.T) {
	scan := svc.Supervisord(ctxFor(t, map[string]string{
		"/etc/supervisor/conf.d/only.conf": "[program:only]\ncommand=/bin/only\n",
	}))
	in := instance(t, scan, svc.KindSupervisord, "default") // §6.19: instance is the config basename
	if in.Outcome != svc.OutcomeRead {
		t.Errorf("outcome = %q, want read", in.Outcome)
	}
	if got := names(in); got != "only" {
		t.Errorf("declared = %q, want only", got)
	}
	if got := strings.Join(in.ConfigPaths, ","); got != "etc/supervisor/conf.d/only.conf" {
		t.Errorf("config_paths = %q", got)
	}
	if o := source(t, scan, "etc/supervisor/supervisord.conf"); o != svc.OutcomeAbsent {
		t.Errorf("absent main config = %q, want absent (consulted, not skipped)", o)
	}
}

// Nothing configured anywhere: no row, and every configured path in
// sources[] as absent — "no supervisor" and "I did not look" stay
// distinguishable (§6.19, the line §6.15 draws too).
func TestSupervisordEmptyRoot(t *testing.T) {
	scan := svc.Supervisord(ctxFor(t, nil))
	if len(scan.Instances) != 0 {
		t.Fatalf("instances = %v, want none", scan.Instances)
	}
	for _, path := range []string{
		"etc/supervisor/supervisord.conf", "etc/supervisord.conf",
		"etc/supervisor/conf.d", "etc/supervisord.d",
	} {
		if o := source(t, scan, path); o != svc.OutcomeAbsent {
			t.Errorf("%s = %q, want absent", path, o)
		}
	}
}

// ---- s6 and runit --------------------------------------------------------

// The service-directory shape: a `run` script declares, a `down` file makes
// it not-expected, a stray file and a hidden entry declare nothing.
func TestServiceDirs(t *testing.T) {
	ctx := ctxFor(t, map[string]string{
		"/etc/service/sshd/run":   "#!/bin/sh\n",
		"/etc/service/nginx/run":  "#!/bin/sh\n",
		"/etc/service/nginx/down": "",
		"/etc/service/README":     "not a service",
		"/etc/service/.keep/run":  "",
	})
	scan := svc.Merge(svc.S6(ctx), svc.Runit(ctx))

	s6 := instance(t, scan, svc.KindS6, "default")
	if got, want := names(s6), "nginx,sshd"; got != want {
		t.Fatalf("s6 declared = %s, want %s", got, want)
	}
	if nginx := program(t, s6, "nginx"); nginx.Expected || nginx.Evidence != "down file present" {
		t.Errorf("nginx = %v/%q, want false/down file present", nginx.Expected, nginx.Evidence)
	}
	if sshd := program(t, s6, "sshd"); !sshd.Expected || sshd.Evidence != "no down file" {
		t.Errorf("sshd = %v/%q, want true/no down file", sshd.Expected, sshd.Evidence)
	}
	if sshd := program(t, s6, "sshd"); sshd.CommandExe != nil || sshd.User != nil {
		t.Errorf("a service directory declares no argv0 or user: %v/%v", sshd.CommandExe, sshd.User)
	}

	// /etc/service is shared by both ladders: one source row, two instances.
	runit := instance(t, scan, svc.KindRunit, "default")
	if got := names(runit); got != "nginx,sshd" {
		t.Errorf("runit declared = %q (both managers declare /etc/service)", got)
	}
	rows := 0
	for _, s := range scan.Sources {
		if s.Path == "etc/service" {
			rows++
		}
	}
	if rows != 1 {
		t.Errorf("etc/service appears %d times in sources[], want 1", rows)
	}
	if o := source(t, scan, "etc/sv"); o != svc.OutcomeAbsent {
		t.Errorf("etc/sv = %q, want absent", o)
	}

	// (kind, instance) order: runit before s6 (§6.19).
	if scan.Instances[0].Kind != svc.KindRunit || scan.Instances[1].Kind != svc.KindS6 {
		t.Errorf("instances not sorted by kind: %v", scan.Instances)
	}
	if scan.Incomplete {
		t.Error("a stray file in /etc/service is not an s6-rc shape: the scan must stay complete")
	}
}

// No service directory on this root: no row, and the absences in sources[].
func TestServiceDirsAbsent(t *testing.T) {
	scan := svc.S6(ctxFor(t, nil))
	if len(scan.Instances) != 0 {
		t.Fatalf("instances = %v, want none", scan.Instances)
	}
	if o := source(t, scan, "etc/service"); o != svc.OutcomeAbsent {
		t.Errorf("etc/service = %q, want absent", o)
	}
	if o := source(t, scan, "etc/s6-overlay/s6-rc.d"); o != svc.OutcomeAbsent {
		t.Errorf("s6-rc.d = %q, want absent", o)
	}
}

// s6-rc's other two shapes: a oneshot carries `up`, a bundle carries
// `type: bundle` and no script. Neither is a longrun, so neither is published —
// but they are real declarations on an s6-overlay host, and an unprivileged
// reader must be told they exist (AGENTS.md rule 8: a limit of ours is our fact).
func TestServiceDirsS6RcShapes(t *testing.T) {
	ctx := ctxFor(t, map[string]string{
		"/etc/s6-overlay/s6-rc.d/longrun/type": "longrun\n",
		"/etc/s6-overlay/s6-rc.d/longrun/run":  "#!/bin/sh\n",
		"/etc/s6-overlay/s6-rc.d/oneshot/type": "oneshot\n",
		"/etc/s6-overlay/s6-rc.d/oneshot/up":   "#!/bin/sh\n",
		"/etc/s6-overlay/s6-rc.d/bundle/type":  "bundle\n",
		// A directory with neither `run` nor `type` is a stray entry, not a
		// shape we failed to read: it must not make the result incomplete.
		"/etc/s6-overlay/s6-rc.d/notes/README": "not a service\n",
	})
	scan := svc.S6(ctx)

	in := instance(t, scan, svc.KindS6, "default")
	if got := names(in); got != "longrun,oneshot" {
		t.Errorf("declared = %q, want the longrun and the oneshot", got)
	}
	one := program(t, in, "oneshot")
	if !one.Oneshot || !one.Expected || one.Evidence != "type=oneshot" {
		t.Errorf("oneshot = %+v, want oneshot, expected, evidence type=oneshot", one)
	}
	if long := program(t, in, "longrun"); long.Oneshot {
		t.Error("longrun carries oneshot: only s6-rc's `type: oneshot` does")
	}
	if !scan.Incomplete {
		t.Error("the bundle was not published: the scan must say it is incomplete")
	}
	if !hasNote(scan, "bundle's `contents.d/`") {
		t.Errorf("the unread shape must be named as a bundle, notes = %v", scan.Notes)
	}

	// The flag is a fact about the declaration, so it travels in the payload:
	// present on the oneshot, omitted on the longrun, never `false`.
	b, err := json.Marshal(in.Declared)
	if err != nil {
		t.Fatalf("marshal declared: %v", err)
	}
	if !strings.Contains(string(b), `"oneshot":true`) {
		t.Errorf("declared = %s, want \"oneshot\":true", b)
	}
	if strings.Contains(string(b), `"oneshot":false`) {
		t.Errorf("declared = %s, want the flag omitted, never false", b)
	}
}

// The shape that made `run` an unreliable marker: s6-overlay v3 images that
// keep a v2 layout write a `run` script on their oneshots too — every
// linuxserver.io baseimage does, its `init-*` directories carry `run` *and*
// `up` beside `type: oneshot`. Publishing those as longruns gave Phase 2 seven
// declared services with no process on a healthy image.
func TestS6OneshotWithRunIsNotALongrun(t *testing.T) {
	scan := svc.S6(ctxFor(t, map[string]string{
		"/etc/s6-overlay/s6-rc.d/init-adduser/type": "oneshot\n",
		"/etc/s6-overlay/s6-rc.d/init-adduser/run":  "#!/bin/sh\n",
		"/etc/s6-overlay/s6-rc.d/init-adduser/up":   "#!/bin/sh\n",
		"/etc/s6-overlay/s6-rc.d/svc-cron/type":     "longrun\n",
		"/etc/s6-overlay/s6-rc.d/svc-cron/run":      "#!/bin/sh\n",
	}))

	in := instance(t, scan, svc.KindS6, "default")
	if got := names(in); got != "init-adduser,svc-cron" {
		t.Fatalf("declared = %q", got)
	}
	if p := program(t, in, "init-adduser"); !p.Oneshot || p.Evidence != "type=oneshot" {
		t.Errorf("init-adduser = %+v, want oneshot with its own evidence", p)
	}
	if p := program(t, in, "svc-cron"); p.Oneshot || p.Evidence != "no down file" {
		t.Errorf("svc-cron = %+v, want a longrun judged by its down file", p)
	}
	if scan.Incomplete {
		t.Error("a longrun and an oneshot are both published: nothing is unread")
	}
}

// ---- dinit ---------------------------------------------------------------

// The boot service directory is what `expected` reads: a link — by name or by
// target — enables, and the boot directory itself is never a service.
func TestDinitBootEnablement(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/dinit.d/foo.service": "exec = /usr/bin/foo\n",
		"/etc/dinit.d/bar.service": "",
	})
	// A boot link named after its service and pointing at it, as dinit's
	// `dinitctl enable` writes it.
	enginetest.Symlink(t, dir, "../foo.service", "/etc/dinit.d/boot/foo.service")

	scan := svc.Dinit(enginetest.Context(t, dir, enginetest.Options{}))
	in := instance(t, scan, svc.KindDinit, "default")
	if got, want := names(in), "bar.service,foo.service"; got != want {
		t.Fatalf("declared = %s, want %s (the boot directory is not a service)", got, want)
	}
	if foo := program(t, in, "foo.service"); !foo.Expected || foo.Evidence != "enabled in boot" {
		t.Errorf("foo = %v/%q, want true/enabled in boot", foo.Expected, foo.Evidence)
	}
	if bar := program(t, in, "bar.service"); bar.Expected || bar.Evidence != "not enabled in boot" {
		t.Errorf("bar = %v/%q, want false/not enabled in boot", bar.Expected, bar.Evidence)
	}
	if o := source(t, scan, "etc/dinit.d/boot"); o != svc.OutcomeRead {
		t.Errorf("boot dir = %q, want read", o)
	}
}

// No boot directory at all is a usable answer: the mechanism is not
// configured, so nothing is enabled that way — an answer, not a gap.
func TestDinitNoBootDirectory(t *testing.T) {
	scan := svc.Dinit(ctxFor(t, map[string]string{
		"/etc/dinit.d/only.service": "",
	}))
	in := instance(t, scan, svc.KindDinit, "default")
	only := program(t, in, "only.service")
	if only.Expected || only.Evidence != "not enabled in boot" {
		t.Errorf("only = %v/%q", only.Expected, only.Evidence)
	}
	if o := source(t, scan, "etc/dinit.d/boot"); o != svc.OutcomeAbsent {
		t.Errorf("boot dir = %q, want absent (consulted)", o)
	}
}

// ---- cron ----------------------------------------------------------------

// The three layouts in one host: /etc/crontab with an explicit user, a cron.d
// file with one, and a user crontab whose file *is* the account. Only
// @reboot lines are declarations; $DB in the arguments changes nothing about
// the argv0 we publish.
func TestCronRebootLines(t *testing.T) {
	scan := svc.Cron(ctxFor(t, map[string]string{
		"/etc/crontab": `SHELL=/bin/sh
# m h dom mon dow user command
17 * * * *	root /usr/bin/whatever
@reboot	root /usr/local/bin/backup --db $DB
`,
		"/etc/cron.d/nightly": "@reboot alice /home/alice/bin/wake\n",
		// Parent directory "crontabs": the line carries no user field and
		// must not be read as malformed.
		"/var/spool/cron/crontabs/bob": "@reboot /home/bob/bin/x\n",
	}))

	in := instance(t, scan, svc.KindCron, "default")
	if in.Outcome != svc.OutcomeRead {
		t.Errorf("outcome = %q, want read", in.Outcome)
	}
	if got, want := names(in), "/home/alice/bin/wake,/home/bob/bin/x,/usr/local/bin/backup"; got != want {
		t.Fatalf("declared = %s, want %s (sorted, @reboot only)", got, want)
	}
	if p := program(t, in, "/usr/local/bin/backup"); p.User == nil || *p.User != "root" {
		t.Errorf("backup user = %v, want root", p.User)
	}
	if p := program(t, in, "/home/alice/bin/wake"); p.User == nil || *p.User != "alice" {
		t.Errorf("wake user = %v, want alice (the cron.d field)", p.User)
	}
	if p := program(t, in, "/home/bob/bin/x"); p.User == nil || *p.User != "bob" {
		t.Errorf("x user = %v, want bob (the file's owner)", p.User)
	}
	if p := program(t, in, "/usr/local/bin/backup"); !p.Expected || p.Evidence != "@reboot" {
		t.Errorf("expected/evidence = %v/%q", p.Expected, p.Evidence)
	}

	// The spool walk records both levels: the directory and crontabs/ below.
	if o := source(t, scan, "var/spool/cron"); o != svc.OutcomeRead {
		t.Errorf("spool = %q", o)
	}
	if o := source(t, scan, "var/spool/cron/crontabs"); o != svc.OutcomeRead {
		t.Errorf("crontabs = %q", o)
	}
}

// A directory reached through a symlink is still a directory. The images that
// move the cron spool do exactly this (/var/spool/cron/crontabs is a link to
// /etc/crontabs), and reading the link as a file opened a directory: EISDIR as
// root, EACCES as a user, both published as a refusal while the @reboot lines
// inside were never parsed. Found on lscr.io/linuxserver/baseimage-alpine:3.20.
func TestCronSymlinkedSpoolIsADirectory(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/crontabs/root": "@reboot /opt/agent/start\n",
	})
	enginetest.Symlink(t, dir, "/etc/crontabs", "/var/spool/cron/crontabs")

	scan := svc.Cron(enginetest.Context(t, dir, enginetest.Options{}))

	in := instance(t, scan, svc.KindCron, "default")
	if in.Outcome != svc.OutcomeRead {
		t.Errorf("outcome = %q, want read: the link resolves to a directory", in.Outcome)
	}
	if got, want := names(in), "/opt/agent/start"; got != want {
		t.Errorf("declared = %s, want %s (the @reboot line inside the linked directory)", got, want)
	}
	if o := source(t, scan, "var/spool/cron/crontabs"); o != svc.OutcomeRead {
		t.Errorf("crontabs = %q, want read", o)
	}
}

// A system file whose @reboot line has no user field contradicts the layout
// this parser certifies: the file is unparsable, never reinterpreted.
func TestCronSystemLineWithoutUserIsUnparsable(t *testing.T) {
	scan := svc.Cron(ctxFor(t, map[string]string{
		"/etc/cron.d/strange": "@reboot /usr/bin/x\n",
	}))
	in := instance(t, scan, svc.KindCron, "default")
	if in.Outcome != svc.OutcomeUnparsable {
		t.Errorf("outcome = %q, want unparsable", in.Outcome)
	}
	if len(in.Declared) != 0 {
		t.Errorf("declared = %v, want empty", in.Declared)
	}
}

// No cron anywhere: no row, absences in sources[] — never skipped, never an
// empty answer presented as a verdict.
func TestCronAbsent(t *testing.T) {
	scan := svc.Cron(ctxFor(t, nil))
	if len(scan.Instances) != 0 {
		t.Fatalf("instances = %v, want none", scan.Instances)
	}
	if o := source(t, scan, "etc/crontab"); o != svc.OutcomeAbsent {
		t.Errorf("crontab = %q, want absent", o)
	}
	if o := source(t, scan, "etc/cron.d"); o != svc.OutcomeAbsent {
		t.Errorf("cron.d = %q, want absent", o)
	}
}

// ---- budgets (our limits, named as ours) ---------------------------------

// withBudget copies the embedded keywords for one test: config.Load returns a
// shared pointer, and mutating it would decide every other test's budgets.
func withBudget(t *testing.T, ctx *engine.Context, mutate func(*config.SupervisorsBudget)) {
	t.Helper()
	cfg := *ctx.Config
	mutate(&cfg.Supervisors.Budget)
	ctx.Config = &cfg
}

// The declared-program budget cuts a sorted list and names the cut as ours.
func TestProgramBudgetCut(t *testing.T) {
	ctx := ctxFor(t, map[string]string{
		"/etc/service/a/run": "",
		"/etc/service/b/run": "",
		"/etc/service/c/run": "",
	})
	withBudget(t, ctx, func(b *config.SupervisorsBudget) { b.MaxPrograms = 2 })

	scan := svc.S6(ctx)
	in := instance(t, scan, svc.KindS6, "default")
	if got := names(in); got != "a,b" {
		t.Errorf("declared = %q, want the first two names (sorted then cut)", got)
	}
	if !hasNote(scan, "our declared-program budget (2") {
		t.Errorf("the cut must be named as our budget, notes = %v", scan.Notes)
	}
	if !scan.Truncated {
		t.Error("a cut list must be flagged: an ok over it is the silently incomplete answer §1.3 forbids")
	}
}

// The config-file budget stops the ladder, names itself, and leaves the paths
// it never read in sources[] as not_attempted — never silently absent.
func TestConfigFileBudgetStopsTheLadder(t *testing.T) {
	ctx := ctxFor(t, map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:one]\ncommand=/bin/one\n",
		"/etc/supervisord.conf":            "[program:two]\ncommand=/bin/two\n",
	})
	withBudget(t, ctx, func(b *config.SupervisorsBudget) { b.MaxConfigFiles = 1 })

	scan := svc.Supervisord(ctx)
	if o := source(t, scan, "etc/supervisord.conf"); o != svc.OutcomeNotAttempted {
		t.Errorf("second config = %q, want not_attempted", o)
	}
	if !hasNote(scan, "our config file budget (1") {
		t.Errorf("the stop must be named as our budget, notes = %v", scan.Notes)
	}
	if !scan.Truncated {
		t.Error("a ladder stopped by our file budget must be flagged, not just noted")
	}
}

// at's own spools sit beside crontabs/ in /var/spool/cron on every Debian host
// that has `at` installed. They are not crontabs: a job file parsed as one is a
// declaration that does not exist, and listing them as consulted sources
// mislabels what the audit read. They are pruned before the walk looks.
func TestCronDoesNotReadAtSpools(t *testing.T) {
	scan := svc.Cron(ctxFor(t, map[string]string{
		"/var/spool/cron/crontabs/bob":   "@reboot /usr/local/bin/bob-job\n",
		"/var/spool/cron/atjobs/0000a1b": "@reboot root /usr/bin/at-job\n",
		"/var/spool/cron/atspool/0a1b2c": "binary-ish",
		"/var/spool/cron/atjobs/.keep":   "",
	}))

	in := instance(t, scan, svc.KindCron, "default")
	if got := names(in); got != "/usr/local/bin/bob-job" {
		t.Fatalf("declared = %q, want only the user crontab's @reboot", got)
	}
	for _, s := range scan.Sources {
		switch s.Path {
		case "var/spool/cron/atjobs", "var/spool/cron/atspool":
			t.Errorf("%s was consulted: at's spools are not crontabs", s.Path)
		}
	}
	// The spool itself is still consulted, and its crontabs/ subdirectory with
	// it: pruning two names must not prune the ladder.
	if o := source(t, scan, "var/spool/cron/crontabs"); o != svc.OutcomeRead {
		t.Errorf("var/spool/cron/crontabs = %q, want read", o)
	}
}

// ---- context without a configuration -------------------------------------

// A context with no keywords.yaml consults nothing and says so: an empty
// answer with a reason, not an empty answer (§1.3).
func TestLaddersWithoutConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*engine.Context) svc.Scan
	}{
		{"supervisord", svc.Supervisord},
		{"s6", svc.S6},
		{"dinit", svc.Dinit},
		{"cron", svc.Cron},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := ctxFor(t, nil)
			ctx.Config = nil
			scan := tc.run(ctx)
			if len(scan.Instances) != 0 || len(scan.Sources) != 0 {
				t.Errorf("instances/sources = %v/%v, want none", scan.Instances, scan.Sources)
			}
			if len(scan.Notes) != 1 || !strings.Contains(scan.Notes[0], "not_attempted") {
				t.Errorf("notes = %v, want one naming not_attempted", scan.Notes)
			}
		})
	}
}

// ---- determinism ---------------------------------------------------------

// Two runs over one fixture produce byte-identical scans: sorting is the
// ladder's job, not the collector's (SPECS.md §1.6).
func TestLaddersAreDeterministic(t *testing.T) {
	tree := map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:app]\ncommand=/bin/app\n",
		"/etc/service/one/run":             "",
		"/etc/service/two/run":             "",
		"/etc/dinit.d/x.service":           "",
		"/etc/crontab":                     "@reboot root /bin/y\n",
	}
	for _, run := range []struct {
		name string
		fn   func(*engine.Context) svc.Scan
	}{
		{"supervisord", svc.Supervisord},
		{"s6", svc.S6},
		{"runit", svc.Runit},
		{"dinit", svc.Dinit},
		{"cron", svc.Cron},
	} {
		t.Run(run.name, func(t *testing.T) {
			a, err := json.Marshal(run.fn(ctxFor(t, tree)))
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(run.fn(ctxFor(t, tree)))
			if err != nil {
				t.Fatal(err)
			}
			if string(a) != string(b) {
				t.Errorf("two runs differ:\n%s\n%s", a, b)
			}
		})
	}
}

func hasNote(scan svc.Scan, needle string) bool {
	for _, n := range scan.Notes {
		if strings.Contains(n, needle) {
			return true
		}
	}
	return false
}
