// Tests for the supervisors collector of SPECS.md §6.19: the declaration half
// comes from internal/svc and is pinned there, so these tests are about the
// join — markers, observed, sessions, and the status rule.
//
// Every case goes through enginetest.Run (or repeats its contract checks when a
// test has to tune the context), which is also what proves the payload is
// valid and JSON-marshalable.
package supervisors

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/svc"
)

func lookup(t *testing.T) engine.Collector {
	t.Helper()
	return enginetest.Lookup(t, "supervisors")
}

// collect runs the collector through enginetest.Run over a fixture tree.
func collect(t *testing.T, tree map[string]string) (data, *engine.Result) {
	t.Helper()
	res := enginetest.Run(t, lookup(t), enginetest.Tree(t, tree), enginetest.Options{})
	return res.Data.(data), res
}

// collectWith runs the collector with a context the test tuned — a budget, an
// offline root — and repeats the contract checks enginetest.Run performs.
func collectWith(t *testing.T, dir string, mutate func(*engine.Context), opts enginetest.Options) (data, *engine.Result) {
	t.Helper()
	ctx := enginetest.Context(t, dir, opts)
	mutate(ctx)
	res := lookup(t).Collect(ctx)
	if res == nil {
		t.Fatal("Collect returned nil")
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("invalid result: %v", err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatalf("result is not JSON-marshalable: %v", err)
	}
	return res.Data.(data), res
}

// rowFor returns the row of one (kind, instance).
func rowFor(t *testing.T, out data, kind, instance string) row {
	t.Helper()
	for _, r := range out.Supervisors {
		if r.Kind == kind && r.Instance == instance {
			return r
		}
	}
	t.Fatalf("no %s/%s in %+v", kind, instance, out.Supervisors)
	return row{}
}

// markerPaths renders a row's markers in published order.
func markerPaths(r row) string {
	var out []string
	for _, m := range r.Markers {
		out = append(out, m.Kind+":"+m.Path)
	}
	return strings.Join(out, ",")
}

// source returns one sources[] row.
func source(t *testing.T, out data, path string) svc.Source {
	t.Helper()
	for _, s := range out.Sources {
		if s.Path == path {
			return s
		}
	}
	t.Fatalf("path %q was never consulted (sources: %+v)", path, out.Sources)
	return svc.Source{}
}

func hasNote(res *engine.Result, want string) bool {
	for _, n := range res.Notes {
		if strings.Contains(n.Message, want) {
			return true
		}
	}
	return false
}

// ---- supervisord ---------------------------------------------------------

// The full stack: declarations from the two config files, presence from the
// pidfile and the socket, and `sessions: null` because supervisord is not a
// session manager.
func TestSupervisordDeclarationAndMarkers(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/etc/supervisor/supervisord.conf": `
[program:app]
command=/usr/local/bin/app --config /etc/app.conf
autostart=true
user=www-data
numprocs=2
`,
		"/etc/supervisor/conf.d/worker.ini": "[program:worker]\ncommand=python3 /srv/worker.py\nautostart=false\n",
		"/run/supervisord.pid":              "1234\n",
		"/run/supervisor.sock":              "",
	})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	r := rowFor(t, out, svc.KindSupervisord, defaultInstance)
	if r.Outcome != string(svc.OutcomeRead) {
		t.Errorf("outcome = %q, want read", r.Outcome)
	}
	if r.Observed != observedUp {
		t.Errorf("observed = %q, want up", r.Observed)
	}
	if r.Sessions != nil {
		t.Errorf("sessions = %d, want null for a non-session manager", *r.Sessions)
	}
	if got, want := markerPaths(r), "pidfile:run/supervisord.pid,socket:run/supervisor.sock"; got != want {
		t.Errorf("markers = %s, want %s (sorted by kind then path)", got, want)
	}
	if got := len(r.Declared); got != 2 {
		t.Fatalf("declared = %d, want 2 (%+v)", got, r.Declared)
	}
	if r.Declared[0].Name != "app" || r.Declared[0].Processes == nil || *r.Declared[0].Processes != 2 {
		t.Errorf("app = %+v, want name app and processes 2", r.Declared[0])
	}
	if len(r.ConfigPaths) != 2 {
		t.Errorf("config_paths = %v, want the main config and the conf.d file", r.ConfigPaths)
	}
	if got := len(r.ConfigPaths); got > 0 && strings.HasPrefix(r.ConfigPaths[0], "/") {
		t.Errorf("config_paths carry an absolute path: %v", r.ConfigPaths)
	}

	// Every configured marker path is a sources[] row, absent ones included:
	// "no marker" is a claim we only make after looking (§6.19).
	if got, want := len(out.Sources), 9; got < want {
		t.Errorf("sources = %d rows, want at least one per configured marker path (%d)", got, want)
	}
	if s := source(t, out, "var/run/supervisord.sock"); s.Source != svc.SourceRuntime || s.Outcome != svc.OutcomeAbsent {
		t.Errorf("var/run/supervisord.sock = %+v, want runtime/absent", s)
	}
}

// Declared and absent: the config answers, no marker does. That row is the
// whole reason the declaration and the observation are published apart.
func TestDeclaredButNotRunning(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/etc/supervisord.conf": "[program:app]\ncommand=/bin/app\n",
	})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	r := rowFor(t, out, svc.KindSupervisord, defaultInstance)
	if r.Observed != observedDown {
		t.Errorf("observed = %q, want down (every configured marker answered absent)", r.Observed)
	}
	if len(r.Markers) != 0 {
		t.Errorf("markers = %+v, want none", r.Markers)
	}
	if len(r.Declared) != 1 {
		t.Errorf("declared = %+v, want the one program", r.Declared)
	}
}

// A manager that runs and whose declaration we cannot read is a row, not an
// omission: that is the finding.
func TestMarkerWithoutDeclaration(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/run/supervisord.pid": "1234\n",
	})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	r := rowFor(t, out, svc.KindSupervisord, defaultInstance)
	if r.Observed != observedUp {
		t.Errorf("observed = %q, want up", r.Observed)
	}
	if r.Outcome != string(svc.OutcomeAbsent) {
		t.Errorf("outcome = %q, want absent (every configured config path answered absent)", r.Outcome)
	}
	if r.ConfigPaths == nil || r.Declared == nil {
		t.Errorf("config_paths/declared = %v/%v, want empty arrays, never null", r.ConfigPaths, r.Declared)
	}
	if len(r.ConfigPaths) != 0 || len(r.Declared) != 0 {
		t.Errorf("config_paths/declared = %v/%v, want empty", r.ConfigPaths, r.Declared)
	}
	if got := markerPaths(r); got != "pidfile:run/supervisord.pid" {
		t.Errorf("markers = %s", got)
	}
}

// Two packagings on one host: the marker set belongs to the kind, so it is
// attributed once and the other row says it does not know.
func TestHostLevelMarkersAreAttributedOnce(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:a]\ncommand=/bin/a\n",
		"/etc/supervisord.conf":            "[program:b]\ncommand=/bin/b\n",
		"/run/supervisord.pid":             "1\n",
	})

	rows := 0
	for _, r := range out.Supervisors {
		if r.Kind == svc.KindSupervisord {
			rows++
		}
	}
	if rows != 2 {
		t.Fatalf("supervisord rows = %d, want 2 (two packagings)", rows)
	}
	owned, unknown := 0, 0
	for _, r := range out.Supervisors {
		if r.Kind != svc.KindSupervisord {
			continue
		}
		switch r.Observed {
		case observedUp:
			owned++
			if len(r.Markers) != 1 {
				t.Errorf("%s/%s carries %d markers, want 1", r.Kind, r.Instance, len(r.Markers))
			}
		case observedUnknown:
			unknown++
			if len(r.Markers) != 0 {
				t.Errorf("%s/%s carries markers it does not own", r.Kind, r.Instance)
			}
		default:
			t.Errorf("%s/%s observed = %q, want up or unknown", r.Kind, r.Instance, r.Observed)
		}
	}
	if owned != 1 || unknown != 1 {
		t.Errorf("up/unknown = %d/%d, want one of each", owned, unknown)
	}
	if !hasNote(res, "share one host-level marker set") {
		t.Errorf("the attribution must be explained, notes = %v", res.Notes)
	}
}

// ---- s6, runit, dinit, cron ---------------------------------------------

// Two managers, one directory: two rows (their `down` semantics differ), one
// sources[] row.
func TestS6AndRunitShareTheServiceDirectory(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/etc/service/ssh/run":    "#!/bin/sh\n",
		"/etc/service/nginx/run":  "#!/bin/sh\n",
		"/etc/service/nginx/down": "",
		"/run/s6/.keep":           "",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}

	s6 := rowFor(t, out, svc.KindS6, defaultInstance)
	runit := rowFor(t, out, svc.KindRunit, defaultInstance)
	if got := len(s6.Declared); got != 2 {
		t.Errorf("s6 declared = %d, want 2", got)
	}
	if got := len(runit.Declared); got != 2 {
		t.Errorf("runit declared = %d, want 2", got)
	}
	if s6.Observed != observedUp {
		t.Errorf("s6 observed = %q, want up (run/s6 exists)", s6.Observed)
	}
	if runit.Observed != observedDown {
		t.Errorf("runit observed = %q, want down (no run/runit, no runsvdir)", runit.Observed)
	}
	rows := 0
	for _, s := range out.Sources {
		if s.Path == "etc/service" {
			rows++
		}
	}
	if rows != 1 {
		t.Errorf("etc/service appears %d times in sources[], want 1 (two ladders, one path)", rows)
	}
}

// dinit's `expected` comes from the boot directory's links, and the payload
// must carry that verdict next to the evidence token.
func TestDinitEnablementReachesThePayload(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/dinit.d/web.service":   "exec = /usr/bin/web\n",
		"/etc/dinit.d/batch.service": "type = scripted\n",
		"/run/dinit/.keep":           "",
	})
	enginetest.Symlink(t, dir, "/etc/dinit.d/web.service", "/etc/dinit.d/boot/web.service")

	out, res := collectWith(t, dir, func(*engine.Context) {}, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	r := rowFor(t, out, svc.KindDinit, defaultInstance)
	if r.Observed != observedUp {
		t.Errorf("observed = %q, want up", r.Observed)
	}
	want := map[string]bool{"web.service": true, "batch.service": false}
	for _, p := range r.Declared {
		if got, ok := want[p.Name]; !ok || got != p.Expected {
			t.Errorf("%s expected = %v (%q), want %v", p.Name, p.Expected, p.Evidence, want[p.Name])
		}
	}
}

// @reboot is the one cron schedule this collector publishes, with the account
// each line runs as.
func TestCronRebootLine(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/etc/crontab":   "SHELL=/bin/sh\n@reboot root /usr/local/sbin/rotate --quiet\n",
		"/run/crond.pid": "77\n",
		"/etc/cron.d/x":  "# nothing\n",
		"/etc/cron.d/y":  "0 3 * * * root /usr/bin/backup\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	r := rowFor(t, out, svc.KindCron, defaultInstance)
	if r.Observed != observedUp {
		t.Errorf("observed = %q, want up", r.Observed)
	}
	if len(r.Declared) != 1 {
		t.Fatalf("declared = %+v, want only the @reboot line", r.Declared)
	}
	p := r.Declared[0]
	if p.CommandExe == nil || *p.CommandExe != "/usr/local/sbin/rotate" || p.Evidence != "@reboot" {
		t.Errorf("declaration = %+v, want argv0 only, evidence @reboot", p)
	}
	if p.User == nil || *p.User != "root" {
		t.Errorf("user = %v, want root", p.User)
	}
}

// ---- tmux and screen -----------------------------------------------------

// Two servers, two rows: the socket name is the instance, and `sessions` stays
// null because counting panes is not counting sessions. A regular file in the
// directory is not a server, and a directory whose name merely starts with
// "tmux-" is somebody else's tool (a live host had one).
func TestTmuxServersAreSeparateRows(t *testing.T) {
	// A short root: a unix socket path is capped at ~104 bytes on macOS and
	// t.TempDir() spends that budget on the test name.
	dir, err := os.MkdirTemp("", "pq-tmux")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	unixSocket(t, dir, "/tmp/tmux-1000/default")
	unixSocket(t, dir, "/tmp/tmux-1000/work")
	writeFixture(t, dir, "/tmp/tmux-1000/notes.txt", "not a session")
	writeFixture(t, dir, "/tmp/tmux-powerline_mlecarme/wan_ip.txt", "not a tmux server")
	unixSocket(t, dir, "/tmp/tmux-abc/default")

	out, res := collectWith(t, dir, func(*engine.Context) {}, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	var rows []row
	for _, r := range out.Supervisors {
		if r.Kind == KindTmux {
			rows = append(rows, r)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("tmux rows = %+v, want 2 (default and work)", rows)
	}
	if rows[0].Instance != "default" || rows[1].Instance != "work" {
		t.Errorf("instances = %s,%s, want default,work (sorted)", rows[0].Instance, rows[1].Instance)
	}
	for _, r := range rows {
		if r.Sessions != nil {
			t.Errorf("%s sessions = %d, want null", r.Instance, *r.Sessions)
		}
		if r.Observed != observedUp || len(r.Markers) != 1 || r.Markers[0].Kind != markerSocket {
			t.Errorf("%s = %+v, want one socket marker and observed up", r.Instance, r)
		}
		if r.ConfigPaths == nil || r.Declared == nil {
			t.Errorf("%s config_paths/declared must be empty arrays, never null", r.Instance)
		}
	}
}

// Two configured spellings of one socket (/var/run is /run on modern hosts)
// produce one marker and two sources[] rows: the rows are consultations, the
// markers are evidence, and evidence is not published twice.
func TestOneSocketTwoSpellings(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/run/supervisor.sock": ""})
	enginetest.Symlink(t, dir, "/run", "/var/run")

	out, res := collectWith(t, dir, func(ctx *engine.Context) {
		cfg := *ctx.Config
		cfg.Supervisors.Markers.Paths = []config.MarkerPath{
			{Supervisor: svc.KindSupervisord, Path: "/run/supervisor.sock", Kind: markerSocket},
			{Supervisor: svc.KindSupervisord, Path: "/var/run/supervisor.sock", Kind: markerSocket},
		}
		ctx.Config = &cfg
	}, enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	r := rowFor(t, out, svc.KindSupervisord, defaultInstance)
	if got := len(r.Markers); got != 1 {
		t.Errorf("markers = %+v, want one socket published once", r.Markers)
	}
	if got := markerPaths(r); got != "socket:run/supervisor.sock" {
		t.Errorf("markers = %s, want the first spelling", got)
	}
	both := 0
	for _, s := range out.Sources {
		if s.Path == "run/supervisor.sock" || s.Path == "var/run/supervisor.sock" {
			both++
			if s.Outcome != svc.OutcomeRead {
				t.Errorf("%s = %q, want read", s.Path, s.Outcome)
			}
		}
	}
	if both != 2 {
		t.Errorf("sources rows for the two spellings = %d, want 2", both)
	}
}

// The entry cap bounds sessions, not neighbours: a /tmp with more files than
// the budget must still find the tmux server that sorts after them. Capping the
// raw listing first hid a real server behind 256 temporary files, and the note
// would have blamed a budget for a gap the filter could avoid.
func TestBusyTmpStillFindsTheServer(t *testing.T) {
	dir, err := os.MkdirTemp("", "pq-busy")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	for i := 0; i < 300; i++ {
		writeFixture(t, dir, fmt.Sprintf("/tmp/aaa-%03d", i), "")
	}
	unixSocket(t, dir, "/tmp/tmux-1000/default")

	out, res := collectWith(t, dir, func(*engine.Context) {}, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	r := rowFor(t, out, KindTmux, "default")
	if got := markerPaths(r); got != "socket:tmp/tmux-1000/default" {
		t.Errorf("markers = %s, want the one real server", got)
	}
}

// unixSocket creates a real unix socket: a mocked one would prove nothing,
// because the shape is the check.
func unixSocket(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatalf("listen %s: %v", p, err)
	}
	t.Cleanup(func() { _ = l.Close() })
}

// writeFixture writes one file inside a fixture root.
func writeFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

// Screen is the opposite case: one file per session, so the count is a count of
// files we read, and the tty is the detail.
func TestScreenSessionCount(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/run/screen/S-alice/1234.pts-0.host": "",
		"/run/screen/S-alice/5678.pts-1.host": "",
		"/run/screen/S-alice/notes.txt":       "not a session",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes = %v", res.Status, res.Error, res.Notes)
	}
	r := rowFor(t, out, KindScreen, "alice")
	if r.Sessions == nil || *r.Sessions != 2 {
		t.Fatalf("sessions = %v, want 2", r.Sessions)
	}
	if got, want := markerPaths(r), "session:run/screen/S-alice/1234.pts-0.host,session:run/screen/S-alice/5678.pts-1.host"; got != want {
		t.Errorf("markers = %s, want %s", got, want)
	}
	if r.Markers[0].Detail == nil || *r.Markers[0].Detail != "pts-0" {
		t.Errorf("detail = %v, want the tty pts-0", r.Markers[0].Detail)
	}
	if r.Observed != observedUp {
		t.Errorf("observed = %q, want up", r.Observed)
	}
}

// A refused per-user directory still names a supervisor: the count is unknown,
// the manager is not, and the status says which half failed (§6.19, and
// permission_denied is the code for exactly this).
func TestScreenRefusedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory: the refusal fixture needs an unprivileged uid")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/run/screen/S-alice/1234.pts-0.host": "",
		"/run/screen/S-bob/9999.pts-4.host":   "",
	})
	locked := filepath.Join(dir, "run/screen/S-bob")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	out, res := collectWith(t, dir, func(*engine.Context) {}, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s (%v), want partial/permission_denied", res.Status, res.Error)
	}
	alice := rowFor(t, out, KindScreen, "alice")
	if alice.Sessions == nil || *alice.Sessions != 1 {
		t.Errorf("alice sessions = %v, want 1", alice.Sessions)
	}
	bob := rowFor(t, out, KindScreen, "bob")
	if bob.Sessions != nil {
		t.Errorf("bob sessions = %d, want null (we could not count)", *bob.Sessions)
	}
	if bob.Observed != observedUp {
		t.Errorf("bob observed = %q, want up (the S-bob entry is the marker)", bob.Observed)
	}
	if s := source(t, out, "run/screen/S-bob"); s.Outcome != svc.OutcomeDenied {
		t.Errorf("run/screen/S-bob = %q, want denied", s.Outcome)
	}
	if s := source(t, out, "run/screen/S-bob"); s.Detail == nil || !strings.Contains(*s.Detail, "mode 0000") {
		t.Errorf("detail = %v, want the mode named as our reason", s.Detail)
	}
	if !containsDetail(res, "run/screen/S-bob") {
		t.Errorf("the status message must name the refused path: %v", res.Error)
	}
}

// ---- status rule ---------------------------------------------------------

// The non-root case that drove the code: `/var/spool/cron/crontabs` is 1730
// root:crontab on every Debian host, so an unprivileged audit is refused it.
// That is a permission fact — "I may not look" — not a declaration that failed
// to parse, and Phase 2 must be able to tell the two apart.
func TestDeniedDeclarationIsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists the spool: the refusal fixture needs an unprivileged uid")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/crontab":                 "SHELL=/bin/sh\n",
		"/var/spool/cron/crontabs/bob": "@reboot /usr/local/bin/job\n",
	})
	locked := filepath.Join(dir, "var/spool/cron/crontabs")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	out, res := collectWith(t, dir, func(*engine.Context) {}, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s (%v), want partial/permission_denied", res.Status, res.Error)
	}
	cron := rowFor(t, out, svc.KindCron, defaultInstance)
	if cron.Outcome != string(svc.OutcomeDenied) {
		t.Errorf("outcome = %q, want denied", cron.Outcome)
	}
	if s := source(t, out, "var/spool/cron/crontabs"); s.Source != svc.SourceConfig || s.Outcome != svc.OutcomeDenied {
		t.Errorf("var/spool/cron/crontabs = %+v, want config/denied", s)
	}
	if !containsDetail(res, "var/spool/cron/crontabs") {
		t.Errorf("the status message must name the refused declaration: %v", res.Error)
	}
}

// A declaration that parses badly is the other failure: same status level,
// different code, because the audit could look and what it found made no sense.
func TestUnparsableCommandIsIncompleteData(t *testing.T) {
	out, res := collect(t, map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:app]\ncommand=${HOME}/bin/app\n",
	})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s (%v), want partial/incomplete_data", res.Status, res.Error)
	}
	r := rowFor(t, out, svc.KindSupervisord, defaultInstance)
	if r.Outcome != string(svc.OutcomeUnparsable) {
		t.Errorf("outcome = %q, want unparsable", r.Outcome)
	}
	if !hasNote(res, "kind supervisord") && !containsDetail(res, "supervisord/default") {
		t.Errorf("the reason must be reachable: notes = %v, error = %v", res.Notes, res.Error)
	}
}

// A list cut by our own budget is a lower bound, and the status says so: an ok
// over it would be the silently incomplete answer §1.3 forbids.
func TestProgramBudgetIsBudgetExceeded(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/service/a/run": "",
		"/etc/service/b/run": "",
		"/etc/service/c/run": "",
	})
	out, res := collectWith(t, dir, func(ctx *engine.Context) {
		cfg := *ctx.Config
		cfg.Supervisors.Budget.MaxPrograms = 2
		ctx.Config = &cfg
	}, enginetest.Options{})

	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeBudget {
		t.Fatalf("status = %s (%v), want partial/budget_exceeded", res.Status, res.Error)
	}
	s6 := rowFor(t, out, svc.KindS6, defaultInstance)
	if got := len(s6.Declared); got != 2 {
		t.Errorf("declared = %d, want 2 (sorted, then cut)", got)
	}
	if !hasNote(res, "declared-program budget") {
		t.Errorf("the cut must be named as ours, notes = %v", res.Notes)
	}
}

// --root answers the declaration half and says nothing about the runtime half:
// `observed` is unknown, no runtime row is published, and the status stays ok.
func TestOfflineModeLeavesObservedUnknown(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/supervisord.conf":  "[program:app]\ncommand=/bin/app\n",
		"/run/supervisord.pid":   "1\n",
		"/tmp/tmux-1000/default": "",
	})
	out, res := collectWith(t, dir, func(*engine.Context) {}, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a config answer is this collector's even offline", res.Status, res.Error)
	}
	r := rowFor(t, out, svc.KindSupervisord, defaultInstance)
	if r.Observed != observedUnknown {
		t.Errorf("observed = %q, want unknown", r.Observed)
	}
	for _, s := range out.Sources {
		if s.Source == svc.SourceRuntime {
			t.Errorf("offline published a runtime source row: %+v", s)
		}
	}
	for _, r := range out.Supervisors {
		if r.Kind == KindTmux || r.Kind == KindScreen {
			t.Errorf("offline published a %s row: no marker may be trusted there", r.Kind)
		}
	}
	if !hasNote(res, "--root") {
		t.Errorf("the runtime half must be named as not consulted, notes = %v", res.Notes)
	}
}

// An empty root answers ok with two empty arrays: "nothing here" is not the
// same failure as "I could not look".
func TestEmptyRootIsAnAnswer(t *testing.T) {
	out, res := collect(t, map[string]string{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if out.Supervisors == nil || out.Sources == nil {
		t.Fatalf("payload = %+v, want empty arrays, never null", out)
	}
	if len(out.Supervisors) != 0 {
		t.Errorf("supervisors = %+v, want none", out.Supervisors)
	}
}

// ---- vocabularies and determinism ---------------------------------------

// The two closed lists live in internal/config (which cannot import svc) and in
// svc as constants, and tmux/screen deliberately have no path marker. This test
// is the seam: drift fails a build instead of an audit.
func TestMarkerVocabularyMatchesTheConfig(t *testing.T) {
	ours := []string{markerPidfile, markerRundir, markerSession, markerSocket}
	sort.Strings(ours)
	if got, want := strings.Join(config.MarkerKinds(), ","), strings.Join(ours, ","); got != want {
		t.Errorf("config marker kinds = %s, collector = %s", got, want)
	}

	kinds := []string{svc.KindSupervisord, svc.KindS6, svc.KindRunit, svc.KindDinit, svc.KindCron}
	sort.Strings(kinds)
	if got, want := strings.Join(config.MarkerSupervisors(), ","), strings.Join(kinds, ","); got != want {
		t.Errorf("config marker supervisors = %s, svc = %s", got, want)
	}
	for _, k := range config.MarkerSupervisors() {
		if k == KindTmux || k == KindScreen {
			t.Errorf("%s has no path marker: it declares nothing and is enumerated, not stat-ed", k)
		}
	}
}

// Same host, same bytes: two runs over one fixture produce identical payloads.
func TestResultIsDeterministic(t *testing.T) {
	tree := map[string]string{
		"/etc/supervisor/supervisord.conf": "[program:b]\ncommand=/bin/b\n[program:a]\ncommand=/bin/a\n",
		"/etc/service/x/run":               "",
		"/run/supervisord.pid":             "1\n",
		"/tmp/tmux-1000/default":           "",
		"/run/screen/S-alice/12.pts-0.h":   "",
	}
	first, _ := collect(t, tree)
	second, _ := collect(t, tree)
	if got, want := enginetest.JSON(t, second), enginetest.JSON(t, first); got != want {
		t.Fatalf("two runs differ:\n%s\n---\n%s", want, got)
	}
}

// containsDetail reports whether the structured error carries want in its detail
// or message: the status message names the offending rows, and a consumer reads
// the code, so both paths must stay reachable.
func containsDetail(res *engine.Result, want string) bool {
	if res.Error == nil {
		return false
	}
	return strings.Contains(res.Error.Message, want)
}
