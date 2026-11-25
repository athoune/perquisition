package sudo

import (
	"strconv"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/execx"
)

// stubExec replaces the `sudo -n -l` seam and restores it at test end. The
// real one would execute the host's sudo, which no unit test may do.
func stubExec(t *testing.T, fn func(ctx *engine.Context) (*execx.Result, error)) {
	t.Helper()
	orig := execSudoList
	execSudoList = fn
	t.Cleanup(func() { execSudoList = orig })
}

// hits renders the verdicts as "file:line subject tag command" lines, so an
// assertion reads like the sudoers source it came from. Whitespace is
// collapsed: the want-blocks below are laid out as tables.
func hits(out data) []string {
	var got []string
	for _, h := range out.Hits {
		line := h.File + ":" + strconv.Itoa(h.Line) + " " +
			h.Subject + " " + h.Tag + " " + h.Command
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	return got
}

// norm collapses whitespace in each line, so want-blocks can be padded as
// tables without the comparison caring.
func norm(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.Join(strings.Fields(l), " ")
	}
	return out
}

// The §6.11 root path: every NOPASSWD:ALL subject, every !authenticate
// Defaults, includes followed, sudoers.d backup files ignored the way sudo
// ignores them, and a rule that requires a password reported as no hit.
func TestParsesPasswordlessGrantsFromSudoers(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": `# managed by hand
Defaults env_reset
Defaults !authenticate
Defaults:alice !authenticate
Defaults:!authenticate
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) NOPASSWD: ALL
alice, bob ALL=(ALL) \
    NOPASSWD: ALL, /bin/ls
carol ALL=(ALL) NOPASSWD: /bin/ls, ALL
dave ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL
eve ALL=(ALL) PASSWD: ALL
frank ALL=(ALL) NOEXEC: NOPASSWD: ALL
@include /etc/sudoers-extra
@includedir /etc/sudoers.d
`,
		"/etc/sudoers-extra": "# extra\nzee ALL=(ALL) NOPASSWD: ALL\n",
		"/etc/sudoers.d/10-extra": `yan ALL=(ALL) NOPASSWD: ALL
# NOPASSWD: ALL in a comment is not a grant
`,
		// sudo ignores includedir entries with a "." or a "~": parsing them
		// would invent grants and unparsed-line noise from backup files.
		"/etc/sudoers.d/README.txt": "garbage without an equals sign\n",
		"/etc/sudoers.d/20-old~":    "also garbage\n",
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := res.Data.(data)
	if out.Source != "sudoers" {
		t.Errorf("source = %q", out.Source)
	}
	wantFiles := []string{
		"/etc/sudoers",
		"/etc/sudoers-extra",
		"/etc/sudoers.d/10-extra",
	}
	if strings.Join(out.Files, ",") != strings.Join(wantFiles, ",") {
		t.Errorf("files = %v, want %v", out.Files, wantFiles)
	}

	want := []string{
		"/etc/sudoers:3  Defaults !authenticate", // global: no subject
		"/etc/sudoers:4  alice Defaults !authenticate",
		"/etc/sudoers:5  Defaults !authenticate", // ':' form, keyword is not a subject
		"/etc/sudoers:7  %sudo        NOPASSWD  ALL",
		"/etc/sudoers:8  alice        NOPASSWD  ALL", // continuation line: line = rule start
		"/etc/sudoers:8  bob          NOPASSWD  ALL",
		"/etc/sudoers:10 carol        NOPASSWD  ALL", // sticky tag over ", ALL"
		"/etc/sudoers:13 frank        NOPASSWD  ALL", // NOEXEC does not clear it
		"/etc/sudoers-extra:2  zee   NOPASSWD  ALL",
		"/etc/sudoers.d/10-extra:1 yan NOPASSWD  ALL",
	}
	got := hits(out)
	if strings.Join(got, "\n") != strings.Join(norm(want), "\n") {
		t.Errorf("hits =\n%s\nwant\n%s",
			strings.Join(got, "\n"), strings.Join(norm(want), "\n"))
	}
	if len(out.UnresolvedAliases) != 0 {
		t.Errorf("unresolved_aliases = %v, want none", out.UnresolvedAliases)
	}
}

// A readable sudoers with no passwordless full grant is a complete answer:
// absence of evidence, but evidence of absence — because we did read it.
func TestNoGrantsIsOkWithEmptyHits(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
	})
	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Hits) != 0 {
		t.Errorf("hits = %v, want none", out.Hits)
	}
	if out.Hits == nil {
		t.Error("hits must marshal as [], not null")
	}
	if len(out.UnresolvedAliases) != 0 {
		t.Errorf("unresolved_aliases = %v, want []", out.UnresolvedAliases)
	}
}

// SPECS.md §13 finding 6: an alias behind NOPASSWD is either expanded into
// certified hits or published for local review — never silently dropped.
func TestAliasesExpandOrArePublished(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": `User_Alias ADMINS = alice, bob
Cmnd_Alias ROOTISH = ALL
Cmnd_Alias DEV = /bin/su, /usr/bin/vim
Cmnd_Alias LOOPA = LOOPB
Cmnd_Alias LOOPB = LOOPA
ADMINS ALL=(ALL) NOPASSWD: ROOTISH
carol ALL=(ALL) NOPASSWD: DEV
dave ALL=(ALL) NOPASSWD: GHOST
erin ALL=(ALL) NOPASSWD: LOOPA
`,
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s/%v, want partial/incomplete", res.Status, res.Error)
	}

	out := res.Data.(data)
	want := []string{
		"/etc/sudoers:6 alice NOPASSWD ALL", // ADMINS expanded
		"/etc/sudoers:6 bob   NOPASSWD ALL",
	}
	got := hits(out)
	if strings.Join(got, "\n") != strings.Join(norm(want), "\n") {
		t.Errorf("hits =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// DEV expands but is not ALL: review it. GHOST and the cycle cannot be
	// expanded at all: review plus an explicit note.
	wantAliases := []string{"DEV", "GHOST", "LOOPA"}
	if strings.Join(out.UnresolvedAliases, ",") != strings.Join(wantAliases, ",") {
		t.Errorf("unresolved_aliases = %v, want %v", out.UnresolvedAliases, wantAliases)
	}
	if !hasNote(res, "not expanded: GHOST, LOOPA") {
		t.Errorf("missing failed-expansion note: %v", res.Notes)
	}
}

// An unparsed line could hide exactly the fact this collector exists for, so
// it degrades the status instead of being skipped in silence.
func TestUnparsedLineDegradesToPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": "this is not sudoers at all\nroot ALL=(ALL:ALL) ALL\n",
	})
	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	if !hasNote(res, "first unparsed line: /etc/sudoers:1") {
		t.Errorf("missing unparsed-location note: %v", res.Notes)
	}
}

// A sudoers nobody may read: the §7 matrix sends us to `sudo -n -l`, and a
// refusal is the spec's skip, not an error.
func TestUnreadableSudoersRefusalIsSkipped(t *testing.T) {
	dir := enginetest.Tree(t, nil)
	// A symlink loop makes Stat fail for every euid, unlike chmod 0000 which
	// root would still read: the test must not depend on who runs it.
	enginetest.Symlink(t, dir, "/etc/sudoers", "/etc/sudoers")

	stubExec(t, func(*engine.Context) (*execx.Result, error) {
		return &execx.Result{
			ExitCode: 1,
			Stderr:   []byte("sudo: a password is required\n"),
		}, nil
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%v, want skipped/permission_denied", res.Status, res.Error)
	}
	if res.Error.Message != "requires root to read /etc/sudoers" {
		t.Errorf("message = %q", res.Error.Message)
	}
	if !hasNote(res, "a password is required") {
		t.Errorf("missing stderr note: %v", res.Notes)
	}
}

// The §7 fallback succeeds: partial by construction, because the output
// covers the invoking user only.
func TestFallbackParsesSudoListOutput(t *testing.T) {
	dir := enginetest.Tree(t, nil)
	enginetest.Symlink(t, dir, "/etc/sudoers", "/etc/sudoers")

	stubExec(t, func(*engine.Context) (*execx.Result, error) {
		return &execx.Result{Stdout: []byte(
			"Matching Defaults entries for alice on host:\n" +
				"    env_reset, !authenticate\n" +
				"\n" +
				"User alice may run the following commands on host:\n" +
				"    (ALL : ALL) NOPASSWD: ALL\n" +
				"    (root) /bin/systemctl restart nginx\n")}, nil
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s/%v, want partial/incomplete", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Source != "sudo -n -l" {
		t.Errorf("source = %q", out.Source)
	}
	want := []string{
		"sudo -n -l:2 alice        Defaults !authenticate",
		"sudo -n -l:5 alice        NOPASSWD  ALL",
	}
	got := hits(out)
	if strings.Join(got, "\n") != strings.Join(norm(want), "\n") {
		t.Errorf("hits =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Offline mode never executes anything, even when sudoers is unreadable
// (SPECS.md §4): the skip reason stays the permission one, with a note.
func TestFallbackIsNotAttemptedOffline(t *testing.T) {
	dir := enginetest.Tree(t, nil)
	enginetest.Symlink(t, dir, "/etc/sudoers", "/etc/sudoers")

	stubExec(t, func(*engine.Context) (*execx.Result, error) {
		t.Fatal("exec must not run in offline mode")
		return nil, nil
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%v, want skipped/permission_denied", res.Status, res.Error)
	}
	if !hasNote(res, "offline mode") {
		t.Errorf("missing offline note: %v", res.Notes)
	}
}

// sudo absent from the audited host: the skip stays, the note says why the
// fallback itself was impossible.
func TestFallbackWithoutSudoBinary(t *testing.T) {
	dir := enginetest.Tree(t, nil)
	enginetest.Symlink(t, dir, "/etc/sudoers", "/etc/sudoers")

	stubExec(t, func(*engine.Context) (*execx.Result, error) {
		return nil, &execx.NotFoundError{Name: "sudo"}
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%v, want skipped/permission_denied", res.Status, res.Error)
	}
	if !hasNote(res, "sudo is not installed") {
		t.Errorf("missing not-installed note: %v", res.Notes)
	}
}

// An oversized sudoers is refused whole: half a policy file could invent
// grants the host never granted.
func TestTruncatedSudoersIsBudgetPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": strings.Repeat("x", maxFileBytes+1),
	})
	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("status = %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if !hasNote(res, "exceeds read cap") {
		t.Errorf("missing truncation note: %v", res.Notes)
	}
}

func TestNoSudoersFileIsSkipped(t *testing.T) {
	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("status = %s/%v, want skipped/not_found", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "/etc/sudoers") {
		t.Errorf("message should name the paths it checked: %q", res.Error.Message)
	}
}

// The host list must never leak into the subjects: `alice host1, host2` is
// one user, and `alice, bob host1` is two.
func TestHostListsDoNotLeakIntoSubjects(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": `alice host1, host2=(ALL) NOPASSWD: ALL
alice, bob host1=(ALL) NOPASSWD: ALL
`,
	})
	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	want := []string{
		"/etc/sudoers:1 alice NOPASSWD ALL",
		"/etc/sudoers:2 alice NOPASSWD ALL",
		"/etc/sudoers:2 bob   NOPASSWD ALL",
	}
	got := hits(out)
	if strings.Join(got, "\n") != strings.Join(norm(want), "\n") {
		t.Errorf("hits =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The coverage matrix of §7 is generated from Meta, so pin it: privileged,
// config-level (works offline), not a stub.
func TestMetaDeclaresPrivilegedConfigCollector(t *testing.T) {
	c := enginetest.Lookup(t, "sudo")
	meta := c.Meta()
	if !meta.Privileged {
		t.Error("sudoers is 0440: sudo must be Privileged")
	}
	if meta.RuntimeOnly {
		t.Error("sudoers is a config file: sudo must run offline")
	}
	if meta.Stub {
		t.Error("collector is implemented; Meta.Stub must be gone")
	}
	if meta.Summary == "" {
		t.Error("Meta.Summary is required for --list-collectors")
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

// §6.11 asks for NOPASSWD:ALL, but `NOPASSWD: /bin/bash` is a root shell
// without a password: publishing it as a fact keeps an `ok` answer honest
// without turning every host with one specific NOPASSWD rule into `partial`.
// Negations are exclusions, not grants, and aliases stay in
// unresolved_aliases where the local phase can judge them.
func TestSpecificNopasswdCommandsArePublished(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": `alice ALL=(ALL) NOPASSWD: /bin/bash
%wheel ALL=(ALL) NOPASSWD: /bin/su, /usr/bin/vim
bob ALL=(ALL) NOPASSWD: ALL
dave ALL=(ALL) NOPASSWD: !/bin/su, /usr/bin/systemctl restart nginx
`,
	})

	c := enginetest.Lookup(t, "sudo")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("a specific NOPASSWD grant is a fact, not a degradation: %s (%v)",
			res.Status, res.Error)
	}

	out := res.Data.(data)
	// The full grant is still the only thing in hits.
	if got, want := hits(out), norm([]string{"/etc/sudoers:3 bob NOPASSWD ALL"}); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("hits =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	var got []string
	for _, g := range out.Grants {
		got = append(got, g.File+":"+strconv.Itoa(g.Line)+" "+g.Subject+" "+g.Command)
	}
	want := []string{
		"/etc/sudoers:1 alice /bin/bash",
		"/etc/sudoers:2 %wheel /bin/su",
		"/etc/sudoers:2 %wheel /usr/bin/vim",
		"/etc/sudoers:4 dave /usr/bin/systemctl restart nginx",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("nopasswd_commands =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, g := range out.Grants {
		if g.Command == "!/bin/su" || strings.HasPrefix(g.Command, "!") {
			t.Errorf("negation published as a grant: %+v", g)
		}
	}
	if len(out.UnresolvedAliases) != 0 {
		t.Errorf("unresolved_aliases = %v, want none", out.UnresolvedAliases)
	}

	// The field must be an empty array, never null, and named as documented.
	if raw := enginetest.JSON(t, out); !strings.Contains(raw, `"nopasswd_commands":`) {
		t.Errorf("payload does not carry nopasswd_commands: %s", raw)
	}
	empty := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
	})
	res = enginetest.Run(t, c, empty, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s", res.Status)
	}
	if raw := enginetest.JSON(t, res.Data.(data)); !strings.Contains(raw, `"nopasswd_commands": []`) {
		t.Errorf("an empty grant list must marshal as [], got %s", raw)
	}
}

// The alias path must not double-report: an alias behind NOPASSWD is published
// as unresolved (root-equivalence is a local judgment), never expanded into
// nopasswd_commands as if the probe had certified the commands.
func TestAliasesAreNotExpandedIntoGrants(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/sudoers": `Cmnd_Alias SHELLS = /bin/su, /bin/bash
carol ALL=(ALL) NOPASSWD: SHELLS
`,
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "sudo"), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Hits) != 0 {
		t.Errorf("hits = %v, an alias is not a certified ALL grant", out.Hits)
	}
	if len(out.Grants) != 0 {
		t.Errorf("nopasswd_commands = %v, the alias must stay unresolved", out.Grants)
	}
	if len(out.UnresolvedAliases) != 1 || out.UnresolvedAliases[0] != "SHELLS" {
		t.Errorf("unresolved_aliases = %v, want [SHELLS]", out.UnresolvedAliases)
	}
}
