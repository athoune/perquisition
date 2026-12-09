package pam

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func lookup(t *testing.T) engine.Collector {
	t.Helper()
	return enginetest.Lookup(t, "pam")
}

// TestOutcomeOf pins the mapping of a read error onto sources[].outcome. The
// table is the shared contract of internal/outcomes: a local change that
// reintroduces a divergent copy fails here first.
func TestOutcomeOf(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"read", nil, outcomeRead},
		{"absent", fs.ErrNotExist, outcomeAbsent},
		{"not a directory is absent, not a host failure", syscall.ENOTDIR, outcomeAbsent},
		{"denied", fs.ErrPermission, outcomeDenied},
		{"failed", errors.New("input/output error"), outcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := outcomeOf(tc.err); got != tc.want {
				t.Fatalf("outcomeOf(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// A Debian stack: the two-token @include, a bracketed control, a bracketed
// argument with spaces in it, a `-`-prefixed type, a continued rule and a
// trailing comment — every shape the grammar of pam.conf(5) has and a
// strings.Fields parser loses.
const sshdFixture = `#%PAM-1.0
auth       required     pam_env.so
auth       [success=1 default=ignore] pam_unix.so nullok try_first_pass
auth       requisite    pam_deny.so
auth       required     pam_permit.so
auth       optional     pam_echo.so [query=select user_name from internet_service where service='web_proxy']
@include common-auth
session    optional     pam_systemd.so
-session   optional     pam_motd.so motd=/run/motd.dynamic  # after the fact
session    required     pam_limits.so \
                          extra=continued
`

const commonAuthFixture = `auth [success=3 default=ignore] pam_faillock.so preauth silent audit deny=3
auth [success=1 default=ignore] pam_unix.so nullok
`

func row(t *testing.T, out data, service, tier string) fileRow {
	t.Helper()
	for _, f := range out.Files {
		if f.Service == service && f.Tier == tier {
			return f
		}
	}
	t.Fatalf("no (%s, %s) row in files[]: %+v", service, tier, out.Files)
	return fileRow{}
}

// The §6.23 root path: both include arities, tokens published verbatim, and the
// stack kept in file order.
func TestDebianStackPublishesTheTwoIncludeArities(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/sshd":        sshdFixture,
		"/etc/pam.d/common-auth": commonAuthFixture,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok; notes: %v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)

	if len(out.Dirs) != 3 {
		t.Fatalf("dirs = %d rows, want the three rungs of the ladder", len(out.Dirs))
	}
	if out.Dirs[0].Path != "etc/pam.d" || out.Dirs[0].Outcome != outcomeRead || out.Dirs[0].Files != 2 {
		t.Errorf("dirs[0] = %+v, want etc/pam.d read with 2 files", out.Dirs[0])
	}
	if out.Dirs[1].Outcome != outcomeAbsent || out.Dirs[2].Outcome != outcomeAbsent {
		t.Errorf("vendor directories must be absent here: %+v", out.Dirs)
	}
	if out.Legacy.Outcome != outcomeAbsent || out.Legacy.Ignored {
		t.Errorf("legacy = %+v, want absent and not ignored", out.Legacy)
	}

	// files[] is sorted by (service, tier).
	if got := []string{out.Files[0].Service, out.Files[1].Service}; strings.Join(got, ",") != "common-auth,sshd" {
		t.Errorf("files order = %v, want common-auth,sshd", got)
	}

	sshd := row(t, out, "sshd", "etc")
	if len(sshd.Entries) != 9 {
		t.Fatalf("sshd has %d entries, want 9 (the comment and the continuation are not entries)", len(sshd.Entries))
	}

	env := sshd.Entries[0]
	if env.Line != 2 || env.Type == nil || *env.Type != "auth" || env.Control != "required" ||
		env.Module != "pam_env.so" || len(env.Args) != 0 || env.ControlFlags != nil {
		t.Errorf("entries[0] = %+v, want line 2 auth/required/pam_env.so with no args and no flags", env)
	}

	unix := sshd.Entries[1]
	if unix.ControlFlags["success"] != "1" || unix.ControlFlags["default"] != "ignore" {
		t.Errorf("bracketed control = %v, want success=1 default=ignore", unix.ControlFlags)
	}
	if strings.Join(unix.Args, " ") != "nullok try_first_pass" {
		t.Errorf("args = %v, want the two tokens the line carries", unix.Args)
	}

	echo := sshd.Entries[4]
	if len(echo.Args) != 1 || echo.Args[0] != "[query=select user_name from internet_service where service='web_proxy']" {
		t.Errorf("bracketed argument = %v, want one token with its spaces intact", echo.Args)
	}

	inc := sshd.Entries[5]
	if inc.Type != nil || inc.Control != "@include" || inc.Module != "common-auth" {
		t.Errorf("entries[5] = %+v, want a typeless @include of common-auth", inc)
	}
	if inc.IncludeOutcome != outcomeRead {
		t.Errorf("include_outcome = %q, want read (common-auth is a published row)", inc.IncludeOutcome)
	}

	if motd := sshd.Entries[7]; motd.Type == nil || *motd.Type != "-session" {
		t.Errorf("type = %v, want -session published verbatim", motd.Type)
	}
	if strings.Join(sshd.Entries[7].Args, " ") != "motd=/run/motd.dynamic" {
		t.Errorf("trailing comment leaked into args: %v", sshd.Entries[7].Args)
	}

	cont := sshd.Entries[8]
	if cont.Line != 10 || strings.Join(cont.Args, " ") != "extra=continued" {
		t.Errorf("continued rule = %+v, want line 10 with extra=continued", cont)
	}
}

// Upstream's four-token include takes the included file's lines of that type,
// and is published as an edge with the target's outcome.
func TestUpstreamIncludeStarForm(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/system-auth":   "auth required pam_unix.so sha512 shadow nullok\n",
		"/etc/pam.d/password-auth": "auth include system-auth\naccount include system-auth\npassword include system-auth\nsession include system-auth\n",
		"/etc/pam.d/other":         "auth required pam_deny.so\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	pa := row(t, res.Data.(data), "password-auth", "etc")
	if len(pa.Entries) != 4 {
		t.Fatalf("password-auth has %d entries, want 4", len(pa.Entries))
	}
	for _, e := range pa.Entries {
		if e.Control != "include" || e.Module != "system-auth" {
			t.Errorf("entry = %+v, want include system-auth", e)
		}
		if e.IncludeOutcome != outcomeRead {
			t.Errorf("%s include_outcome = %q, want read", *e.Type, e.IncludeOutcome)
		}
	}
	if *pa.Entries[0].Type != "auth" || *pa.Entries[3].Type != "session" {
		t.Error("the four management groups must keep their types")
	}
}

// The three directories are published with the order that decides which file a
// service actually loads: etc, then lib, then share.
func TestVendorDirectoriesShadowByOrder(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/sshd":           "auth required pam_unix.so\n",
		"/usr/lib/pam.d/sshd":       "auth required pam_systemd_home.so\n",
		"/usr/share/pam/pam.d/sshd": "auth required pam_deny.so\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Files) != 3 {
		t.Fatalf("files = %d rows, want one per directory", len(out.Files))
	}
	for i, want := range []string{"etc", "lib", "share"} {
		if out.Files[i].Tier != want {
			t.Errorf("files[%d].Tier = %q, want %q — the tier order is the precedence", i, out.Files[i].Tier, want)
		}
		if out.Files[i].Outcome != outcomeRead {
			t.Errorf("files[%d] outcome = %q, want read", i, out.Files[i].Outcome)
		}
	}
}

// A pam.conf nobody reads is the finding, not a reason to omit the file.
func TestLegacyPamConf(t *testing.T) {
	withPAMD := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/other": "auth required pam_deny.so\n",
		"/etc/pam.conf":    "login auth required pam_unix.so\n",
	})
	res := enginetest.Run(t, lookup(t), withPAMD, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	lg := res.Data.(data).Legacy
	if lg.Outcome != outcomeRead || !lg.Ignored {
		t.Errorf("legacy = %+v, want read and ignored (etc/pam.d exists)", lg)
	}
	if len(lg.Entries) != 1 || lg.Entries[0].Service != "login" || *lg.Entries[0].Type != "auth" ||
		lg.Entries[0].Module != "pam_unix.so" {
		t.Errorf("legacy entries = %+v, want the login rule with its service field", lg.Entries)
	}

	alone := enginetest.Tree(t, map[string]string{
		"/etc/pam.conf": "login auth required pam_unix.so\n",
	})
	res = enginetest.Run(t, lookup(t), alone, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("pam.conf alone: status = %s (%v), want ok", res.Status, res.Error)
	}
	lg = res.Data.(data).Legacy
	if lg.Ignored {
		t.Error("without /etc/pam.d the file is what PAM reads: ignored must be false")
	}
}

// An edge whose target is not on disk is the failure mode that locks a service
// out, so it is published rather than left blank.
func TestMissingIncludeTargetIsPublishedAbsent(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/su": "auth sufficient pam_rootok.so\n@include common-auth\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: an absent edge target is a fact, not a failure", res.Status, res.Error)
	}
	su := row(t, res.Data.(data), "su", "etc")
	if len(su.Entries) != 2 || su.Entries[1].IncludeOutcome != outcomeAbsent {
		t.Errorf("include_outcome = %+v, want absent on the @include row", su.Entries)
	}
}

// The module policies: a presence, a list, two rule grammars and one key/value
// parser, plus the absent one that must still publish an empty array.
func TestPoliciesAreReadFromTheFixedList(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/other":             "auth required pam_deny.so\n",
		"/etc/nologin":                 "maintenance until 18:00\n",
		"/etc/securetty":               "# consoles\nconsole\ntty1\n\n",
		"/etc/security/access.conf":    "# comment\n+ : root : LOCAL\n- : ALL : ALL\n+ : eve : .evil.example.com\n",
		"/etc/security/faillock.conf":  "deny = 3\nunlock_time = 900\n# comment\n",
		"/etc/security/pwquality.conf": "minlen = 14\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok; notes: %v", res.Status, res.Error, res.Notes)
	}
	p := res.Data.(data).Policies

	if p.NoLogin.Outcome != outcomePresent {
		t.Errorf("nologin outcome = %q, want present", p.NoLogin.Outcome)
	}
	if strings.Join(p.SecureTTY.Entries, ",") != "console,tty1" || p.SecureTTY.Truncated {
		t.Errorf("securetty = %+v, want console,tty1 sorted and uncut", p.SecureTTY)
	}
	if len(p.Access.Rules) != 3 {
		t.Fatalf("access rules = %d, want 3 (the comment declares nothing)", len(p.Access.Rules))
	}
	if p.Access.Rules[1].Permission != "-" || p.Access.Rules[1].Users != "ALL" || p.Access.Rules[1].Origins != "ALL" {
		t.Errorf("access rule = %+v, want the fields verbatim", p.Access.Rules[1])
	}
	if p.Time.Outcome != outcomeAbsent || p.Time.Rules == nil || len(p.Time.Rules) != 0 {
		t.Errorf("time = %+v, want absent with an empty (non-nil) rules array", p.Time)
	}
	if p.Faillock.Settings["deny"] != "3" || p.Faillock.Settings["unlock_time"] != "900" {
		t.Errorf("faillock = %+v, want deny and unlock_time published", p.Faillock)
	}
	if p.PWQuality.Settings["minlen"] != "14" {
		t.Errorf("pwquality = %+v, want minlen=14", p.PWQuality)
	}
}

// faillock.conf's own example writes a flag with no value (`silent`). Reading
// that as a parse error would turn `partial` into noise on every host that
// enables lockout, which is exactly the failure §6.20 warns about.
func TestBareFlagIsASettingAndGarbageStillDegrades(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/other":            "auth required pam_deny.so\n",
		"/etc/security/faillock.conf": "deny=4\nunlock_time=1200\nsilent\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: a flag is part of the grammar", res.Status, res.Error)
	}
	s := res.Data.(data).Policies.Faillock.Settings
	if v, ok := s["silent"]; !ok || v != "" {
		t.Errorf("settings = %v, want `silent` published as a flag with an empty value", s)
	}
	if s["deny"] != "4" || s["unlock_time"] != "1200" {
		t.Errorf("settings = %v, want the values verbatim", s)
	}

	bad := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/other":            "auth required pam_deny.so\n",
		"/etc/security/faillock.conf": "deny 4\n",
	})
	res = enginetest.Run(t, lookup(t), bad, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s (%v), want partial/parse_error", res.Status, res.Error)
	}
	if len(res.Data.(data).Policies.Faillock.Unparsed) != 1 {
		t.Error("the unreadable line must be published in unparsed[]")
	}
}

// A rule PAM cannot read fails the service, so the line is counted and the first
// one is named.
func TestMalformedLinesDegradeAndNameTheFirst(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/bad": `auth required
auth required pam_unix.so
nonsense required pam_unix.so
auth [success=1 bogus] pam_unix.so
`,
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error.Code != engine.CodeParseFailed {
		t.Errorf("code = %s, want parse_error", res.Error.Code)
	}
	if !strings.Contains(res.Error.Message, "3 line(s)") || !strings.Contains(res.Error.Message, "bad:1") {
		t.Errorf("message = %q, want the count and the first line", res.Error.Message)
	}
	if got := len(res.Data.(data).Files[0].Entries); got != 1 {
		t.Errorf("entries = %d, want the one parsable rule published", got)
	}
}

// The §7 column: pam.d is world-readable, and a hardened tree degrades per
// directory instead of skipping.
func TestUnreadableDirectoryIsPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every mode: the permission branch cannot be exercised")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/sshd": "auth required pam_unix.so\n",
	})
	etcPam := filepath.Join(dir, "etc", "pam.d")
	if err := os.Chmod(etcPam, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(etcPam, 0o755) })

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error.Code != engine.CodePermission {
		t.Errorf("code = %s, want permission_denied", res.Error.Code)
	}
	if out := res.Data.(data); out.Dirs[0].Outcome != outcomeDenied {
		t.Errorf("dirs[0] = %+v, want denied", out.Dirs[0])
	}
}

// A budget we imposed is named as ours, and the cut is stable.
func TestEntryBudgetNamesOurCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 520; i++ {
		b.WriteString("tty")
		b.WriteString(strconv.Itoa(i))
		b.WriteString("\n")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/other": "auth required pam_deny.so\n",
		"/etc/securetty":   b.String(),
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error.Code != engine.CodeBudget {
		t.Errorf("code = %s, want budget_exceeded", res.Error.Code)
	}
	st := res.Data.(data).Policies.SecureTTY
	if !st.Truncated || len(st.Entries) != maxSecureTTY {
		t.Errorf("securetty = %d entries truncated=%v, want %d and true", len(st.Entries), st.Truncated, maxSecureTTY)
	}
	if !strings.Contains(res.Error.Message, "our cap") {
		t.Errorf("message = %q, want our cap named", res.Error.Message)
	}
}

// Nothing to read is `skipped`, never an `ok` with an empty list — and the
// message says where we looked.
func TestEmptyRootIsNotFound(t *testing.T) {
	res := enginetest.Run(t, lookup(t), enginetest.Tree(t, nil), enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error.Code != engine.CodeNotFound {
		t.Errorf("code = %s, want not_found", res.Error.Code)
	}
	if res.Data != nil {
		t.Error("a skipped result carries no data")
	}
	for _, want := range []string{"etc/pam.d", "usr/lib/pam.d", "usr/share/pam/pam.d", "etc/pam.conf"} {
		if !strings.Contains(res.Error.Message, want) {
			t.Errorf("message = %q, want %s named", res.Error.Message, want)
		}
	}
}

// Offline is not a degradation: an image carries its own login stack.
func TestOfflineReadsTheImageStack(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/sshd": sshdFixture,
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: nothing here is runtime", res.Status, res.Error)
	}
	if len(res.Data.(data).Files) != 1 {
		t.Error("the offline run must read the same stack")
	}
}

// Only the listed paths are ever opened: a RADIUS secret and an old-password
// file sitting beside them must not reach the audit.
func TestSecretsOutsideTheListAreNeverRead(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/other":      "auth required pam_deny.so\n",
		"/etc/raddb/server":     "RADIUS-SECRET-CANARY",
		"/etc/security/opasswd": "root:OPASSWD-CANARY:0:0:99999:7:::",
		"/etc/ldap.conf":        "bindpw LDAP-CANARY",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	blob := enginetest.JSON(t, res)
	for _, canary := range []string{"RADIUS-SECRET-CANARY", "OPASSWD-CANARY", "LDAP-CANARY"} {
		if strings.Contains(blob, canary) {
			t.Errorf("%s reached the audit: the path list is the secret boundary", canary)
		}
	}
	if strings.Contains(blob, `"/etc/`) {
		t.Error("data carries an absolute host path: every path is root-relative (AGENTS rule 5)")
	}
}

// An edge is resolved the way PAM resolves a service name: every configuration
// directory in precedence order, first match wins — not the sibling of the
// including file. Arch's /usr/lib/pam.d/systemd-user includes system-login from
// /etc/pam.d, and the sibling reading published that working edge as broken.
func TestIncludeTargetFollowsThePrecedenceLadder(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/system-login":     "auth required pam_unix.so\n",
		"/usr/lib/pam.d/systemd-user": "account include system-login\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	sd := row(t, res.Data.(data), "systemd-user", "lib")
	if e := sd.Entries[0]; e.IncludeOutcome != outcomeRead {
		t.Errorf("include_outcome = %q, want read (etc/pam.d/system-login exists: the ladder, not the sibling)", e.IncludeOutcome)
	}
}

// The filename is the service name, so an uppercase one is loaded by nobody.
func TestUppercaseServiceNameIsNoted(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/Sshd": "auth required pam_unix.so\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	found := false
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "not a lowercase name") {
			found = true
		}
	}
	if !found {
		t.Errorf("notes = %+v, want the uppercase name called out", res.Notes)
	}
}

// Two runs on the same tree agree byte for byte (SPECS.md §1.6).
func TestTwoRunsAgree(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pam.d/sshd":             sshdFixture,
		"/etc/pam.d/common-auth":      commonAuthFixture,
		"/etc/pam.conf":               "login auth required pam_unix.so\n",
		"/etc/security/faillock.conf": "deny = 3\n",
	})
	first := enginetest.JSON(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}).Data)
	second := enginetest.JSON(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}).Data)
	if first != second {
		t.Errorf("two runs disagree:\n%s\n%s", first, second)
	}
}

// Meta is what §7's matrix is read from, so pin it.
func TestMetaMatchesTheCoverageMatrix(t *testing.T) {
	meta := lookup(t).Meta()
	if meta.Stub {
		t.Error("Meta.Stub must be gone once Collect does something")
	}
	if meta.RuntimeOnly {
		t.Error("/etc/pam.d is a config file: pam must run in --root mode")
	}
	if meta.Privileged {
		t.Error("pam.d and /etc/security/*.conf are world-readable: the full answer needs no root (§7)")
	}
	if meta.Prerequisite || meta.Exclusive {
		t.Error("pam is an ordinary fan-out collector")
	}
	if meta.Priority != 50 {
		t.Errorf("Priority = %d, want 50 (nothing joins on it inside the probe)", meta.Priority)
	}
	if meta.Name != "pam" || meta.Summary == "" {
		t.Errorf("Meta = %+v, want the stable name and a summary", meta)
	}
}
