package accounts

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func lookup(t *testing.T) engine.Collector {
	t.Helper()
	return enginetest.Lookup(t, "accounts")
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

// The three fixtures §11 asks for: identity and shell from /etc/passwd, the
// lock marks /etc/shadow actually carries (hash, "!", "*", empty), and the
// docker group's membership.
const (
	passwdFixture = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
svc-forgejo:x:991:991::/nonexistent:/usr/sbin/nologin
eve:x:1000:1000:Eve:/home/eve:/bin/zsh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`
	groupFixture = `root:x:0:
docker:x:999:eve,ci
users:x:1000:
`
	shadowFixture = `root:$6$salt$hash:19000:0:99999:7:::
daemon:!:19000:0:99999:7:::
svc-forgejo:*:19000:0:99999:7:::
eve::19000:0:99999:7:::
nobody:!:19000:0:99999:7:::
`
)

// The §6.20 root path: three files read, rows sorted by (uid, name), the
// docker group's members published whole, and every lock state resolved to
// what the shadow file actually says.
func TestReadsAccountsGroupsAndLockState(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
		"/etc/shadow": shadowFixture,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok; notes: %v", res.Status, res.Error, res.Notes)
	}
	out := res.Data.(data)

	var gotOrder []string
	for _, u := range out.Users {
		gotOrder = append(gotOrder, u.Name)
	}
	wantOrder := "root,daemon,svc-forgejo,eve,nobody" // uid order: 0,1,991,1000,65534
	if strings.Join(gotOrder, ",") != wantOrder {
		t.Errorf("users = %v (uids sorted), want %s", gotOrder, wantOrder)
	}

	// root hashes → not locked; "!" and "*" → locked; an empty password is a
	// state, not a lock, so it reads false and is counted in a note.
	cases := map[string]bool{
		"root":        false,
		"daemon":      true,
		"svc-forgejo": true,
		"eve":         false,
		"nobody":      true,
	}
	for name, want := range cases {
		got := locked(t, out, name)
		if got == nil {
			t.Errorf("%s: locked = null, want %v (shadow was read)", name, want)
			continue
		}
		if *got != want {
			t.Errorf("%s: locked = %v, want %v", name, *got, want)
		}
	}
	if !hasNote(res, "empty password field") {
		t.Errorf("the empty shadow password must be counted in a note, got %v", res.Notes)
	}

	groups := map[string][]string{}
	for _, g := range out.Groups {
		groups[g.Name] = g.Members
	}
	if strings.Join(groups["docker"], ",") != "ci,eve" {
		t.Errorf("docker members = %v, want sorted [ci eve]", groups["docker"])
	}
	if groups["root"] == nil || len(groups["root"]) != 0 {
		t.Errorf("root members = %v, want an empty array, never null", groups["root"])
	}

	if len(out.Sources) != 3 {
		t.Fatalf("sources = %d entries, want one per consulted file: %+v", len(out.Sources), out.Sources)
	}
	wantPaths := "etc/group,etc/passwd,etc/shadow"
	var gotPaths []string
	for _, s := range out.Sources {
		gotPaths = append(gotPaths, s.Path)
		if s.Source != srcFile || s.Outcome != outcomeRead {
			t.Errorf("source %+v, want source=file outcome=read", s)
		}
		if strings.HasPrefix(s.Path, "/") {
			t.Errorf("path %q is absolute: data must not carry absolute host paths", s.Path)
		}
	}
	if strings.Join(gotPaths, ",") != wantPaths {
		t.Errorf("sources = %v, want %s (sorted)", gotPaths, wantPaths)
	}
}

// The refusal case of §7: a shadow the probe cannot open leaves every lock
// state null — never false, which is the lie a lockout report happens to want.
func TestShadowRefusedLeavesEveryLockNull(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file: the permission branch cannot be exercised")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
		"/etc/shadow": shadowFixture,
	})
	shadow := filepath.Join(dir, filepath.FromSlash("/etc/shadow"))
	if err := os.Chmod(shadow, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("code = %v, want %s", res.Error, engine.CodePermission)
	}
	out := res.Data.(data)
	if len(out.Users) != 5 {
		t.Fatalf("users = %d, want the inventory intact (only lock state is lost)", len(out.Users))
	}
	for _, u := range out.Users {
		if u.Locked != nil {
			t.Errorf("%s: locked = %v, want null when the shadow was refused", u.Name, *u.Locked)
		}
	}
	if s := sourceFor(out, "etc/shadow"); s == nil || s.Outcome != outcomeDenied {
		t.Errorf("etc/shadow source = %+v, want outcome=denied", s)
	}
}

// An image with no /etc/shadow is an answer about the file: status stays ok,
// the states stay null, and a note says which file was absent.
func TestShadowAbsentIsAnAnswer(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: an absent file is not a failure", res.Status, res.Error)
	}
	out := res.Data.(data)
	for _, u := range out.Users {
		if u.Locked != nil {
			t.Errorf("%s: locked = %v, want null without a shadow file", u.Name, *u.Locked)
		}
	}
	if s := sourceFor(out, "etc/shadow"); s == nil || s.Outcome != outcomeAbsent {
		t.Errorf("etc/shadow source = %+v, want outcome=absent", s)
	}
	if !hasNote(res, "no etc/shadow") {
		t.Errorf("the absent file must be named in a note, got %v", res.Notes)
	}
}

// The §11 conformance case, and the one the empty-root suite exercises: a root
// that declares nothing answers `ok` with empty arrays, and every file it was
// asked about is named in sources[] as consulted-and-absent. Never `partial`
// for an answerable absence, and never `ok` without the entries.
func TestEmptyRootPublishesEmptyArraysAndNamesEveryConsultedFile(t *testing.T) {
	res := enginetest.Run(t, lookup(t), "", enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok on a root that declares nothing", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Users == nil || len(out.Users) != 0 {
		t.Errorf("users = %#v, want a non-nil empty array", out.Users)
	}
	if out.Groups == nil || len(out.Groups) != 0 {
		t.Errorf("groups = %#v, want a non-nil empty array", out.Groups)
	}
	if len(out.Sources) != 3 {
		t.Fatalf("sources = %+v, want one entry per consulted file", out.Sources)
	}
	for _, s := range out.Sources {
		if s.Outcome != outcomeAbsent {
			t.Errorf("source %s = %s, want absent", s.Path, s.Outcome)
		}
	}
}

// The permission path of §7: /etc/passwd behind an unreadable directory is a
// refusal, and the rows it would have declared are absent for a named reason.
func TestPasswdRefusedLeavesNoRowsAndSaysWhy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every mode: the permission branch cannot be exercised")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
	})
	etc := filepath.Join(dir, "etc")
	if err := os.Chmod(etc, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// Restored first (cleanups run LIFO): a 000 directory cannot be removed by
	// TempDir's cleanup, and the fixture's refusal is a test, not a leak.
	t.Cleanup(func() { _ = os.Chmod(etc, 0o755) })

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("code = %v, want %s", res.Error, engine.CodePermission)
	}
	out := res.Data.(data)
	if len(out.Users) != 0 {
		t.Errorf("users = %d, want none: nothing could be read", len(out.Users))
	}
	if s := sourceFor(out, "etc/passwd"); s == nil || s.Outcome != outcomeDenied {
		t.Errorf("etc/passwd source = %+v, want outcome=denied", s)
	}
}

// /etc/group is missing on a root that *does* declare accounts: that is a
// system this tool does not know, and it is partial rather than an empty list
// nobody is a member of.
func TestGroupAbsentWhilePasswdDeclaresIsPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s (%v), want partial", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeNotFound {
		t.Fatalf("code = %s, want %s", res.Error.Code, engine.CodeNotFound)
	}
	out := res.Data.(data)
	if len(out.Users) != 5 {
		t.Errorf("users = %d, want the accounts that were read", len(out.Users))
	}
	if len(out.Groups) != 0 {
		t.Errorf("groups = %+v, want none", out.Groups)
	}
}

// A line that is not a record is counted with its first line number, never
// dropped silently and never guessed into an account.
func TestUnparsableRecordsAreCountedNotGuessed(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": strings.Join([]string{
			"root:x:0:0:root:/root:/bin/bash",
			"broken line without colons",
			"nogid:x::0:bad:/home/x:/bin/sh",
		}, "\n") + "\n",
		"/etc/group": "root:x:0:\nnot a group record\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s (%v), want partial", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("code = %s, want %s", res.Error.Code, engine.CodeParseFailed)
	}
	if !strings.Contains(res.Error.Message, "line 2") {
		t.Errorf("message = %q, want the first bad line named", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Users) != 1 || out.Users[0].Name != "root" {
		t.Errorf("users = %+v, want only the record that parsed", out.Users)
	}
}

// Our cap, named as ours: the inventory is cut after sorting, so two runs cut
// the same subset, and the status says the cut happened (AGENTS.md rule 8).
func TestUserRowBudgetKeepsTheSortedSubsetAndNamesOurCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= maxUsers; i++ { // one over the cap
		b.WriteString("user")
		b.WriteString(itoa(i))
		b.WriteString(":x:2000:")
		b.WriteString(itoa(i))
		b.WriteString(":x:/home/u:/bin/sh\n")
	}
	dir := enginetest.Tree(t, map[string]string{"/etc/passwd": b.String()})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s (%v), want partial", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeBudget {
		t.Fatalf("code = %s, want %s", res.Error.Code, engine.CodeBudget)
	}
	if !strings.Contains(res.Error.Message, "our cap, not the host's") {
		t.Errorf("message = %q, want the cap claimed as ours", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Users) != maxUsers {
		t.Fatalf("users = %d, want exactly the cap %d", len(out.Users), maxUsers)
	}
	if !sortedUsers(out.Users) {
		t.Error("the kept rows are not sorted by (uid, name)")
	}
}

// The same for a group's member list: the docker group is the fact this
// collector exists for, so a truncation there must be reported, not silent.
func TestMemberBudgetIsReported(t *testing.T) {
	members := make([]string, 0, maxMembers+1)
	for i := 0; i <= maxMembers; i++ {
		members = append(members, "member"+itoa(i))
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  "docker:x:999:" + strings.Join(members, ",") + "\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("status = %s code = %v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "our cap, not the host's") {
		t.Errorf("message = %q, want the cap claimed as ours", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Groups) != 1 || len(out.Groups[0].Members) != maxMembers {
		t.Fatalf("members = %d, want the cap %d", len(out.Groups[0].Members), maxMembers)
	}
}

// Two accounts sharing a uid keep both rows: the inventory is a table, not a
// map keyed by uid, and dropping one would silently erase an account.
func TestSameUIDKeepsBothRows(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": strings.Join([]string{
			"alex:x:1000:1000:Alex:/home/alex:/bin/zsh",
			"alice:x:1000:1000:Alice:/home/alice:/bin/zsh",
		}, "\n") + "\n",
		"/etc/group": "users:x:1000:\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	out := res.Data.(data)
	var names []string
	for _, u := range out.Users {
		names = append(names, u.Name)
	}
	if strings.Join(names, ",") != "alex,alice" {
		t.Errorf("users = %v, want both rows, sorted by name within the uid", names)
	}
}

// NIS placeholders and comments declare no account: skipped, counted, and
// never reported as an unparsable record.
func TestIgnoredLinesAreSkippedWithANote(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": strings.Join([]string{
			"# a comment",
			"root:x:0:0:root:/root:/bin/bash",
			"+::::::::",
			"-::::::",
		}, "\n") + "\n",
		"/etc/group": "root:x:0:\n+:::\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: an ignored line is not an error", res.Status, res.Error)
	}
	if !hasNote(res, "declare no account") {
		t.Errorf("the skipped lines must be counted, notes = %v", res.Notes)
	}
	out := res.Data.(data)
	if len(out.Users) != 1 {
		t.Errorf("users = %+v, want only the account", out.Users)
	}
}

// A shell path longer than our budget is truncated to a prefix and counted: a
// fragment is published as one, and a consumer comparing it against nologin
// sees the note rather than a path nobody read.
func TestShellBeyondTheBudgetIsTruncatedAndNoted(t *testing.T) {
	long := strings.Repeat("x", maxShellBytes+64)
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": "odd:x:1000:1000::/home/odd:/" + long + "\n",
		"/etc/group":  "users:x:1000:\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Users) != 1 {
		t.Fatalf("users = %+v", out.Users)
	}
	if len(out.Users[0].Shell) != maxShellBytes {
		t.Errorf("shell length = %d, want the %d-byte cap", len(out.Users[0].Shell), maxShellBytes)
	}
	if !hasNote(res, "our 256-byte budget") {
		t.Errorf("the truncation must name our budget, notes = %v", res.Notes)
	}
}

// The byte budget: a file past our cap is read up to the cap, the line the
// read cut in half is dropped rather than parsed as an account (a fragment is
// not a line), and the gap claims our budget instead of the host's file
// (AGENTS.md rule 8).
func TestFileBeyondTheByteBudgetDropsTheCutLine(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() <= maxFileBytes+512; i++ {
		b.WriteString("user")
		b.WriteString(itoa(i))
		b.WriteString(":x:2000:")
		b.WriteString(itoa(i))
		b.WriteString(":x:/home/u:/bin/sh\n")
	}
	dir := enginetest.Tree(t, map[string]string{"/etc/passwd": b.String()})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s (%v), want partial", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeBudget {
		t.Fatalf("code = %s, want %s", res.Error.Code, engine.CodeBudget)
	}
	if !strings.Contains(res.Error.Message, "our 4194304-byte read budget") {
		t.Errorf("message = %q, want the byte cap named as ours", res.Error.Message)
	}
	out := res.Data.(data)
	if len(out.Users) != maxUsers {
		t.Fatalf("users = %d, want the row cap %d", len(out.Users), maxUsers)
	}
	if hasNote(res, "not 7-field account records") {
		t.Error("the line our read cut in half was parsed as a record instead of dropped")
	}
	if !sortedUsers(out.Users) {
		t.Error("the rows kept after a cut file are not sorted by (uid, name)")
	}
}

// Meta is what §7's coverage matrix is read from, so pin it: config-level
// (runs in --root), full answer needs root, implemented, scheduled with the
// cheap identity collectors.
func TestMetaMatchesTheCoverageMatrix(t *testing.T) {
	meta := lookup(t).Meta()
	if meta.Stub {
		t.Error("Meta.Stub must be gone once Collect does something")
	}
	if meta.RuntimeOnly {
		t.Error("/etc/passwd is a config file: accounts must run in --root mode")
	}
	if !meta.Privileged {
		t.Error("/etc/shadow is 0640 root:shadow: the full answer needs root (§7)")
	}
	if meta.Prerequisite || meta.Exclusive {
		t.Error("accounts is an ordinary fan-out collector")
	}
	if meta.Priority != 10 {
		t.Errorf("Priority = %d, want 10 (cheap identity, before anything joining on it)", meta.Priority)
	}
	if meta.Summary == "" {
		t.Error("Meta.Summary is required by --list-collectors")
	}
}

// Offline is not a degradation here: a mounted image carries its own account
// files, and §4's config-level audit reads them.
func TestOfflineReadsTheImageAccounts(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
		"/etc/shadow": shadowFixture,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok: nothing here is runtime", res.Status, res.Error)
	}
	if len(res.Data.(data).Users) != 5 {
		t.Error("the offline run must read the same accounts")
	}
}

// Two runs on the same tree agree byte for byte (SPECS.md §1.6): every array
// is sorted before anything is cut, and no map is iterated into output.
func TestTwoRunsAgree(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
		"/etc/shadow": shadowFixture,
	})
	first := enginetest.JSON(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}).Data)
	second := enginetest.JSON(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}).Data)
	if first != second {
		t.Errorf("two runs disagree:\n%s\n%s", first, second)
	}
}

// -- helpers ---------------------------------------------------------------

func hasNote(res *engine.Result, substr string) bool {
	for _, note := range res.Notes {
		if strings.Contains(note.Message, substr) {
			return true
		}
	}
	return false
}

func locked(t *testing.T, out data, name string) *bool {
	t.Helper()
	for _, u := range out.Users {
		if u.Name == name {
			return u.Locked
		}
	}
	t.Fatalf("account %q is not in the inventory", name)
	return nil
}

func sourceFor(out data, path string) *source {
	for i := range out.Sources {
		if out.Sources[i].Path == path {
			return &out.Sources[i]
		}
	}
	return nil
}

func sortedUsers(users []user) bool {
	for i := 1; i < len(users); i++ {
		if users[i-1].UID > users[i].UID {
			return false
		}
		if users[i-1].UID == users[i].UID && users[i-1].Name > users[i].Name {
			return false
		}
	}
	return true
}

// itoa keeps the generated fixtures free of a strconv import in the test.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
