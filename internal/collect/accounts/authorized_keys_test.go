package accounts

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// A real ed25519 key's public half, generated for these fixtures: the
// expected fingerprint is what `ssh-keygen -lf` prints for it, so the parser
// is checked against OpenSSH's own output instead of against itself.
const (
	keyBlob  = "AAAAC3NzaC1lZDI1NTE5AAAAIOxPqmhev3BZ8A1r9swQ8qHOqbhXquMIc/n+bULKP/0D"
	keyLine  = "ssh-ed25519 " + keyBlob + " "
	keyPrint = "SHA256:nwlj3nkDmTjVPZty53IMURKMRx+SlEk/xcPYMuXoX6o"
	// secondBlob is the real blob with its last base64 character changed: a
	// *parser* fixture — it decodes, it fingerprints differently, and nothing
	// here claims it is a point on the curve.
	secondBlob = "AAAAC3NzaC1lZDI1NTE5AAAAIOxPqmhev3BZ8A1r9swQ8qHOqbhXquMIc/n+bULKP/0E"
)

// users returns the payload's users keyed by name.
func usersByName(t *testing.T, res *engine.Result) map[string]user {
	t.Helper()
	if res.Data == nil {
		t.Fatalf("status %s: data is nil", res.Status)
	}
	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T", res.Data)
	}
	m := make(map[string]user, len(out.Users))
	for _, u := range out.Users {
		m[u.Name] = u
	}
	return m
}

// The §6.20 root path for keys: two files per home in sshd's lookup order,
// options parsed rather than split, the fingerprint ssh-keygen prints, and
// the two option names whose value is a fact.
func TestAuthorizedKeysHappyPath(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/etc/group":  groupFixture,
		"/etc/shadow": shadowFixture,
		"/root/.ssh/authorized_keys": keyLine + "root@laptop\n" +
			"from=\"10.0.0.0/8\",restrict " + keyLine + "backup@laptop\n" +
			"command=\"echo a,b\",environment=\"TOKEN=x\" " + keyLine + "forced\n",
		"/home/eve/.ssh/authorized_keys2": "ssh-ed25519 " + secondBlob + " eve@old-laptop\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok; notes: %v", res.Status, res.Error, res.Notes)
	}
	users := usersByName(t, res)

	root := users["root"]
	if len(root.AuthorizedKeys) != 3 {
		t.Fatalf("root keys = %+v", root.AuthorizedKeys)
	}

	first := root.AuthorizedKeys[0]
	if first.File != "root/.ssh/authorized_keys" || first.Line != 1 {
		t.Fatalf("first row = %+v", first)
	}
	if first.Type != "ssh-ed25519" || first.Fingerprint == nil || *first.Fingerprint != keyPrint {
		t.Fatalf("first row = %+v, want the ssh-keygen fingerprint %s", first, keyPrint)
	}
	if first.Comment == nil || *first.Comment != "root@laptop" {
		t.Fatalf("comment = %v", first.Comment)
	}
	if len(first.Options) != 0 {
		t.Fatalf("options = %+v, want none", first.Options)
	}

	second := root.AuthorizedKeys[1]
	if len(second.Options) != 2 {
		t.Fatalf("options = %+v", second.Options)
	}
	if second.Options[0].Name != "from" || second.Options[0].Value == nil || *second.Options[0].Value != "10.0.0.0/8" {
		t.Fatalf("from = %+v", second.Options[0])
	}
	if second.Options[1].Name != "restrict" || second.Options[1].Value != nil {
		t.Fatalf("restrict = %+v, want name only", second.Options[1])
	}

	third := root.AuthorizedKeys[2]
	if len(third.Options) != 2 {
		t.Fatalf("options = %+v, want command and environment", third.Options)
	}
	// A quoted value may contain the comma that separates options: splitting
	// on commas would invent options out of a command line.
	if third.Options[0].Name != "command" || third.Options[0].Value == nil || *third.Options[0].Value != "echo a,b" {
		t.Fatalf("command = %+v", third.Options[0])
	}
	// environment= is published by name only: its value is by construction a
	// variable some administrator believed was secret (§6.15's discipline).
	if third.Options[1].Name != "environment" || third.Options[1].Value != nil {
		t.Fatalf("environment = %+v, want name only", third.Options[1])
	}

	eve := users["eve"]
	if len(eve.AuthorizedKeys) != 1 {
		t.Fatalf("eve keys = %+v", eve.AuthorizedKeys)
	}
	if eve.AuthorizedKeys[0].File != "home/eve/.ssh/authorized_keys2" {
		t.Fatalf("file = %s, want the second conventional path", eve.AuthorizedKeys[0].File)
	}
}

// `restrict` carries no '=' and no ',', so a naive first-token test would eat
// it as the key type. The blob's decodability is what tells type from options
// — and the second word here does not decode.
func TestAuthorizedKeysRestrictHasNoEquals(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd":                passwdFixture,
		"/root/.ssh/authorized_keys": "restrict " + keyLine + "r@laptop\n",
	})
	users := usersByName(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
	keys := users["root"].AuthorizedKeys
	if len(keys) != 1 {
		t.Fatalf("keys = %+v", keys)
	}
	if keys[0].Type != "ssh-ed25519" {
		t.Fatalf("type = %q, want ssh-ed25519: the first word was the option", keys[0].Type)
	}
	if len(keys[0].Options) != 1 || keys[0].Options[0].Name != "restrict" {
		t.Fatalf("options = %+v", keys[0].Options)
	}
}

// A home that was looked at and holds no key file answers [], including a
// nologin account whose home does not exist — a definite answer, not a gap.
func TestAuthorizedKeysEmptyIsAnAnswer(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
	})
	users := usersByName(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
	for _, name := range []string{"root", "svc-forgejo", "nobody"} {
		u := users[name]
		if u.AuthorizedKeys == nil {
			t.Fatalf("%s authorized_keys = nil, want []: the home was looked at", name)
		}
		if len(u.AuthorizedKeys) != 0 {
			t.Fatalf("%s authorized_keys = %+v, want []", name, u.AuthorizedKeys)
		}
	}
}

// A line that looked like a key and did not parse is counted and its number
// published: sshd ignores such a line, but a parser bug that dropped a valid
// key would make an account look safer than it is.
func TestAuthorizedKeysUnparsableIsCounted(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd": passwdFixture,
		"/root/.ssh/authorized_keys": "not base64 at all\n" +
			keyLine + "root@laptop\n" +
			"broken\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	users := usersByName(t, res)

	keys := users["root"].AuthorizedKeys
	if len(keys) != 1 || keys[0].Line != 2 {
		t.Fatalf("keys = %+v, want the one valid line", keys)
	}

	var counting string
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "could not be parsed") {
			counting = n.Message
		}
	}
	if !strings.Contains(counting, "2 authorized_keys line") {
		t.Fatalf("no note counting the bad lines: %v", res.Notes)
	}
	if !strings.Contains(counting, "root/.ssh/authorized_keys:1") {
		t.Fatalf("the note does not name the first line: %q", counting)
	}
}

// The refusal case of §7: a home the probe cannot open answers null — never
// [], which is the lie a "no keys are authorized" report happens to want.
func TestAuthorizedKeysRefusedHomeIsNullAndPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file: the permission branch cannot be exercised")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd":                passwdFixture,
		"/etc/group":                 groupFixture,
		"/etc/shadow":                shadowFixture,
		"/root/.ssh/authorized_keys": keyLine + "root@laptop\n",
	})
	if err := os.Chmod(filepath.Join(dir, "root", ".ssh"), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "root", ".ssh"), 0o755) })

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("code = %v, want permission_denied", res.Error)
	}
	users := usersByName(t, res)
	if users["root"].AuthorizedKeys != nil {
		t.Fatalf("authorized_keys = %+v, want null: the home could not be looked at", users["root"].AuthorizedKeys)
	}

	var denied int
	for _, s := range res.Data.(data).Sources {
		if s.Path == "root/.ssh/authorized_keys" && s.Outcome == "denied" {
			denied++
		}
	}
	if denied != 1 {
		t.Fatalf("sources[] = %+v, want the refused path named", res.Data.(data).Sources)
	}
}

// A key file past the byte budget is not parsed — half a credential file can
// invent a key the host never authorized, or drop one it did — and the
// account answers null, the value that says the probe could not look.
func TestAuthorizedKeysTruncatedFileIsNotParsed(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() <= maxKeyFileBytes; i++ {
		fmt.Fprintf(&b, "%s key %d\n", keyLine[:len(keyLine)-1], i)
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/passwd":                passwdFixture,
		"/etc/group":                 groupFixture,
		"/etc/shadow":                shadowFixture,
		"/root/.ssh/authorized_keys": b.String(),
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial for the byte budget", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeBudget {
		t.Fatalf("code = %v, want budget_exceeded", res.Error)
	}
	users := usersByName(t, res)
	if users["root"].AuthorizedKeys != nil {
		t.Fatalf("authorized_keys = %+v, want null: the file was not parsed", users["root"].AuthorizedKeys)
	}
}

// Two runs on the same tree publish byte-identical data (§1.6), nulls
// included.
func TestAuthorizedKeysTwoRunsIdentical(t *testing.T) {
	files := map[string]string{
		"/etc/passwd":                     passwdFixture,
		"/etc/shadow":                     shadowFixture,
		"/root/.ssh/authorized_keys":      "restrict " + keyLine + "r\nbad line\n",
		"/home/eve/.ssh/authorized_keys2": "ssh-ed25519 " + secondBlob + " eve\n",
	}
	first := enginetest.Run(t, lookup(t), enginetest.Tree(t, files), enginetest.Options{})
	second := enginetest.Run(t, lookup(t), enginetest.Tree(t, files), enginetest.Options{})
	if a, b := enginetest.JSON(t, first.Data), enginetest.JSON(t, second.Data); a != b {
		t.Fatalf("two runs differ:\n%s\n%s", a, b)
	}
}
