package ssh

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func lookup(t *testing.T) engine.Collector {
	t.Helper()
	return enginetest.Lookup(t, "ssh")
}

// settingLine renders a settings row as "keyword scope status shadowedBy",
// the four fields every assertion below is about.
func settingLine(s setting) string {
	out := s.Keyword + " " + s.Scope + " " + s.Status
	if s.ShadowedBy != nil {
		out += " " + s.ShadowedBy.Path + ":" + fmt.Sprint(s.ShadowedBy.Line)
	}
	return out
}

func findSettings(out data, keyword string) []setting {
	var found []setting
	for _, s := range out.Settings {
		if s.Keyword == keyword {
			found = append(found, s)
		}
	}
	return found
}

// firstStatus returns the status of the first row of keyword, or "".
func firstStatus(out data, keyword string) string {
	rows := findSettings(out, keyword)
	if len(rows) == 0 {
		return ""
	}
	return rows[0].Status
}

func payload(t *testing.T, res *engine.Result) data {
	t.Helper()
	if res.Data == nil {
		t.Fatalf("status %s: data is nil", res.Status)
	}
	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T, want the ssh payload", res.Data)
	}
	return out
}

// The Alpine shipping of §6.25: `Include` before the directives of the main
// file, so the drop-in overrides the file below it, and the forwarding
// defaults shipped uncommented. A reader that appends includes at the end
// reports the dead `PasswordAuthentication yes` as the live one.
func TestAlpineDropInOverridesTheMainFile(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": `# Alpine's include-config-dir patch puts the Include first,
# so snippets override the directives below it.
Include /etc/ssh/sshd_config.d/*.conf

#PasswordAuthentication yes
PasswordAuthentication yes
AllowTcpForwarding no
GatewayPorts no
X11Forwarding no
`,
		"/etc/ssh/sshd_config.d/50-hardening.conf": "PasswordAuthentication no\n",
		"/etc/ssh/ssh_host_ed25519_key.pub":        ed25519Pub,
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	out := payload(t, res)

	if len(out.Servers) != 1 || out.Servers[0].Engine != "openssh" {
		t.Fatalf("servers = %+v, want one openssh row", out.Servers)
	}
	srv := out.Servers[0]

	// Read order, not sorted: the drop-in was read before the main file,
	// which is the whole fact.
	want := []string{"etc/ssh/sshd_config.d/50-hardening.conf", "etc/ssh/sshd_config"}
	if strings.Join(srv.ConfigPaths, ",") != strings.Join(want, ",") {
		t.Fatalf("config_paths = %v, want %v", srv.ConfigPaths, want)
	}

	// The settings are sorted by (keyword, scope, path, line) — the sort does
	// not know about precedence, the status does. Select by path within the
	// keyword's rows: the drop-in row is the effective one whatever the sort
	// says.
	var dropIn, mainRow *setting
	for i := range out.Settings {
		s := &out.Settings[i]
		if s.Keyword != "passwordauthentication" {
			continue
		}
		switch {
		case s.Origin.Path == "etc/ssh/sshd_config.d/50-hardening.conf":
			dropIn = s
		case s.Origin.Path == "etc/ssh/sshd_config":
			mainRow = s
		}
	}
	if dropIn == nil || mainRow == nil {
		t.Fatalf("missing rows: %+v", out.Settings)
	}
	if dropIn.Status != "effective" || dropIn.Args[0] != "no" {
		t.Fatalf("drop-in row = %+v, want the effective no", dropIn)
	}
	if mainRow.Status != "shadowed" {
		t.Fatalf("main-file row = %+v, want shadowed", mainRow)
	}
	if mainRow.ShadowedBy == nil ||
		mainRow.ShadowedBy.Path != "etc/ssh/sshd_config.d/50-hardening.conf" ||
		mainRow.ShadowedBy.Line != 1 {
		t.Fatalf("shadowed_by = %+v, want the drop-in's row", mainRow.ShadowedBy)
	}

	// The forwarding defaults Alpine ships uncommented are declarations this
	// build reports, not guesses about defaults.
	for _, kw := range []string{"allowtcpforwarding", "gatewayports", "x11forwarding"} {
		if firstStatus(out, kw) != "effective" {
			t.Fatalf("%s rows = %+v, want one effective row", kw, findSettings(out, kw))
		}
	}
}

// A host with nothing on the SSH ladders answers skipped, and the message
// names what was checked — the conformance suite's empty-tree case.
func TestNothingInstalledIsSkipped(t *testing.T) {
	res := enginetest.Run(t, lookup(t), "", enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("error = %v, want not_found", res.Error)
	}
}

// First obtained wins: the second global occurrence is dead, and the winner
// is anchored so a consumer can say which line killed it.
func TestFirstObtainedWins(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": `PermitRootLogin no
PermitRootLogin yes
`,
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
	if got := settingLine(findSettings(out, "permitrootlogin")[1]); got != "permitrootlogin global shadowed etc/ssh/sshd_config:1" {
		t.Fatalf("second row = %q", got)
	}
}

// Port accumulates: applying first-obtained to it would publish one port out
// of three.
func TestAppendKeywordsAccumulate(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": `Port 22
Port 2222
ListenAddress 0.0.0.0
ListenAddress [::]
`,
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
	for _, kw := range []string{"port", "listenaddress"} {
		for _, row := range findSettings(out, kw) {
			if row.Status != "accumulated" {
				t.Fatalf("%s row = %+v, want accumulated", kw, row)
			}
		}
	}
}

// The silent misconfiguration of every hardened host: a `PermitRootLogin no`
// inside a Match block that an earlier global line has already decided.
// sshd_config(5) is explicit that the earlier value stays; this collector
// must be too.
func TestMatchCannotOverrideAnEarlierGlobal(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": `PermitRootLogin yes
Match User alice
	PermitRootLogin no
`,
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))

	rows := findSettings(out, "permitrootlogin")
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0].Status != "effective" || rows[0].Scope != "global" {
		t.Fatalf("global row = %+v", rows[0])
	}
	if rows[1].Status != "shadowed" || rows[1].Scope != "match:1" {
		t.Fatalf("match row = %+v, want shadowed in match:1", rows[1])
	}
	if rows[1].ShadowedBy == nil || rows[1].ShadowedBy.Line != 1 {
		t.Fatalf("shadowed_by = %+v, want the global at line 1", rows[1].ShadowedBy)
	}
	if len(out.Matches) != 1 || out.Matches[0].Criteria != "User alice" {
		t.Fatalf("matches = %+v", out.Matches)
	}
}

// The three verdicts no file can decide or prove, each in its own fixture:
//
//   - a global line that follows a Match-block occurrence is decided per
//     connection class: ambiguous;
//   - a Match-block line that follows a global one is dead for every
//     connection: shadowed, provably;
//   - two different blocks holding the same keyword overlap (`User` ×
//     `Address`) and no file can say which wins: ambiguous.
func TestAmbiguousWhenBlocksOverlap(t *testing.T) {
	t.Run("global after a block is ambiguous", func(t *testing.T) {
		// Only an Include makes this shape reachable: after a `Match`, every
		// following line of the same file belongs to the block, but the
		// including file continues in its own scope once the include returns
		// (sshd restores the prior active state around an Include). The
		// global line's fate is then per-connection: ambiguous.
		dir := enginetest.Tree(t, map[string]string{
			"/etc/ssh/sshd_config": `Include /etc/ssh/sshd_config.d/users.conf
PasswordAuthentication yes
`,
			"/etc/ssh/sshd_config.d/users.conf": `Match User alice
	PasswordAuthentication no
`,
		})
		out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
		rows := findSettings(out, "passwordauthentication")
		if len(rows) != 2 {
			t.Fatalf("rows = %d, want 2", len(rows))
		}
		var global, block *setting
		for i := range rows {
			if rows[i].Scope == "global" {
				global = &rows[i]
			} else {
				block = &rows[i]
			}
		}
		if global == nil || block == nil {
			t.Fatalf("rows = %+v", rows)
		}
		if block.Status != "effective" {
			t.Fatalf("block row = %+v, want effective", block)
		}
		if global.Status != "ambiguous" {
			t.Fatalf("global row = %+v, want ambiguous: its fate depends on the connection", global)
		}
	})

	t.Run("block after a global is shadowed", func(t *testing.T) {
		dir := enginetest.Tree(t, map[string]string{
			"/etc/ssh/sshd_config": `PasswordAuthentication yes
Match User alice
	PasswordAuthentication no
Match Address 10.0.0.0/8
	PasswordAuthentication no
`,
		})
		out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
		for _, row := range findSettings(out, "passwordauthentication") {
			if row.Scope == "global" {
				if row.Status != "effective" {
					t.Fatalf("global row = %+v", row)
				}
				continue
			}
			if row.Status != "shadowed" {
				t.Fatalf("block row = %+v, want shadowed: the global was obtained first", row)
			}
		}
	})

	t.Run("two blocks without a global are ambiguous", func(t *testing.T) {
		dir := enginetest.Tree(t, map[string]string{
			"/etc/ssh/sshd_config": `Match User alice
	PasswordAuthentication no
Match Address 10.0.0.0/8
	PasswordAuthentication yes
`,
		})
		out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
		rows := findSettings(out, "passwordauthentication")
		if len(rows) != 2 {
			t.Fatalf("rows = %d, want 2", len(rows))
		}
		if rows[0].Status != "effective" {
			t.Fatalf("first block row = %+v, want effective", rows[0])
		}
		if rows[1].Status != "ambiguous" {
			t.Fatalf("second block row = %+v, want ambiguous: the blocks may overlap", rows[1])
		}
	})
}

// `sshd_config` has no line continuation and `#` is a comment only at the
// start of a line: both are published as they are, never repaired.
func TestNoContinuationAndNoTrailingComment(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": `PasswordAuthentication no # why
Banner "/etc/issue with spaces"
MAXAUTHTRIES 3
`,
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))

	row := findSettings(out, "passwordauthentication")[0]
	if strings.Join(row.Args, " ") != "no # why" {
		t.Fatalf("args = %v, want the broken line as it is", row.Args)
	}

	banner := findSettings(out, "banner")[0]
	if strings.Join(banner.Args, " ") != "/etc/issue with spaces" {
		t.Fatalf("banner args = %v, want the quoted argument whole", banner.Args)
	}

	if firstStatus(out, "maxauthtries") != "effective" {
		t.Fatalf("keywords are case-insensitive; rows = %+v", findSettings(out, "maxauthtries"))
	}
}

// A keyword outside the model is published verbatim and never dropped: an
// unknown keyword is our limit, not a fact about the host (§6.8).
func TestUnmodelledKeywordIsPublishedNotDropped(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": "SomeFutureKeyword yes\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s, want ok: an unknown keyword is not the host's problem", res.Status)
	}
	out := payload(t, res)
	if len(out.Settings) != 1 {
		t.Fatalf("settings = %+v", out.Settings)
	}
	if out.Settings[0].Keyword != "somefuturekeyword" || out.Settings[0].Status != "unmodelled" {
		t.Fatalf("row = %+v, want verbatim and unmodelled", out.Settings[0])
	}
}

// Includes: relative patterns resolve against /etc/ssh, matches come in
// lexical order, and a self-include dies at the depth budget rather than
// looping — the cap is ours, so the note says so (AGENTS rule 8).
func TestIncludeLexicalOrderAndDepthBudget(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config":                  "Include sshd_config.d/*.conf\n",
		"/etc/ssh/sshd_config.d/10-first.conf":  "MaxAuthTries 4\n",
		"/etc/ssh/sshd_config.d/20-second.conf": "MaxAuthTries 6\n",
		"/etc/ssh/sshd_config.d/50-loop.conf":   "Include /etc/ssh/sshd_config.d/50-loop.conf\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial for the depth budget", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeBudget {
		t.Fatalf("code = %v, want budget_exceeded", res.Error)
	}
	out := payload(t, res)

	rows := findSettings(out, "maxauthtries")
	if len(rows) != 2 {
		t.Fatalf("maxauthtries rows = %d, want 2", len(rows))
	}
	if rows[0].Args[0] != "4" || rows[1].Status != "shadowed" {
		t.Fatalf("rows = %+v, want 10- before 20- and the second shadowed", rows)
	}
}

// A directory that exists and holds no drop-in is a different finding from
// one that was never created: the first is a distribution default, the
// second is a local change (§6.25).
func TestEmptyDropInDirectoryIsReadNotAbsent(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config":         "Include /etc/ssh/sshd_config.d/*.conf\n",
		"/etc/ssh/sshd_config.d/.keep": "",
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
	for _, src := range out.Sources {
		if src.Path != "etc/ssh/sshd_config.d" {
			continue
		}
		if src.Outcome != "read" {
			t.Fatalf("drop-in dir outcome = %s, want read", src.Outcome)
		}
		return
	}
	t.Fatalf("no source row for the drop-in directory: %+v", out.Sources)
}

// Host keys: the private file is a stat, the .pub is read, and the
// fingerprint is the string `ssh-keygen -lf` prints.
func TestHostKeysAndFingerprint(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config":              "",
		"/etc/ssh/ssh_host_ed25519_key":     "private bytes, never read",
		"/etc/ssh/ssh_host_ed25519_key.pub": ed25519Pub,
		"/etc/ssh/ssh_host_rsa_key":         "private bytes, never read",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	out := payload(t, res)

	if len(out.Servers) != 1 || len(out.Servers[0].HostKeys) != 2 {
		t.Fatalf("host keys = %+v", out.Servers)
	}
	ed := out.Servers[0].HostKeys[0]
	if ed.Path != "etc/ssh/ssh_host_ed25519_key" || ed.Type != "ed25519" {
		t.Fatalf("row = %+v", ed)
	}
	if ed.Fingerprint == nil || *ed.Fingerprint != ed25519Expected {
		t.Fatalf("fingerprint = %v, want %s", ed.Fingerprint, ed25519Expected)
	}
	if !ed.Public {
		t.Fatal("public = false, want true")
	}
	// The fixture's files are 0644, which sshd(8) says the daemon refuses to
	// start with: the mode is a fact, and the judgement is the man page's.
	if ed.PermissionsOK {
		t.Fatal("permissions_ok = true for a 0644 key, want false")
	}
}

// A HostKey directive is authoritative over the conventional name: keys it
// names are loaded by directive, the conventional keys it does not name are
// dead weight, and a key it names that nothing provides is a row of its own.
func TestHostKeyDirectivesAreAuthoritative(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": `HostKey /etc/ssh/keys/custom_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/keys/absent_key
`,
		"/etc/ssh/keys/custom_key":      "private bytes, never read",
		"/etc/ssh/ssh_host_ed25519_key": "private bytes, never read",
		"/etc/ssh/ssh_host_rsa_key":     "private bytes, never read",
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))

	var byPath = map[string]hostKey{}
	for _, k := range out.Servers[0].HostKeys {
		byPath[k.Path] = k
	}
	if k := byPath["etc/ssh/keys/custom_key"]; k.NamedBy != "directive" {
		t.Fatalf("custom key named_by = %q, want directive", k.NamedBy)
	}
	if k := byPath["etc/ssh/ssh_host_ed25519_key"]; k.NamedBy != "directive" {
		t.Fatalf("declared conventional key named_by = %q, want directive", k.NamedBy)
	}
	if k := byPath["etc/ssh/ssh_host_rsa_key"]; k.NamedBy != "not_loaded" {
		t.Fatalf("unnamed conventional key named_by = %q, want not_loaded", k.NamedBy)
	}

	// A directive naming a file nothing provides: the row says so, and the
	// conclusion is the consumer's.
	missing := false
	for _, src := range out.Sources {
		if src.Path == "etc/ssh/keys/absent_key" && src.Outcome == "absent" {
			missing = true
		}
	}
	if !missing {
		t.Fatalf("no absent row for the missing directive target: %+v", out.Sources)
	}
}

// Alpine's /etc/conf.d/sshd as shipped has everything commented: no
// overrides, no degrade. An uncommented cfgfile moves the configuration, and
// the declaration is published without ever being evaluated.
func TestConfdDeclarationForcesPartial(t *testing.T) {
	shipped := `# Configuration for /etc/init.d/sshd

# Path of sshd_config file.
#cfgfile="/etc/ssh/sshd_config"

# Any random options you want to pass to sshd.
#command_args=""
`
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": "PermitRootLogin no\n",
		"/etc/conf.d/sshd":     shipped,
	})
	out := payload(t, enginetest.Run(t, lookup(t), dir, enginetest.Options{}))
	if len(out.Overrides) != 0 {
		t.Fatalf("the shipped conf.d yields no overrides, got %+v", out.Overrides)
	}

	declared := strings.Replace(shipped, "#cfgfile=", "cfgfile=", 1)
	dir = enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": "PermitRootLogin no\n",
		"/etc/conf.d/sshd":     declared,
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial: the file in force is not decidable", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("code = %v, want incomplete_data", res.Error)
	}
	out = payload(t, res)
	if len(out.Overrides) != 1 {
		t.Fatalf("overrides = %+v", out.Overrides)
	}
	o := out.Overrides[0]
	if o.Kind != "cfgfile" || o.Variable != "cfgfile" || o.Args[0] != "/etc/ssh/sshd_config" || o.InForce != nil {
		t.Fatalf("override = %+v", o)
	}
}

// dropbear is detected and never parsed: the row forces partial, and says
// what proved the server is there without ever claiming it runs.
func TestDropbearDetectedNotParsed(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/usr/sbin/dropbear":                  "ELF, never executed",
		"/etc/dropbear/dropbear_rsa_host_key": "private bytes, never read",
		"/etc/conf.d/dropbear":                "DROPBEAR_OPTS=\"-w\"\n",
	})
	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotImplemented {
		t.Fatalf("code = %v, want not_implemented", res.Error)
	}
	out := payload(t, res)

	var row *server
	for i := range out.Servers {
		if out.Servers[i].Engine == "dropbear" {
			row = &out.Servers[i]
		}
	}
	if row == nil {
		t.Fatalf("no dropbear row: %+v", out.Servers)
	}
	if row.Outcome != "not_parsed" {
		t.Fatalf("outcome = %s, want not_parsed", row.Outcome)
	}
	if row.Binary == nil || *row.Binary != "usr/sbin/dropbear" {
		t.Fatalf("binary = %v", row.Binary)
	}
	if strings.Join(row.DetectedBy, ",") != "binary,confd,config_dir" {
		t.Fatalf("detected_by = %v", row.DetectedBy)
	}
	if row.HostKeys != nil {
		t.Fatalf("host_keys = %+v, want omitted: an empty list would say there are none", row.HostKeys)
	}
}

// The refusal case of §7: a config the probe cannot open is a partial naming
// the path, never a skip that reads as "no SSH here".
func TestDeniedConfigIsPartialNotSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file: the permission branch cannot be exercised")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/ssh/sshd_config": "PermitRootLogin no\n",
	})
	if err := os.Chmod(filepath.Join(dir, "etc", "ssh", "sshd_config"), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "etc", "ssh", "sshd_config"), 0o644) })

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("code = %v, want permission_denied", res.Error)
	}
	out := payload(t, res)
	if out.Servers[0].Outcome != "denied" {
		t.Fatalf("outcome = %s, want denied", out.Servers[0].Outcome)
	}
}

// The whole answer is file reads, so offline mode answers exactly what live
// mode answers on the same tree (§6.25's `RuntimeOnly: false`).
func TestOfflineAnswersTheSameTree(t *testing.T) {
	files := map[string]string{
		"/etc/ssh/sshd_config":              "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
		"/etc/ssh/sshd_config.d/50.conf":    "PasswordAuthentication no\n",
		"/etc/ssh/ssh_host_ed25519_key.pub": ed25519Pub,
	}
	live := enginetest.Run(t, lookup(t), enginetest.Tree(t, files), enginetest.Options{})
	offline := enginetest.Run(t, lookup(t), enginetest.Tree(t, files), enginetest.Options{Offline: true})
	if live.Status != engine.StatusOK || offline.Status != engine.StatusOK {
		t.Fatalf("live = %s, offline = %s, want ok on both", live.Status, offline.Status)
	}
	if got, want := enginetest.JSON(t, live.Data), enginetest.JSON(t, offline.Data); got != want {
		t.Fatalf("offline data differs from live:\n%s\n%s", got, want)
	}
}

// Two runs on the same tree publish byte-identical data (§1.6).
func TestTwoRunsAreIdentical(t *testing.T) {
	files := map[string]string{
		"/etc/ssh/sshd_config": "Port 22\nMatch User alice\n\tPermitRootLogin no\nPermitRootLogin yes\n",
		"/etc/conf.d/sshdd":    "x", // a decoy: not the conf.d the ladder reads
	}
	first := enginetest.Run(t, lookup(t), enginetest.Tree(t, files), enginetest.Options{})
	second := enginetest.Run(t, lookup(t), enginetest.Tree(t, files), enginetest.Options{})
	if a, b := enginetest.JSON(t, first.Data), enginetest.JSON(t, second.Data); a != b {
		t.Fatalf("two runs differ:\n%s\n%s", a, b)
	}
}

// A real ed25519 host key's public half, generated for this fixture. The
// expected fingerprint is what `ssh-keygen -lf` prints for that line, so the
// parser is checked against OpenSSH's own output instead of against itself.
const (
	ed25519Pub      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOxPqmhev3BZ8A1r9swQ8qHOqbhXquMIc/n+bULKP/0D perq-fixture\n"
	ed25519Expected = "SHA256:nwlj3nkDmTjVPZty53IMURKMRx+SlEk/xcPYMuXoX6o"
)
