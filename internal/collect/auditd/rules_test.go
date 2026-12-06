package auditd

import (
	"reflect"
	"testing"
)

func TestVersionLess(t *testing.T) {
	// The one ordering that decides which -e is last: a plain sort would
	// put 10-base before 2-early and publish a different policy.
	cases := []struct {
		a, b string
		want bool
	}{
		{"2-early.rules", "10-base-config.rules", true},
		{"10-base-config.rules", "2-early.rules", false},
		{"9-finalize.rules", "10-base-config.rules", true},
		{"10-base-config.rules", "10-base-config.rules", false},
		{"10-base.rules", "10-base2.rules", true}, // '.' < '2', strverscmp's byte rule
		{"20-dont-audit.rules", "10-base-config.rules", false},
		{"99-finalize.rules", "20-dont-audit.rules", false},
	}
	for _, tc := range cases {
		if got := versionLess(tc.a, tc.b); got != tc.want {
			t.Errorf("versionLess(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
		if tc.a != tc.b && versionLess(tc.a, tc.b) == versionLess(tc.b, tc.a) {
			t.Errorf("versionLess is not antisymmetric for %q and %q", tc.a, tc.b)
		}
	}
}

func TestSortRuleFilesIsVersionOrder(t *testing.T) {
	names := []string{"10-base-config.rules", "99-finalize.rules", "2-early.rules", "30-exec.rules"}
	sortRuleFiles(names)
	want := []string{"2-early.rules", "10-base-config.rules", "30-exec.rules", "99-finalize.rules"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("sorted %v, want %v", names, want)
	}
}

// TestHoistStreamIsAugenrules pins the model on the stream §6.24 argues with:
// the last bare -D first, then the last -b, then the last -f, the rest in
// file order, the last -e last — and a -e that is not the last is removed,
// because that is what the awk augenrules runs actually does.
func TestHoistStreamIsAugenrules(t *testing.T) {
	concat := parseAll(t, map[string]string{
		"2-early.rules":     "-a never,task\n-w /etc/passwd -p wa -k identity\n-e 1\n",
		"10-base.rules":     "-D\n-b 8192\n-f 1\n-w /etc/shadow -p wa -k identity\n-D -k site\n",
		"30-exec.rules":     "-a always,exit -F arch=b64 -S execve -k exec\n",
		"99-finalize.rules": "-e 2\n",
	})
	got := hoistStream(concat)

	wantText := []string{
		"-D",
		"-b 8192",
		"-f 1",
		"-a never,task",
		"-w /etc/passwd -p wa -k identity",
		"-w /etc/shadow -p wa -k identity",
		"-D -k site",
		"-a always,exit -F arch=b64 -S execve -k exec",
		"-e 2",
	}
	if len(got) != len(wantText) {
		t.Fatalf("hoisted %d rows, want %d: %v", len(got), len(wantText), texts(got))
	}
	for i, want := range wantText {
		if got[i].Text != want {
			t.Fatalf("stream[%d] = %q, want %q (full stream: %v)", i, got[i].Text, want, texts(got))
		}
	}
}

func TestResolveControls(t *testing.T) {
	concat := parseAll(t, map[string]string{
		"a.rules": "-e 1\n-f 1\n-b 320\n-a never,task\n--loginuid-immutable\n",
		"b.rules": "-e 2\n-b 8192\n-r 8\n",
	})
	enabled, failure, backlog, rateLimit, loginuid, neverTask := resolveControls(concat)
	if enabled == nil || *enabled != 2 {
		t.Errorf("enabled = %v, want 2: the last -e wins", enabled)
	}
	if failure == nil || *failure != 1 {
		t.Errorf("failure = %v, want 1", failure)
	}
	if backlog == nil || *backlog != 8192 {
		t.Errorf("backlog = %v, want 8192: the last -b wins", backlog)
	}
	if rateLimit == nil || *rateLimit != 8 {
		t.Errorf("rate_limit = %v, want 8", rateLimit)
	}
	if !loginuid {
		t.Error("loginuid_immutable = false, want true: presence over the stream")
	}
	if !neverTask {
		t.Error("never_task = false, want true: presence over the stream")
	}
}

func TestParseWatchRules(t *testing.T) {
	row, reason := parseRule("-w /etc/shadow -p wa -k identity")
	if reason != "" {
		t.Fatalf("reason = %q, want none", reason)
	}
	if row.Kind != kindWatch || row.Op == nil || *row.Op != opAdd {
		t.Fatalf("kind/op = %s/%v, want watch/add", row.Kind, row.Op)
	}
	if row.Path == nil || *row.Path != "etc/shadow" {
		t.Errorf("path = %v, want root-relative etc/shadow", row.Path)
	}
	if row.Perm == nil || *row.Perm != "wa" || len(row.Keys) != 1 || row.Keys[0] != "identity" {
		t.Errorf("perm/keys = %v/%v", row.Perm, row.Keys)
	}

	row, reason = parseRule("-W /etc/shadow")
	if reason != "" || row.Op == nil || *row.Op != opRemove {
		t.Fatalf("-W: reason %q, op %v, want remove", reason, row.Op)
	}

	// auditctl(8): "The only valid options when using a watch are the -p
	// and -k" — anything else is unparsed, not tolerated.
	if _, reason := parseRule("-w /etc/shadow -F path=/etc/shadow"); reason == "" {
		t.Error("a watch carrying -F was accepted; the grammar says -p and -k only")
	}
}

func TestParseSyscallRules(t *testing.T) {
	for _, order := range []string{"always,exit", "exit,always"} {
		row, reason := parseRule("-a " + order + " -F arch=b64 -S execve,execveat -F key=exec")
		if reason != "" {
			t.Fatalf("%s: reason = %q", order, reason)
		}
		if row.Action == nil || *row.Action != "always" || row.List == nil || *row.List != "exit" {
			t.Errorf("%s: action/list = %v/%v, want always/exit", order, row.Action, row.List)
		}
		if len(row.Syscalls) != 2 || row.Syscalls[0] != "execve" {
			t.Errorf("%s: syscalls = %v", order, row.Syscalls)
		}
		if len(row.Keys) != 1 || row.Keys[0] != "exec" {
			t.Errorf("%s: keys = %v, want the -F key= form typed", order, row.Keys)
		}
	}

	// -A prepends, -d removes: the op is the fact, the list is the same.
	for _, tc := range []struct {
		line string
		op   string
	}{
		{"-A never,task", opPrepend},
		{"-d always,exit -F arch=b64 -S execve", opRemove},
	} {
		row, reason := parseRule(tc.line)
		if reason != "" || row.Op == nil || *row.Op != tc.op {
			t.Errorf("%s: op = %v (reason %q), want %s", tc.line, row.Op, reason, tc.op)
		}
	}

	// `entry` is kept: auditctl rewrites it to `exit` with a warning instead
	// of failing, and a host's real rule is not this probe's parse error.
	if _, reason := parseRule("-a always,entry -S execve"); reason != "" {
		t.Errorf("the deprecated `entry` list was rejected: %q", reason)
	}

	// -F dir= and -F path= are the same published field; the operators this
	// audit does not interpret stay in `text` and change nothing.
	row, _ := parseRule("-a always,exit -F dir=/etc/ -F perm=wa -F auid!=unset -k access")
	if row.Path == nil || *row.Path != "etc/" {
		t.Errorf("dir= path = %v, want etc/", row.Path)
	}
	if row.Perm == nil || *row.Perm != "wa" {
		t.Errorf("perm = %v", row.Perm)
	}
	if len(row.Keys) != 1 || row.Keys[0] != "access" {
		t.Errorf("keys = %v", row.Keys)
	}
}

func TestParseControlRules(t *testing.T) {
	cases := []struct {
		line   string
		option string
		value  *int
		keys   int
	}{
		{"-e 2", "-e", intPtr(2), 0},
		{"-f 1", "-f", intPtr(1), 0},
		{"-b 8192", "-b", intPtr(8192), 0},
		{"-r 8", "-r", intPtr(8), 0},
		{"--backlog_wait_time 6000", "--backlog_wait_time", intPtr(6000), 0},
		{"-D", "-D", nil, 0},
		{"-D -k site", "-D", nil, 1},
		{"--loginuid-immutable", "--loginuid-immutable", nil, 0},
		{"-c", "-c", nil, 0},
		{"-i", "-i", nil, 0},
	}
	for _, tc := range cases {
		row, reason := parseRule(tc.line)
		if reason != "" {
			t.Fatalf("%s: reason = %q", tc.line, reason)
		}
		if row.Kind != kindControl || row.Op != nil {
			t.Fatalf("%s: kind/op = %s/%v, want control/nil", tc.line, row.Kind, row.Op)
		}
		if row.Control == nil || row.Control.Option != tc.option {
			t.Fatalf("%s: control = %v", tc.line, row.Control)
		}
		if !valueEquals(row.Control.Value, tc.value) {
			t.Errorf("%s: value = %v, want %v", tc.line, row.Control.Value, tc.value)
		}
		if len(row.Keys) != tc.keys {
			t.Errorf("%s: keys = %v, want %d", tc.line, row.Keys, tc.keys)
		}
	}

	// -e and -f carry 0, 1 or 2 and nothing else: a value outside is a line
	// auditctl would refuse, which is a parse error with a consequence, not
	// a tolerated rule.
	for _, bad := range []string{"-e 3", "-f -1", "-b many", "-D extra", "--loginuid-immutable yes"} {
		if _, reason := parseRule(bad); reason == "" {
			t.Errorf("%q was accepted, want a reason", bad)
		}
	}
}

func TestParseRuleRefusesTheUngrammatical(t *testing.T) {
	for _, line := range []string{
		"-F nonsense",         // no option before the first field
		"-a always -S execve", // not list,action
		"-w",                  // no path
		"-k identity",         // a key with no rule to carry it
	} {
		if _, reason := parseRule(line); reason == "" {
			t.Errorf("%q was accepted, want a reason", line)
		}
	}
}

func TestParseRulesFileKeepsLineNumbersAndDropsComments(t *testing.T) {
	rows, unparsed := parseRulesFile("etc/audit/rules.d/10-base.rules",
		"# a comment\r\n\n-D\r\n-bogus option\r\n-f 1\n")
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2 (-D and -f 1)", len(rows))
	}
	if rows[0].Text != "-D" || rows[0].Line != 3 {
		t.Errorf("rows[0] = %q line %d, want -D line 3 (comment and blank skipped, \\r dropped)", rows[0].Text, rows[0].Line)
	}
	if len(unparsed) != 1 || unparsed[0].Line != 4 || unparsed[0].Text != "-bogus option" {
		t.Fatalf("unparsed = %v", unparsed)
	}
	if unparsed[0].File != "etc/audit/rules.d/10-base.rules" {
		t.Errorf("unparsed file = %q", unparsed[0].File)
	}
}

func TestUniqueKeysSortedThenCut(t *testing.T) {
	rows := parseAll(t, map[string]string{
		"a.rules": "-w /etc/passwd -k zeta -k alpha -k zeta\n-k alone\n",
	})
	got := cutSorted(uniqueKeys(rows), maxKeys)
	if len(got) != 2 || got[0] != "alpha" || got[1] != "zeta" {
		t.Fatalf("cutSorted(uniqueKeys) = %v, want [alpha zeta]: distinct, sorted, and a key with no rule is not a key", got)
	}

	// A stream with rules but no -k is the ordinary stock-distribution case,
	// and it must still publish an array: the first real audit caught a null
	// here that no container image could produce (they hold no rules at all).
	keyless := parseAll(t, map[string]string{"a.rules": "-D\n-b 8192\n-f 1\n"})
	if empty := cutSorted(uniqueKeys(keyless), maxKeys); empty == nil {
		t.Fatal("keys is nil for a stream without -k; §6.24 says every published array is []")
	}
}

// parseAll concatenates fragments in the order given by the map's keys after
// a version sort, the way readRules does, and returns the parsed rows.
func parseAll(t *testing.T, files map[string]string) []ruleRow {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sortRuleFiles(names)
	var rows []ruleRow
	for _, name := range names {
		parsed, _ := parseRulesFile(name, files[name])
		rows = append(rows, parsed...)
	}
	return rows
}

func texts(rows []ruleRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Text
	}
	return out
}

func valueEquals(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
