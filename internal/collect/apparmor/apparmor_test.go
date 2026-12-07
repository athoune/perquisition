package apparmor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

const profileList = ` - /usr/lib/x86_64-linux-gnu/extra/profile (enforce)
 - /usr/sbin/tcpdump (enforce)
 - /var/lib/snapd/snap/demo (complain)
`

func lookup(t *testing.T) engine.Collector {
	t.Helper()
	return enginetest.Lookup(t, "apparmor")
}

// TestCompleteHost is the happy path: everything readable, so every field is
// populated and no degradation note is needed.
func TestCompleteHost(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/apparmor/parameters/enabled": "Y\n",
		"/sys/kernel/security/apparmor/profiles":  profileList,
		"/proc/self/attr/current":                 "unconfined\n",
		"/etc/apparmor.d/tcpdump":                 "",
		"/etc/apparmor.d/demo":                    "",
		// Subdirectories are not profile files: the listing must not count them.
		"/etc/apparmor.d/disable/old-profile": "",
		"/etc/apparmor.d/abstractions/base":   "",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), notes: %v", res.Status, res.Error, res.Notes)
	}

	out := res.Data.(data)
	if out.Enabled == nil || !*out.Enabled {
		t.Errorf("enabled = %v, want true", out.Enabled)
	}
	if out.Current == nil || *out.Current != "unconfined" {
		t.Errorf("current = %v", out.Current)
	}
	if out.Installed == nil || out.Installed.Files != 2 {
		t.Fatalf("installed = %+v, want 2 top-level files", out.Installed)
	}
	if out.Installed.Truncated {
		t.Error("truncated must be false for a two-file directory")
	}

	if out.Profiles == nil {
		t.Fatal("profiles must be parsed from a readable securityfs listing")
	}
	if out.Profiles.Total != 3 || out.Profiles.Enforce != 2 || out.Profiles.Complain != 1 {
		t.Errorf("profiles = %+v, want 3 total / 2 enforce / 1 complain", out.Profiles)
	}
	if out.Profiles.Lines != 3 || out.Profiles.Unparsed != 0 || len(out.Profiles.UnparsedSample) != 0 {
		t.Errorf("lines/unparsed/sample = %d/%d/%q, want 3/0 and no sample",
			out.Profiles.Lines, out.Profiles.Unparsed, out.Profiles.UnparsedSample)
	}
	want := []string{
		"/usr/lib/x86_64-linux-gnu/extra/profile",
		"/usr/sbin/tcpdump",
		"/var/lib/snapd/snap/demo",
	}
	if len(out.Profiles.List) != len(want) {
		t.Fatalf("list = %+v", out.Profiles.List)
	}
	for i, p := range out.Profiles.List {
		if p.Name != want[i] {
			t.Errorf("list[%d] = %q, want %q (the list must be sorted)", i, p.Name, want[i])
		}
	}
	if out.Profiles.List[2].Mode != "complain" {
		t.Errorf("mode = %q, want complain", out.Profiles.List[2].Mode)
	}

	// No init facts in a collector test: the service fallback must stay out,
	// so a unit test never executes a binary from the host.
	if out.Service != nil {
		t.Errorf("service = %+v, must be nil without systemd init facts", out.Service)
	}
	if out.AAStatus != nil {
		t.Error("aa-status is a fallback for an unreadable profile list, not a second source")
	}

	// A note is only allowed to describe the audited host, never the fixture
	// path this test happens to use (SPECS.md §1.6).
	if strings.Contains(enginetest.JSON(t, out), dir) {
		t.Errorf("fixture path leaked into data: %s", enginetest.JSON(t, out))
	}
}

// TestModuleNotLoaded pins the difference between "absent" and "unknown": with
// /sys/module present, a missing apparmor directory is a real "off" answer,
// and it must not trigger the aa-status fallback.
func TestModuleNotLoaded(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/loop/parameters/max_loop": "8\n",
		"/etc/apparmor.d/tcpdump":              "",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("an unloaded module is data, not a failure: %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Enabled == nil || *out.Enabled {
		t.Errorf("enabled = %v, want false", out.Enabled)
	}
	if !hasNote(res, "kernel module is not loaded") {
		t.Errorf("missing note about the unloaded module: %v", res.Notes)
	}
	if out.AAStatus != nil {
		t.Error("aa-status must not be consulted when the kernel said the module is off")
	}
	if out.Profiles != nil {
		t.Errorf("profiles = %+v, want null when the listing does not exist", out.Profiles)
	}
}

// TestNoSysIsUnknown is the discipline test: without /sys/module the collector
// must say "unknown", never "disabled". A wrong positive sends someone to a
// server at 3 a.m.
func TestNoSysIsUnknown(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/proc/self/attr/current": "unconfined\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Enabled != nil {
		t.Errorf("enabled = %v, must be null without /sys/module", out.Enabled)
	}
	if !hasNote(res, "AppArmor kernel state is unknown") {
		t.Errorf("missing note: %v", res.Notes)
	}
}

// TestProfileListRootOnly: the spec's non-root contract — status stays ok, the
// list goes null, the reason is a note (SPECS.md §6.6, §7).
func TestProfileListRootOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes; the permission branch cannot be exercised")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/apparmor/parameters/enabled": "Y\n",
		"/sys/kernel/security/apparmor/profiles":  profileList,
	})
	profiles := filepath.Join(dir, filepath.FromSlash("/sys/kernel/security/apparmor/profiles"))
	if err := os.Chmod(profiles, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("a root-only profile list must not degrade the status, got %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Profiles != nil {
		t.Errorf("profiles = %+v, want null", out.Profiles)
	}
	if !hasNote(res, "root-only") {
		t.Errorf("missing root-only note: %v", res.Notes)
	}
}

// TestOfflineKeepsOnlyConfigLevelData: in --root mode nothing runtime is even
// attempted, and /etc/apparmor.d still answers.
func TestOfflineKeepsOnlyConfigLevelData(t *testing.T) {
	// A live-looking tree: offline mode must ignore it rather than read the
	// image's fake /sys.
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/apparmor/parameters/enabled": "Y\n",
		"/sys/kernel/security/apparmor/profiles":  profileList,
		"/proc/self/attr/current":                 "unconfined\n",
		"/etc/apparmor.d/tcpdump":                 "",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Enabled != nil || out.Profiles != nil || out.Current != nil {
		t.Errorf("runtime fields must be null offline: %+v", out)
	}
	if out.Service != nil || out.AAStatus != nil {
		t.Errorf("no binary may run offline: %+v", out)
	}
	if out.Installed == nil || out.Installed.Files != 1 {
		t.Errorf("installed = %+v, the config-level half still runs offline", out.Installed)
	}
	if !hasNote(res, "offline mode") {
		t.Errorf("the result must say it degraded: %v", res.Notes)
	}
}

// TestOfflineWithNothingToRead reports the engine's offline sentence, because
// "we did not look" must be distinguishable from "AppArmor is off".
func TestOfflineWithNothingToRead(t *testing.T) {
	res := enginetest.Run(t, lookup(t), t.TempDir(), enginetest.Options{Offline: true})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeOffline {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
	if res.Error.Message != "offline mode: runtime data unavailable" {
		t.Errorf("message = %q", res.Error.Message)
	}
}

// TestEmptyTreeIsSkipped: no /sys, no /proc, no /etc means the collector has
// nothing to say — and must not say "disabled".
func TestEmptyTreeIsSkipped(t *testing.T) {
	res := enginetest.Run(t, lookup(t), t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
	if res.Data != nil {
		t.Errorf("data = %v, a skip carries no answer", res.Data)
	}
}

// TestBudgetTruncatesTheInstalledListing: one file over the budget turns the
// count into a lower bound and the status into partial/code budget_exceeded.
func TestBudgetTruncatesTheInstalledListing(t *testing.T) {
	files := make(map[string]string, maxInstalledFiles+1)
	for i := 0; i <= maxInstalledFiles; i++ {
		files[fmt.Sprintf("/etc/apparmor.d/profile-%04d", i)] = ""
	}
	dir := enginetest.Tree(t, files)

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Installed == nil || !out.Installed.Truncated {
		t.Fatalf("installed = %+v, want truncated", out.Installed)
	}
	if out.Installed.Files != maxInstalledFiles {
		t.Errorf("files = %d, want exactly the %d-file budget",
			out.Installed.Files, maxInstalledFiles)
	}
}

// TestUnparsedProfileLineDegradesAndIsNamed is issue #67's first half: a line
// the parser cannot read must be a typed count a rule can check, with the shape
// published verbatim and a status that says the counts are not the whole
// listing — never a prose note beside a confident `total`.
func TestUnparsedProfileLineDegradesAndIsNamed(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/apparmor/parameters/enabled": "Y\n",
		"/sys/kernel/security/apparmor/profiles":  "this line has no mode\n - /ok (enforce)\n",
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("got %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Profiles == nil {
		t.Fatal("profiles must be published: the listing itself was readable")
	}
	p := out.Profiles
	if p.Total != 1 || p.Unparsed != 1 || p.Lines != 2 {
		t.Errorf("total/unparsed/lines = %d/%d/%d, want 1/1/2", p.Total, p.Unparsed, p.Lines)
	}
	if len(p.UnparsedSample) != 1 || p.UnparsedSample[0] != "this line has no mode" {
		t.Errorf("unparsed_sample = %q, want the dropped line verbatim", p.UnparsedSample)
	}
	if !strings.Contains(res.Error.Message, "lower bound") {
		t.Errorf("message = %q, want the consequence on the counts named", res.Error.Message)
	}
}

// TestEveryKernelModeIsKept is issue #67's core: aa_profile_mode_names[] holds
// five words, not two, and a listing that uses the other three is a listing of
// loaded profiles, not of lines this probe failed to read. The invariant
// total+unparsed == lines is the arithmetic a rule can run.
func TestEveryKernelModeIsKept(t *testing.T) {
	const listing = ` - /usr/bin/a (enforce)
 - /usr/bin/b (complain)
 - /usr/bin/c (kill)
 - /usr/bin/d (unconfined)
 - :docker:e (user)
not a profile line
 - /usr/bin/f (enforce)
`
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/apparmor/parameters/enabled": "Y\n",
		"/sys/kernel/security/apparmor/profiles":  listing,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	out := res.Data.(data)
	if out.Profiles == nil {
		t.Fatal("profiles must be published")
	}
	p := out.Profiles
	if p.Total+p.Unparsed != p.Lines {
		t.Errorf("total+unparsed = %d+%d, lines = %d: a line is invisible",
			p.Total, p.Unparsed, p.Lines)
	}
	if p.Total != 6 || p.Unparsed != 1 || p.Lines != 7 {
		t.Errorf("total/unparsed/lines = %d/%d/%d, want 6/1/7", p.Total, p.Unparsed, p.Lines)
	}
	if p.Enforce != 2 || p.Complain != 1 {
		t.Errorf("enforce/complain = %d/%d, want 2/1", p.Enforce, p.Complain)
	}
	modes := make(map[string]string, len(p.List))
	for _, row := range p.List {
		modes[row.Name] = row.Mode
	}
	want := map[string]string{
		"/usr/bin/c": "kill",
		"/usr/bin/d": "unconfined",
		":docker:e":  "user",
	}
	for name, mode := range want {
		if modes[name] != mode {
			t.Errorf("mode of %q = %q, want %q: the profile must not be dropped",
				name, modes[name], mode)
		}
	}
	if len(p.UnparsedSample) != 1 || p.UnparsedSample[0] != "not a profile line" {
		t.Errorf("unparsed_sample = %q, want the malformed line only", p.UnparsedSample)
	}
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeParseFailed {
		t.Errorf("got %s/%v: a dropped line is a partial answer", res.Status, res.Error)
	}
}

// TestTruncatedListingIsABudgetFactNotAParseGap: our own cut ends inside a
// line, and a fragment of a line is not a line the kernel printed. Reporting it
// as unparsed would blame the host's grammar for a budget we chose (AGENTS.md,
// rule 8), and would outrank the real reason.
func TestTruncatedListingIsABudgetFactNotAParseGap(t *testing.T) {
	previous := maxProfilesBytes
	maxProfilesBytes = 60
	t.Cleanup(func() { maxProfilesBytes = previous })

	listing := " - /usr/bin/a (enforce)\n - /usr/bin/b (kill)\n - /usr/bin/c (complain)\n"
	dir := enginetest.Tree(t, map[string]string{
		"/sys/module/apparmor/parameters/enabled": "Y\n",
		"/sys/kernel/security/apparmor/profiles":  listing,
	})

	res := enginetest.Run(t, lookup(t), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	p := res.Data.(data).Profiles
	if p == nil {
		t.Fatal("profiles must be published: two lines were read")
	}
	if p.Unparsed != 0 {
		t.Errorf("unparsed = %d, want 0: the fragment is our cut, not the kernel's grammar", p.Unparsed)
	}
	if p.Total != 2 || p.Lines != 2 || p.Enforce != 1 {
		t.Errorf("total/lines/enforce = %d/%d/%d, want 2/2/1", p.Total, p.Lines, p.Enforce)
	}
	if !strings.Contains(res.Error.Message, "budget") {
		t.Errorf("message = %q, want the read budget named", res.Error.Message)
	}
}

func TestParseProfilesSortsAndCounts(t *testing.T) {
	p := parseProfiles([]byte(profileList))
	if p.Unparsed != 0 {
		t.Errorf("unparsed = %d", p.Unparsed)
	}
	if p.Total != 3 || p.Enforce != 2 || p.Complain != 1 || p.Lines != 3 {
		t.Errorf("counts = %+v", p)
	}
	if p.List[0].Name != "/usr/lib/x86_64-linux-gnu/extra/profile" {
		t.Errorf("first = %q, list must be sorted by name", p.List[0].Name)
	}

	// An empty listing is a valid answer: AppArmor up with zero profiles. Both
	// arrays are published, never null (a consumer must not special-case them).
	p = parseProfiles(nil)
	if p.Total != 0 || p.Lines != 0 || p.Unparsed != 0 || p.List == nil || p.UnparsedSample == nil {
		t.Errorf("empty listing = %+v", p)
	}
}

func TestCutModeAcceptsTheKernelVocabulary(t *testing.T) {
	cases := []struct {
		line string
		ok   bool
		name string
		mode string
	}{
		{"/usr/sbin/tcpdump (enforce)", true, "/usr/sbin/tcpdump", "enforce"},
		{"x (complain)", true, "x", "complain"},
		{"x (kill)", true, "x", "kill"},
		{"x (unconfined)", true, "x", "unconfined"},
		{"x (user)", true, "x", "user"},
		{":docker:docker-default (kill)", true, ":docker:docker-default", "kill"},
		// A word no kernel prints today is still a mode, not a parse failure:
		// publishing it verbatim is what keeps the next kernel's profiles
		// visible instead of dropped.
		{"x (something-new)", true, "x", "something-new"},
		{"x", false, "", ""},
		{"(enforce)", false, "", ""},
		{"x ()", false, "", ""},
		{"x (two words)", false, "", ""},
	}
	for _, tc := range cases {
		name, mode, ok := cutMode(tc.line)
		if ok != tc.ok || name != tc.name || mode != tc.mode {
			t.Errorf("cutMode(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.line, name, mode, ok, tc.name, tc.mode, tc.ok)
		}
	}
}

func TestParseAAStatus(t *testing.T) {
	out := "apparmor module is loaded.\n" +
		"181 profiles are loaded.\n" +
		"105 profiles are in enforce mode.\n" +
		"2 profiles are in complain mode.\n" +
		"74 profiles are in prompt mode.\n" +
		"0 profiles are in kill mode.\n" +
		"3 processes have profiles defined.\n"
	st, ok := parseAAStatus(out)
	if !ok {
		t.Fatal("expected the counts to parse")
	}
	if st.Loaded == nil || *st.Loaded != 181 {
		t.Errorf("loaded = %v", st.Loaded)
	}
	if st.Enforce == nil || *st.Enforce != 105 {
		t.Errorf("enforce = %v", st.Enforce)
	}
	if st.Complain == nil || *st.Complain != 2 {
		t.Errorf("complain = %v, want 2 and not null", st.Complain)
	}
	// The modes the two named fields do not cover must be counted, not dropped:
	// 105+2+74+0 is the loaded total, and that arithmetic is the check that
	// exposes a mode this collector forgot (issue #67).
	if st.OtherModes["prompt"] != 74 || st.OtherModes["kill"] != 0 {
		t.Errorf("other_modes = %v, want prompt 74 and kill 0", st.OtherModes)
	}
	if sum := *st.Enforce + *st.Complain + st.OtherModes["prompt"] + st.OtherModes["kill"]; sum != *st.Loaded {
		t.Errorf("enforce+complain+other = %d, loaded = %d", sum, *st.Loaded)
	}

	if _, ok := parseAAStatus("usage: aa-status\n"); ok {
		t.Error("output without counts must not parse")
	}
}

// TestMetaMatchesTheSpec: the coverage matrix (SPECS.md §7) says the collector
// runs unprivileged and works in live mode.
func TestMetaMatchesTheSpec(t *testing.T) {
	meta := lookup(t).Meta()
	if meta.Stub {
		t.Error("Stub must be gone once Collect does something")
	}
	if meta.RuntimeOnly {
		t.Error("apparmor has a config-level half (/etc/apparmor.d): it is not runtime-only")
	}
	if meta.Prerequisite || meta.Exclusive {
		t.Error("apparmor is an ordinary fan-out collector")
	}
	if meta.Summary == "" {
		t.Error("Summary is required by --list-collectors")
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
