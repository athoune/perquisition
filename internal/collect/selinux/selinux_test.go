package selinux

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

const configEnforcing = `# /etc/selinux/config
SELINUX=enforcing
SELINUXTYPE=targeted
`

const cmdlineLine = "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro selinux=1 security=selinux\n"

// dataOf asserts the payload type once so every test reads a typed value.
func dataOf(t *testing.T, res *engine.Result) data {
	t.Helper()
	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("payload is %T, want data", res.Data)
	}
	return out
}

func hasNote(res *engine.Result, sub string) bool {
	for _, n := range res.Notes {
		if strings.Contains(n.Message, sub) {
			return true
		}
	}
	return false
}

func TestEnforcingHostReportsFullState(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/fs/selinux/enforce":    "1\n",
		"/sys/fs/selinux/policyvers": "33\n",
		"/etc/selinux/config":        configEnforcing,
		"/proc/cmdline":              cmdlineLine,
		"/proc/self/attr/current":    "unconfined_u:unconfined_r:unconfined_t:s0\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.State != stateEnforcing {
		t.Errorf("state = %q, want enforcing", out.State)
	}
	if out.Active == nil || !*out.Active {
		t.Errorf("active = %v, want true", out.Active)
	}
	if out.Mode == nil || *out.Mode != stateEnforcing {
		t.Errorf("mode = %v, want enforcing", out.Mode)
	}
	if out.Config == nil || out.Config.Selinux == nil || *out.Config.Selinux != "enforcing" {
		t.Errorf("config = %+v", out.Config)
	}
	if out.Config == nil || out.Config.SelinuxType == nil || *out.Config.SelinuxType != "targeted" {
		t.Errorf("selinux_type = %+v", out.Config)
	}
	if out.Cmdline == nil || out.Cmdline.Selinux == nil || *out.Cmdline.Selinux != "1" {
		t.Errorf("cmdline = %+v", out.Cmdline)
	}
	if out.Cmdline == nil || out.Cmdline.Security == nil || *out.Cmdline.Security != "selinux" {
		t.Errorf("security = %+v", out.Cmdline)
	}
	if out.PolicyVersion == nil || *out.PolicyVersion != 33 {
		t.Errorf("policyvers = %v, want 33", out.PolicyVersion)
	}
	if out.SelfContext == nil || !strings.HasPrefix(*out.SelfContext, "unconfined_u:") {
		t.Errorf("self context = %v", out.SelfContext)
	}
	if len(res.Notes) != 0 {
		t.Errorf("unexpected notes on a healthy host: %v", res.Notes)
	}
}

func TestPermissiveModeWithConfigMismatchIsANote(t *testing.T) {
	// The host runs permissive while the config asks for enforcing: a real,
	// common state after `setenforce 0`-style incidents. Report the running
	// kernel as the truth and the disagreement as a note — never average them.
	dir := enginetest.Tree(t, map[string]string{
		"/sys/fs/selinux/enforce": "0\n",
		"/etc/selinux/config":     configEnforcing,
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.State != statePermissive {
		t.Errorf("state = %q, want permissive (the running kernel wins)", out.State)
	}
	if !hasNote(res, "SELINUX=enforcing but the kernel is permissive") {
		t.Errorf("missing mismatch note: %v", res.Notes)
	}
}

func TestDisabledHostIsAFactNotAGuess(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/selinux/config": "# SELINUX= can take one of these three values:\n" +
			"SELINUX=disabled\nSELINUXTYPE=targeted\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.State != stateDisabled {
		t.Errorf("state = %q, want disabled", out.State)
	}
	if out.Active == nil || *out.Active {
		t.Errorf("active = %v, want false", out.Active)
	}
	if out.Mode != nil {
		t.Errorf("mode = %v, want null without selinuxfs", out.Mode)
	}
	if out.PolicyVersion != nil {
		t.Errorf("policy_version = %v, want null", out.PolicyVersion)
	}
}

func TestConfiguredButNotBootedIsItsOwnState(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/selinux/config": configEnforcing,
		"/proc/cmdline":       "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro selinux=0\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.State != stateNotBooted {
		t.Errorf("state = %q, want not_booted (distinct from disabled)", out.State)
	}
	if !hasNote(res, "selinux=0") {
		t.Errorf("missing note quoting the kernel parameter: %v", res.Notes)
	}
	if !hasNote(res, "requests SELINUX=enforcing") {
		t.Errorf("missing note about config/kernel disagreement: %v", res.Notes)
	}
}

func TestHostWithoutSELinuxIsSkippedNotFailed(t *testing.T) {
	// A Debian/AppArmor host: no selinuxfs, no config, an AppArmor cmdline.
	// security=apparmor is not evidence in either direction.
	dir := enginetest.Tree(t, map[string]string{
		"/proc/cmdline":           "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro security=apparmor\n",
		"/proc/self/attr/current": "unconfined\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s (%v), want skipped", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeNotFound {
		t.Errorf("code = %s, want not_found", res.Error.Code)
	}
	if res.Data != nil {
		t.Errorf("payload = %v, want null on a skip", res.Data)
	}
}

func TestEmptyRootDegradesExplicitly(t *testing.T) {
	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), "", enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s (%v), want skipped", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeNotFound {
		t.Errorf("code = %s, want not_found", res.Error.Code)
	}
}

func TestMountedSelinuxfsWithoutEnforceIsPartial(t *testing.T) {
	// selinuxfs mounted but the mode file unreadable: usable data exists, the
	// answer is incomplete, so partial — never a confident "unknown".
	dir := enginetest.Tree(t, map[string]string{
		"/sys/fs/selinux/policyvers": "33\n",
		"/etc/selinux/config":        configEnforcing,
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s (%v), want partial", res.Status, res.Error)
	}
	if res.Error.Code != engine.CodeIncomplete {
		t.Errorf("code = %s, want incomplete_data", res.Error.Code)
	}

	out := dataOf(t, res)
	if out.State != stateUnknown {
		t.Errorf("state = %q, want unknown", out.State)
	}
	if out.PolicyVersion == nil || *out.PolicyVersion != 33 {
		t.Errorf("policyvers = %v, want 33 anyway", out.PolicyVersion)
	}
}

func TestOfflineImageNeverClaimsNotBooted(t *testing.T) {
	// An offline image has no selinuxfs to see. Absence of /sys in the image
	// says nothing about the kernel that booted it: state must be unknown,
	// active must be null — never false, never not_booted.
	dir := enginetest.Tree(t, map[string]string{
		"/etc/selinux/config": configEnforcing,
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.State != stateUnknown {
		t.Errorf("state = %q, want unknown offline", out.State)
	}
	if out.Active != nil {
		t.Errorf("active = %v, want null offline (mounts are invisible)", *out.Active)
	}
	if !hasNote(res, "offline mode") {
		t.Errorf("missing offline note: %v", res.Notes)
	}
}

func TestOfflineImageWithDisabledConfigStillAnswers(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/selinux/config": "SELINUX=disabled\nSELINUXTYPE=targeted\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.State != stateDisabled {
		t.Errorf("state = %q, want disabled (config is authoritative for disabled)", out.State)
	}
}

// /proc/self/attr/current is NUL-terminated on a real host (measured on Rocky
// 10, kernel 6.12): the trailing byte is not whitespace, so TrimSpace alone
// published it, and no hand-written fixture had ever carried one.
func TestSelfContextKeepsNoNul(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/fs/selinux/enforce": "1\n",
		"/proc/self/attr/current": "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\x00",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	got := dataOf(t, res).SelfContext
	if got == nil {
		t.Fatal("self_context = nil, want the running context")
	}
	if strings.ContainsRune(*got, 0) {
		t.Errorf("self_context = %q, want no NUL byte in the value", *got)
	}
	if want := "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"; *got != want {
		t.Errorf("self_context = %q, want %q", *got, want)
	}
}

func TestEmptySelfContextIsNull(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/sys/fs/selinux/enforce": "1\n",
		"/proc/self/attr/current": "   \n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if out := dataOf(t, res); out.SelfContext != nil {
		t.Errorf("self_context = %q, want null for an empty file", *out.SelfContext)
	}
}

func TestParseConfigIgnoresCommentsAndUnknownKeys(t *testing.T) {
	cfg := parseConfig("# comment\nSELINUX = permissive\nSELINUXTYPE='mls'\nFOO=bar\nnosplit\n")
	if cfg.Selinux == nil || *cfg.Selinux != "permissive" {
		t.Errorf("selinux = %v", cfg.Selinux)
	}
	if cfg.SelinuxType == nil || *cfg.SelinuxType != "'mls'" {
		// Verbatim is deliberate: the probe reports what the file says, it
		// does not reinterpret policy names.
		t.Errorf("selinux_type = %v", cfg.SelinuxType)
	}
}

func TestParseCmdlineFindsSelinuxFlags(t *testing.T) {
	cl := parseCmdline("root=/dev/sda1 quiet security=selinux selinux=1")
	if cl == nil || cl.Selinux == nil || *cl.Selinux != "1" {
		t.Errorf("cmdline = %+v", cl)
	}
	if cl.Security == nil || *cl.Security != "selinux" {
		t.Errorf("security = %+v", cl)
	}
	if parseCmdline("root=/dev/sda1 ro") != nil {
		t.Error("a line without selinux parameters must yield null")
	}
}

// /proc/cmdline and /proc/self/attr/current belong to a running kernel. In an
// offline image they describe the machine that built the image, so they are
// not read at all — and the result says so instead of leaving two nulls that
// read like "the kernel had no SELinux parameter".
func TestOfflineDoesNotReadRuntimeProc(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/selinux/config":     configEnforcing,
		"/proc/cmdline":           cmdlineLine,
		"/proc/self/attr/current": "system_u:system_r:kernel_t:s0\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "selinux"), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out := dataOf(t, res)
	if out.Cmdline != nil {
		t.Errorf("cmdline = %+v, want null: an image has no boot line", out.Cmdline)
	}
	if out.SelfContext != nil {
		t.Errorf("self_context = %q, want null offline", *out.SelfContext)
	}
	if !hasNote(res, "describe a running kernel") {
		t.Errorf("the skip must be explained, got %v", res.Notes)
	}
	if out.State != stateUnknown {
		t.Errorf("state = %q, want unknown", out.State)
	}
}
