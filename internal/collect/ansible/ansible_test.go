package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func run(t *testing.T, files map[string]string) *engine.Result {
	t.Helper()
	return enginetest.Run(t, &collector{}, enginetest.Tree(t, files), enginetest.Options{})
}

func findSignal(t *testing.T, out data, p string) signal {
	t.Helper()
	for _, s := range out.Signals {
		if s.Path == p {
			return s
		}
	}
	t.Fatalf("no signal at %s (signals: %s)", p, enginetest.JSON(t, out.Signals))
	return signal{}
}

func countSignals(out data, p string) int {
	n := 0
	for _, s := range out.Signals {
		if s.Path == p {
			n++
		}
	}
	return n
}

// A managed-file marker under /etc is the textbook high signal: complete scan,
// one signal, confidence high.
func TestMarkerInETCIsHighConfidence(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/motd":  "# This file is managed by Ansible - DO NOT EDIT MANUALLY\n",
		"/etc/hosts": "127.0.0.1 localhost\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Confidence != confidenceHigh {
		t.Fatalf("confidence = %q, want high", out.Confidence)
	}
	sig := findSignal(t, out, "/etc/motd")
	if sig.Type != signalMarker || sig.Weight != weightHigh {
		t.Fatalf("signal = %+v, want a high-weight marker", sig)
	}
	if !strings.Contains(sig.Evidence, "managed by Ansible") {
		t.Fatalf("evidence = %q, want the matched marker", sig.Evidence)
	}
	if out.ScanBudget.FilesScanned < 2 {
		t.Fatalf("files_scanned = %d, want both files of the fixture", out.ScanBudget.FilesScanned)
	}
	if out.ScanBudget.Truncated {
		t.Fatal("a two-file fixture must not exhaust any budget")
	}
}

// The layout signals of SPECS.md §6.12 outrank the generic file-name signal:
// /etc/ansible/ansible.cfg is reported once, as the high signal it is.
func TestETCAnsibleLayoutWinsOverTheGenericConfigSignal(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/ansible/hosts":       "[all]\n",
		"/etc/ansible/ansible.cfg": "[defaults]\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Confidence != confidenceHigh {
		t.Fatalf("confidence = %q, want high", out.Confidence)
	}
	findSignal(t, out, "/etc/ansible")
	sig := findSignal(t, out, "/etc/ansible/ansible.cfg")
	if sig.Type != signalETC || sig.Weight != weightHigh {
		t.Fatalf("signal = %+v, want the high layout signal", sig)
	}
	if n := countSignals(out, "/etc/ansible/ansible.cfg"); n != 1 {
		t.Fatalf("%d signals for one path, want 1: %s", n, enginetest.JSON(t, out.Signals))
	}
}

// Custom facts written by a playbook are as strong as the layout itself.
func TestPersistedFactsAreHighSignals(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/ansible/facts.d/host.fact": "{\"ansible_local\": {}}\n",
	})
	out := res.Data.(data)
	if out.Confidence != confidenceHigh {
		t.Fatalf("confidence = %q, want high", out.Confidence)
	}
	sig := findSignal(t, out, "/etc/ansible/facts.d/host.fact")
	if sig.Type != signalFacts || sig.Weight != weightHigh {
		t.Fatalf("signal = %+v, want a high-weight facts signal", sig)
	}
}

// /home is listed one level and never walked; ~/.ansible there is medium
// evidence (SPECS.md §6.12).
func TestHomeAnsibleDirectoryIsMediumEvidence(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/hosts":                     "127.0.0.1 localhost\n",
		"/home/alice/.ansible/inventory": "host1 ansible_host=10.0.0.1\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Confidence != confidenceMedium {
		t.Fatalf("confidence = %q, want medium (only ~/.ansible evidence)", out.Confidence)
	}
	sig := findSignal(t, out, "/home/alice/.ansible")
	if sig.Type != signalUser || sig.Weight != weightMedium {
		t.Fatalf("signal = %+v, want a medium-weight user_dir signal", sig)
	}
}

// ansible.cfg and *.retry outside the /etc/ansible layout are medium on their
// own: plenty of repositories ship an ansible.cfg without managing the host.
func TestLooseConfigAndRetryFilesAreMediumEvidence(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/proj/ansible.cfg":  "[defaults]\ninventory = hosts\n",
		"/etc/proj/deploy.retry": "failed=[host1]\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Confidence != confidenceMedium {
		t.Fatalf("confidence = %q, want medium", out.Confidence)
	}
	if sig := findSignal(t, out, "/etc/proj/ansible.cfg"); sig.Type != signalConfig {
		t.Fatalf("signal = %+v, want config_file", sig)
	}
	if sig := findSignal(t, out, "/etc/proj/deploy.retry"); sig.Type != signalRetry {
		t.Fatalf("signal = %+v, want retry_file", sig)
	}
}

// The empty tree is the conformance case, and the one where a lazy answer
// would lie: there is no /etc at all, so the collector degrades explicitly
// (partial, not_found) and scores the verdict low instead of pretending a
// complete scan found nothing.
func TestEmptyTreeDegradesInsteadOfClaimingAbsence(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want partial/not_found", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Confidence != confidenceLow {
		t.Fatalf("confidence = %q, want low: without /etc nothing was actually looked at", out.Confidence)
	}
	if out.Signals == nil {
		t.Fatal("signals must be [], not null: an empty answer is a fact")
	}
	if !strings.Contains(enginetest.JSON(t, out), `"signals": []`) {
		t.Fatalf("signals must marshal as an empty array: %s", enginetest.JSON(t, out))
	}
	if out.ScanBudget.Truncated {
		t.Fatal("an empty tree exhausts nothing")
	}
}

// The other end of the confidence scale: /etc exists, was scanned to the end,
// and holds no signal at all — that is confidence "none", not "low".
func TestCompleteScanWithoutEvidenceIsConfidenceNone(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/hosts":           "127.0.0.1 localhost\n",
		"/etc/motd":            "welcome\n",
		"/etc/ssh/sshd_config": "PermitRootLogin no\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Confidence != confidenceNone {
		t.Fatalf("confidence = %q, want none: complete scan, no evidence", out.Confidence)
	}
	if out.ScanBudget.FilesScanned != 3 {
		t.Fatalf("files_scanned = %d, want 3", out.ScanBudget.FilesScanned)
	}
}

// A directory the probe cannot list is a place a marker could hide: the
// result is partial with a permission code, and confidence drops to low
// because even the absence claim is now weak (SPECS.md §7, "non-root").
func TestUnreadableDirectoryMakesTheScanPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory; the permission path needs a non-root runner")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/locked/secret.conf": "# managed somehow\n",
	})
	locked := filepath.Join(dir, "etc", "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// Restore before t.TempDir's cleanup runs: RemoveAll needs to list it.
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.ScanBudget.DirsUnreadable == 0 {
		t.Fatal("the unreadable directory must appear in the scan budget")
	}
	if out.Confidence != confidenceLow {
		t.Fatalf("confidence = %q, want low: nothing found, nothing fully looked at", out.Confidence)
	}
	if len(res.Notes) == 0 {
		t.Fatal("an unexplained partial is a silent gap (SPECS.md §1.3)")
	}
}

// Hitting the match budget stops the scan: the collector says so with
// budget_exceeded instead of quietly reporting fewer signals than exist.
func TestMatchBudgetExhaustionIsPartial(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 105; i++ {
		files[fmt.Sprintf("/etc/f%03d.conf", i)] = "# This file is managed by Ansible\n"
	}
	res := run(t, files)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	out := res.Data.(data)
	if !out.ScanBudget.Truncated || out.ScanBudget.Matches != 100 {
		t.Fatalf("budget = %+v, want truncated with exactly 100 matches", out.ScanBudget)
	}
	if len(out.Signals) != 100 {
		t.Fatalf("%d signals, want the cap of 100", len(out.Signals))
	}
	if out.Confidence != confidenceHigh {
		t.Fatalf("confidence = %q: positive evidence stays high even when the scan is cut", out.Confidence)
	}
}

// Files below max_depth are pruned by design, not by failure: they are
// counted, and the result stays ok.
func TestDepthBudgetPrunesWithoutFailing(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/a/b/c/d/e/f/g/deep.conf": "# This file is managed by Ansible\n",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.ScanBudget.FilesScanned != 0 {
		t.Fatalf("files_scanned = %d, want 0: the file is beyond max_depth", out.ScanBudget.FilesScanned)
	}
	if out.ScanBudget.EntriesPruned == 0 {
		t.Fatal("pruned entries must be visible in the scan budget")
	}
	if out.Confidence != confidenceNone {
		t.Fatalf("confidence = %q, want none: pruned means not scanned, not found", out.Confidence)
	}
}

// Only text files are scanned: a marker inside a binary blob is noise, and
// the blob is reported as skipped rather than silently ignored.
func TestBinaryFileIsNotScanned(t *testing.T) {
	res := run(t, map[string]string{
		"/etc/blob": "This file is managed by Ansible\x00\x01binary",
	})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	out := res.Data.(data)
	if len(out.Signals) != 0 {
		t.Fatalf("binary content must not produce a marker signal: %s", enginetest.JSON(t, out.Signals))
	}
	if out.ScanBudget.FilesSkipped != 1 || out.ScanBudget.FilesScanned != 0 {
		t.Fatalf("budget = %+v, want one skipped and nothing scanned", out.ScanBudget)
	}
}
