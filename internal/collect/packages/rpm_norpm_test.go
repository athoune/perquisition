//go:build norpm

package packages

import (
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// An rpm host audited by a `-tags norpm` build must not look like a host with
// no packages. The database is found, the read is refused, and the status
// names the reason — which is the whole difference between "nothing here" and
// "this build cannot look here".
func TestNORPMBuildReportsUnsupported(t *testing.T) {
	dir := writeTree(t, map[string][]byte{
		"/var/lib/rpm/rpmdb.sqlite": []byte("SQLite format 3\x00 not really"),
	})

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeUnsupported {
		t.Fatalf("got %s/%v, want partial/unsupported", res.Status, res.Error)
	}
	if len(out.Packages) != 0 {
		t.Errorf("packages = %d, want none: this build reads no rpm database", len(out.Packages))
	}
	if !strings.Contains(res.Error.Message, "norpm") {
		t.Errorf("message = %q, want the rebuild hint", res.Error.Message)
	}
	rpm, _ := sourceOf(out, "rpm")
	if !rpm.Found {
		t.Error("the rpm database is present and must be reported as found")
	}
}

// Without an rpm database the build is silent about rpm, like any other host
// where the manager is simply not installed.
func TestNORPMBuildWithoutRPMDatabase(t *testing.T) {
	res, _ := collect(t, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want skipped/not_found", res.Status, res.Error)
	}
}
