package packages

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

const (
	testDockerSocket = "/var/run/docker.sock"
	testContainerID  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testMergedDir    = "/var/lib/docker/overlay2/0123456789abcdef/merged"
)

// socketTree builds a fixture root in a short directory. A unix socket path
// is capped at 104 bytes on macOS, and t.TempDir() appends the test name —
// with the socket path on top of it, that is over the limit.
func socketTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pqsoc")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// fakeDocker serves the Docker API endpoints the collector uses, over a unix
// socket inside the fixture root. Local IPC only: nothing here dials TCP,
// which is what SPECS.md §8 asserts for the whole audit.
func fakeDocker(t *testing.T, dir string, handler http.Handler) {
	t.Helper()
	sock := filepath.Join(dir, filepath.FromSlash(testDockerSocket))
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatalf("mkdir socket dir: %v", err)
	}
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// dockerHandler answers /containers/json and /containers/{id}/json with the
// fields this collector reads: the id, and the merged directory.
func dockerHandler(mergedDir string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"Id": testContainerID,
		}})
	})
	mux.HandleFunc("/containers/"+testContainerID+"/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"GraphDriver": map[string]any{
				"Data": map[string]string{"MergedDir": mergedDir},
			},
		})
	})
	return mux
}

// The container's package databases are read inside its merged root and
// attributed to it through `packages[].container`. The inventory itself —
// names, images, posture — is §6.18's, and this collector publishes no second
// list (§6.10).
func TestContainerPackagesAreAttributedToTheContainer(t *testing.T) {
	dir := socketTree(t, map[string]string{
		testMergedDir + "/var/lib/dpkg/status": dpkgFixture,
	})
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	// The host has no package database at all: the containers are the answer,
	// and their records say which container they came from.
	got := names(out)
	want := []string{
		"dpkg/base-files@12.4+deb12u4",
		"dpkg/openssl@3.0.11-1~deb12u2",
		"dpkg/zlib1g@1:1.2.13.dfsg-1",
	}
	if !equal(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
	for _, rec := range out.Packages {
		// The full daemon id, not a prefix: it is the join key to §6.18's
		// `containers[].id`, and a consumer matching on anything shorter
		// finds nothing (or two containers sharing the prefix).
		if rec.Container != testContainerID {
			t.Errorf("%s/%s: container = %q, want the full id %q", rec.Manager, rec.Name, rec.Container, testContainerID)
		}
		if rec.DB != testMergedDir+"/var/lib/dpkg/status" {
			t.Errorf("db = %q, want the path inside the merged dir", rec.DB)
		}
	}
}

// The inventory is not published here any more: one fact, one owner
// (SPECS.md §6.10, §6.18). A consumer that wants the containers reads them
// from the `containers` collector's result.
func TestNoContainerInventoryIsPublished(t *testing.T) {
	dir := socketTree(t, map[string]string{
		testMergedDir + "/var/lib/dpkg/status": dpkgFixture,
	})
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"containers"`) {
		t.Errorf("packages still publishes a container inventory: %s", raw)
	}
}

// A container whose runtime exposes no merged root (btrfs, zfs, containerd
// only) contributes no packages, and that is incomplete package data — never a
// silent gap.
func TestContainerWithoutMergedDirIsPartial(t *testing.T) {
	dir := socketTree(t, map[string]string{})
	fakeDocker(t, dir, dockerHandler(""))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if len(out.Packages) != 0 {
		t.Errorf("packages = %d, want none", len(out.Packages))
	}
	// The first problem carries the code, the sentence carries the cause.
	if !strings.Contains(res.Error.Message, "merged dir") {
		t.Errorf("message = %q, want the merged-dir explanation", res.Error.Message)
	}
}

// A merged root with no package database (distroless) is not a failure: there
// is nothing to inventory, so the answer is `skipped` with the reason — not an
// `ok` over an empty list, and not an error either.
func TestDistrolessContainerIsNotAFailure(t *testing.T) {
	dir := socketTree(t, map[string]string{})
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, _ := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s (%v); want skipped/not_found", res.Status, res.Error)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Errorf("error = %+v, want not_found", res.Error)
	}
}

// A container socket the probe may not dial is the coverage matrix's "without
// socket access" case (SPECS.md §7). On a host with no package database at all
// the result would otherwise be `skipped`, and the only thing this run
// learned — that a runtime is there and was out of reach — would be gone.
func TestSocketDenialIsNotSwallowedByTheSkipPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects through permission bits; the case needs a normal user")
	}
	dir, err := os.MkdirTemp("", "pqsoc")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, filepath.FromSlash(testDockerSocket))
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res, _ := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
}

// A refusal from the daemon is the same degradation as a socket the probe may
// not open: the coverage matrix's permission case, not incomplete data.
func TestDockerRefusalIsPermissionDenied(t *testing.T) {
	dir := socketTree(t, map[string]string{})
	fakeDocker(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))

	res, _ := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
}

// The budget must cut the list, not the audit — and it must cut the same
// subset on every run, which is why sorting happens first.
func TestContainerBudgetStopsAtTheCap(t *testing.T) {
	dir := socketTree(t, map[string]string{})

	ids := make([]string, 0, maxContainers+1)
	entries := make([]map[string]any, 0, maxContainers+1)
	for i := 0; i <= maxContainers; i++ {
		id := fmt.Sprintf("%064x", i)
		ids = append(ids, id)
		entries = append(entries, map[string]any{"Id": id})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(entries)
	})
	mux.HandleFunc("/containers/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"GraphDriver": map[string]any{"Data": map[string]string{"MergedDir": "/nonexistent"}},
		})
	})
	fakeDocker(t, dir, mux)

	res, _ := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	// The cap is named as ours, with the count it cut.
	if !strings.Contains(res.Error.Message, fmt.Sprintf("only the first %d", maxContainers)) {
		t.Errorf("message = %q, want the budget named", res.Error.Message)
	}
	if !strings.Contains(res.Error.Message, fmt.Sprintf("%d containers", len(ids))) {
		t.Errorf("message = %q, want the total named", res.Error.Message)
	}
}

// --collect-raw-pkgdb insures the host's four text parsers, not the bytes
// inside a container's merged root: those belong to the image, and embedding
// them would multiply the envelope by the number of containers.
func TestRawPkgDBExcludesContainerDatabases(t *testing.T) {
	dir := socketTree(t, map[string]string{
		dpkgStatus:                             dpkgFixture,
		testMergedDir + "/var/lib/dpkg/status": dpkgFixture,
	})
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{RawPkgDB: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if _, ok := out.RawDBs[dpkgStatus]; !ok {
		t.Errorf("raw_dbs = %v, want the host status file", sortedKeys(out.RawDBs))
	}
	for path := range out.RawDBs {
		if strings.HasPrefix(path, "/var/lib/docker") {
			t.Errorf("raw_dbs leaked a container path: %s", path)
		}
	}
}
