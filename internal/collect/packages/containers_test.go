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
			t.Fatalf("write %s: %v", path, err)
		}
	}
	return dir
}

// fakeDocker serves the two Docker API endpoints the collector uses, over a
// unix socket inside the fixture root. Local IPC only: nothing here dials TCP,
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
// fields the collector reads. mergedDir is what the inspect call reports.
func dockerHandler(mergedDir string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"Id":     testContainerID,
			"Names":  []string{"/web"},
			"Image":  "alpine:3.19",
			"State":  "running",
			"Status": "Up 3 days",
		}})
	})
	mux.HandleFunc("/containers/"+testContainerID+"/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Name": "/web",
			"GraphDriver": map[string]any{
				"Data": map[string]string{"MergedDir": mergedDir},
			},
		})
	})
	return mux
}

func TestContainerInventory(t *testing.T) {
	dir := socketTree(t, map[string]string{
		testMergedDir + "/var/lib/dpkg/status": dpkgFixture,
	})
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Containers) != 1 {
		t.Fatalf("containers = %+v, want one", out.Containers)
	}

	c := out.Containers[0]
	if c.ID != testContainerID[:12] {
		t.Errorf("id = %q, want the 12-character short id", c.ID)
	}
	if c.Name != "web" {
		t.Errorf("name = %q, want web (the API prefixes names with /)", c.Name)
	}
	if c.Image != "alpine:3.19" || c.State != "running" {
		t.Errorf("image/state = %q/%q", c.Image, c.State)
	}
	if c.MergedDir != testMergedDir {
		t.Errorf("merged_dir = %q", c.MergedDir)
	}
	if c.Packages != 3 || c.Reason != "" {
		t.Errorf("packages = %d, reason = %q; want 3 and no reason", c.Packages, c.Reason)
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
		if rec.Container != testContainerID[:12] {
			t.Errorf("%s/%s: container = %q, want %q", rec.Manager, rec.Name, rec.Container, testContainerID[:12])
		}
		if rec.DB != testMergedDir+"/var/lib/dpkg/status" {
			t.Errorf("db = %q, want the path inside the merged dir", rec.DB)
		}
	}
}

// A container whose runtime exposes no merged root (btrfs, zfs, containerd
// only) is metadata plus a reason — never a silent gap.
func TestContainerWithoutMergedDirIsPartial(t *testing.T) {
	dir := socketTree(t, map[string]string{})
	fakeDocker(t, dir, dockerHandler(""))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if len(out.Containers) != 1 || out.Containers[0].Reason != "no readable merged dir" {
		t.Fatalf("containers = %+v", out.Containers)
	}
	if len(out.Packages) != 0 {
		t.Errorf("packages = %d, want none", len(out.Packages))
	}
	// The first problem carries the code, the sentence carries the cause.
	if !strings.Contains(res.Error.Message, "merged dir") {
		t.Errorf("message = %q, want the merged-dir explanation", res.Error.Message)
	}
}

// A merged root with no package database (distroless) is not a failure: the
// container is inventoried, the inventory is empty, and the reason says why.
func TestDistrolessContainerIsReportedNotFailed(t *testing.T) {
	dir := socketTree(t, map[string]string{})
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v); the container metadata is a complete answer", res.Status, res.Error)
	}
	if len(out.Packages) != 0 {
		t.Errorf("packages = %d, want none", len(out.Packages))
	}
	if len(out.Containers) != 1 || out.Containers[0].Reason != "no package database" {
		t.Fatalf("containers = %+v, want the distroless reason", out.Containers)
	}
	// No os-release in the image: distro is null, and the JSON says so — a
	// consumer must refuse to scan it instead of borrowing the host's distro.
	c := out.Containers[0]
	if c.Distro != nil {
		t.Errorf("distro = %+v, want null: a distroless image has no identity to report", c.Distro)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"distro":null`) {
		t.Errorf("JSON must carry the null explicitly, got %s", raw)
	}
}

// A docker socket the probe may not dial is the coverage matrix's "without
// socket access" case (SPECS.md §7). On a host with no package database at
// all the result would otherwise be `skipped`, and the only thing this run
// learned — that Docker is there and was out of reach — would be gone.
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
	defer listener.Close()
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res, _ := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
}

// The daemon's list order is not an output order: two runs must agree
// (SPECS.md §1.6), and so must the budget, which keeps a prefix of the list.
func TestContainersAreSortedByID(t *testing.T) {
	const (
		high = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		low  = "0000000000000000000000000000000000000000000000000000000000000000"
	)
	dir := socketTree(t, map[string]string{
		testMergedDir + "/var/lib/dpkg/status": dpkgFixture,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": high, "Names": []string{"/zeta"}, "Image": "a:1", "State": "running"},
			{"Id": low, "Names": []string{"/alpha"}, "Image": "b:1", "State": "exited"},
		})
	})
	for _, id := range []string{high, low} {
		id := id
		mux.HandleFunc("/containers/"+id+"/json", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Name":        "/" + id[:4],
				"GraphDriver": map[string]any{"Data": map[string]string{"MergedDir": testMergedDir}},
			})
		})
	}
	fakeDocker(t, dir, mux)

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Containers) != 2 {
		t.Fatalf("containers = %+v", out.Containers)
	}
	if out.Containers[0].ID != low[:12] || out.Containers[1].ID != high[:12] {
		t.Errorf("order = %s, %s; want the ids ascending",
			out.Containers[0].ID, out.Containers[1].ID)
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
		entries = append(entries, map[string]any{
			"Id": id, "Names": []string{fmt.Sprintf("/c%d", i)},
			"Image": "alpine:3.19", "State": "running",
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(entries)
	})
	mux.HandleFunc("/containers/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Name":        "/c",
			"GraphDriver": map[string]any{"Data": map[string]string{"MergedDir": testMergedDir}},
		})
	})
	fakeDocker(t, dir, mux)

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if len(out.Containers) != maxContainers {
		t.Errorf("containers = %d, want the %d budget", len(out.Containers), maxContainers)
	}
	if out.Containers[0].ID != ids[0][:12] {
		t.Errorf("first container = %s, want %s (the smallest id survives the cut)",
			out.Containers[0].ID, ids[0][:12])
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

// The container's distro must come from the container, never the host. The
// real layout is a symlink — /etc/os-release → /usr/lib/os-release — and fsx
// re-anchors an absolute target at the *audited* root: reading that path
// plainly reports this Alpine container as the Ubuntu host, and phase 2 would
// then namespace the container's SBOM against Ubuntu's advisories.
func TestContainerDistroIsReadInsideTheMergedRoot(t *testing.T) {
	dir := socketTree(t, map[string]string{
		// The host's identity, deliberately different, so a wrong read is loud.
		"/etc/os-release":                     "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		"/usr/lib/os-release":                 "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		testMergedDir + "/usr/lib/os-release": "ID=alpine\nVERSION_ID=\"3.21\"\n",
	})
	enginetest.Symlink(t, dir, "/usr/lib/os-release", testMergedDir+"/etc/os-release")
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Containers) != 1 {
		t.Fatalf("containers = %+v, want one", out.Containers)
	}
	d := out.Containers[0].Distro
	if d == nil || d.ID != "alpine" {
		t.Fatalf("distro = %+v, want alpine from the merged root — the host's ubuntu must never answer for a container", d)
	}
	if d.VersionID == nil || *d.VersionID != "3.21" {
		t.Errorf("version_id = %v, want 3.21", d.VersionID)
	}
}

// A relative link, and an image that says what it is but not which release:
// the ID alone names the distro, and the missing VERSION_ID must be null —
// a consumer refuses to scan what it cannot version, and "" would read like
// a version.
func TestContainerDistroHandlesRelativeLinksAndMissingVersion(t *testing.T) {
	dir := socketTree(t, map[string]string{
		testMergedDir + "/usr/lib/os-release": "ID=alpine\n",
	})
	enginetest.Symlink(t, dir, "../usr/lib/os-release", testMergedDir+"/etc/os-release")
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	d := out.Containers[0].Distro
	if d == nil || d.ID != "alpine" {
		t.Fatalf("distro = %+v, want alpine through the relative link", d)
	}
	if d.VersionID != nil {
		t.Errorf("version_id = %q, want null: the image said no VERSION_ID", *d.VersionID)
	}
}

// A crafted symlink must not make the probe read host files: the chain is
// anchored in the merged root, and a target that leaves it is refused —
// reporting nothing rather than the host's answer.
func TestContainerDistroRefusesLinksOutOfTheMergedRoot(t *testing.T) {
	dir := socketTree(t, map[string]string{
		"/etc/os-release":     "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		"/usr/lib/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
	})
	enginetest.Symlink(t, dir, "../../../../../../../../etc/os-release",
		testMergedDir+"/etc/os-release")
	fakeDocker(t, dir, dockerHandler(testMergedDir))

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if d := out.Containers[0].Distro; d != nil {
		t.Fatalf("distro = %+v, want null: that link leaves the container, and the host is not the container", d)
	}
}
