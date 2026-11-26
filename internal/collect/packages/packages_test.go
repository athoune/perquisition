package packages

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// dpkgFixture is a small but complete /var/lib/dpkg/status: three stanzas, a
// folded Description, a Source field with and without a version, and an epoch
// folded into the version (dpkg's way — there is no separate epoch field).
const dpkgFixture = `Package: base-files
Status: install ok installed
Version: 12.4+deb12u4
Architecture: amd64
Source: base-files

Package: openssl
Status: install ok installed
Version: 3.0.11-1~deb12u2
Architecture: amd64
Description: Secure Sockets Layer toolkit
 and its folded second line

Package: zlib1g
Status: install ok installed
Version: 1:1.2.13.dfsg-1
Architecture: amd64
Source: zlib1g (1:1.2.13.dfsg-1)
`

// collect runs the collector against a fixture tree and returns the payload.
func collect(t *testing.T, dir string, opts enginetest.Options) (*engine.Result, *data) {
	t.Helper()
	res := enginetest.Run(t, enginetest.Lookup(t, "packages"), dir, opts)
	if res.Data == nil {
		return res, nil
	}
	out, ok := res.Data.(*data)
	if !ok {
		t.Fatalf("data is %T, want *data", res.Data)
	}
	return res, out
}

// sourceOf returns the probe entry for one manager. Looking it up by name
// keeps the tests from pinning the order of the spec's source table.
func sourceOf(out *data, manager string) (source, bool) {
	for _, s := range out.Sources {
		if s.Manager == manager {
			return s, true
		}
	}
	return source{}, false
}

// names returns "manager/name@version" for every record, in output order.
// A null version renders as "<null>": it is a fact of the entry, not a gap in
// the test's expectation.
func names(out *data) []string {
	got := make([]string, 0, len(out.Packages))
	for _, rec := range out.Packages {
		v := "<null>"
		if rec.Version != nil {
			v = *rec.Version
		}
		got = append(got, rec.Manager+"/"+rec.Name+"@"+v)
	}
	return got
}

func TestDPKGInventory(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{dpkgStatus: dpkgFixture})

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	want := []string{
		"dpkg/base-files@12.4+deb12u4",
		"dpkg/openssl@3.0.11-1~deb12u2",
		"dpkg/zlib1g@1:1.2.13.dfsg-1",
	}
	got := names(out)
	if len(got) != len(want) {
		t.Fatalf("got %d records %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d = %s, want %s", i, got[i], want[i])
		}
	}

	// openssl has no Source field: the binary package is its own source.
	openssl := out.Packages[1]
	if openssl.Source == nil || *openssl.Source != "openssl" {
		t.Errorf("openssl source = %v, want openssl", openssl.Source)
	}
	if openssl.SourceVersion == nil || *openssl.SourceVersion != "3.0.11-1~deb12u2" {
		t.Errorf("openssl source_version = %v", openssl.SourceVersion)
	}
	if openssl.Epoch != nil || openssl.Release != nil {
		t.Errorf("dpkg must not report epoch/release: %v %v", openssl.Epoch, openssl.Release)
	}
	if openssl.Status != "install ok installed" {
		t.Errorf("status = %q", openssl.Status)
	}

	// zlib1g carries an explicit source version.
	zlib := out.Packages[2]
	if zlib.Source == nil || *zlib.Source != "zlib1g" {
		t.Errorf("zlib1g source = %v", zlib.Source)
	}
	if zlib.SourceVersion == nil || *zlib.SourceVersion != "1:1.2.13.dfsg-1" {
		t.Errorf("zlib1g source_version = %v", zlib.SourceVersion)
	}

	// The folded description must not have broken the stanza boundary.
	if len(out.Sources) != len(scans) {
		t.Fatalf("sources = %d, want %d", len(out.Sources), len(scans))
	}
	dpkg, _ := sourceOf(out, "dpkg")
	if !dpkg.Found || dpkg.Count != 3 || dpkg.Tally == nil || *dpkg.Tally != 3 {
		t.Errorf("dpkg source = %+v, want found with count and tally of 3", dpkg)
	}
	for _, s := range out.Sources[1:] {
		if s.Found {
			t.Errorf("%s: found=true on a host with no such database", s.Manager)
		}
	}
}

func TestNoPackageDatabaseIsSkipped(t *testing.T) {
	res, out := collect(t, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusSkipped || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v, want skipped/not_found", res.Status, res.Error)
	}
	if out != nil {
		t.Error("a skipped collector must carry no data (SPECS.md §3)")
	}
}

// A stanza with a `Status:` but no `Package:` has no name, is dropped by the
// parser, and the `Status:` tally is what notices. The two counts come from
// different code paths, so a parser that silently drops a package cannot
// produce an `ok` (SPECS.md §6.10).
func TestTallyMismatchIsPartial(t *testing.T) {
	fixture := `Package: openssl
Status: install ok installed
Version: 3.0.11
Architecture: amd64

Status: install ok installed
Architecture: amd64
`
	dir := enginetest.Tree(t, map[string]string{dpkgStatus: fixture})

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("code = %s, want parse_error", res.Error.Code)
	}
	if len(out.Packages) != 1 {
		t.Errorf("records = %d, want 1: the nameless stanza is dropped and the tally reports it",
			len(out.Packages))
	}
	if res.Error.Message == "" {
		t.Error("a partial result must explain itself")
	}
}

// A truncated status file is an unknown inventory, not a smaller one.
func TestTruncatedStatusIsPartial(t *testing.T) {
	defer func(prev int64) { maxDBFile = prev }(maxDBFile)
	maxDBFile = 64

	dir := enginetest.Tree(t, map[string]string{dpkgStatus: dpkgFixture})
	res, out := collect(t, dir, enginetest.Options{})

	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if len(out.Packages) != 0 {
		t.Errorf("a truncated database must not be parsed: got %d records", len(out.Packages))
	}
}

func TestRawPkgDBRoundTrip(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{dpkgStatus: dpkgFixture})

	res, out := collect(t, dir, enginetest.Options{RawPkgDB: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	encoded, ok := out.RawDBs[dpkgStatus]
	if !ok {
		t.Fatalf("raw_dbs = %v, want %s", out.RawDBs, dpkgStatus)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("raw_dbs is not base64: %v", err)
	}
	if string(raw) != dpkgFixture {
		t.Error("the raw database does not round-trip to the bytes on disk")
	}
	if len(out.RawDBsSkipped) != 0 {
		t.Errorf("raw_dbs_skipped = %v, want none", out.RawDBsSkipped)
	}
}

// Without the flag nothing is embedded: the envelope stays small by default.
func TestNoRawDBWithoutTheFlag(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{dpkgStatus: dpkgFixture})

	_, out := collect(t, dir, enginetest.Options{})
	if len(out.RawDBs) != 0 || len(out.RawDBsSkipped) != 0 {
		t.Errorf("raw_dbs = %v, raw_dbs_skipped = %v; want both empty", out.RawDBs, out.RawDBsSkipped)
	}
}

func TestExportRawBudgets(t *testing.T) {
	raw := map[string][]byte{
		"/a": []byte("0123456789"),
		"/b": []byte("0123456789"),
		"/c": []byte("01234567890123456789"), // over the per-file cap
	}

	encoded, skipped := exportRaw(raw, 10, 32)
	if len(encoded) != 2 {
		t.Fatalf("encoded %d files, want 2: %v", len(encoded), encoded)
	}
	if len(skipped) != 1 || skipped[0].Path != "/c" {
		t.Fatalf("skipped = %+v, want /c over the per-file budget", skipped)
	}
	if _, err := base64.StdEncoding.DecodeString(encoded["/a"]); err != nil {
		t.Errorf("not base64: %v", err)
	}

	// The total cap cuts the next file rather than growing the envelope.
	encoded, skipped = exportRaw(raw, 10, 15)
	if len(encoded) != 1 || len(skipped) != 2 {
		t.Fatalf("total budget: encoded %d, skipped %d; want 1 and 2", len(encoded), len(skipped))
	}
	// Sorted keys: the same file is dropped on every run (SPECS.md §1.6).
	if skipped[0].Path != "/b" || skipped[1].Path != "/c" {
		t.Errorf("skipped order = %+v, want /b then /c", skipped)
	}
}

// Same input, same bytes: the audit is diffable (SPECS.md §1.6).
func TestDeterministicOutput(t *testing.T) {
	files := map[string]string{
		dpkgStatus:   dpkgFixture,
		apkInstalled: apkFixture,
	}
	for path, body := range pacmanDirFixture() {
		files[path] = body
	}
	for path, body := range gentooDirFixture() {
		files[path] = body
	}
	dir := enginetest.Tree(t, files)

	_, first := collect(t, dir, enginetest.Options{})
	_, second := collect(t, dir, enginetest.Options{})

	if a, b := enginetest.JSON(t, first), enginetest.JSON(t, second); a != b {
		t.Errorf("two runs differ:\n%s\n---\n%s", a, b)
	}
}

// Offline mode reaches for the socket only when the audited tree has one: a
// mounted image without Docker has nothing to say about containers.
func TestOfflineModeNotesTheSkippedContainerPart(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		dpkgStatus:             dpkgFixture,
		"/var/run/docker.sock": "not a socket, but present",
	})

	res, _ := collect(t, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v); the host inventory is config-level", res.Status, res.Error)
	}
	if !hasNoteContaining(res, "offline mode") {
		t.Errorf("notes = %+v, want the offline-mode explanation", res.Notes)
	}
}

func TestSocketWithoutDaemonIsANoteNotAProblem(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		dpkgStatus:             dpkgFixture,
		"/var/run/docker.sock": "stale socket file",
	})

	res, _ := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v); a stale socket must not degrade the host inventory",
			res.Status, res.Error)
	}
	if !hasNoteContaining(res, "docker socket") {
		t.Errorf("notes = %+v, want the stale-socket note", res.Notes)
	}
}

func hasNoteContaining(res *engine.Result, needle string) bool {
	for _, n := range res.Notes {
		if strings.Contains(n.Message, needle) {
			return true
		}
	}
	return false
}

// writeTree materialises a fixture with binary content (the rpm database).
func writeTree(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, body, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	return dir
}

// A denial and an absent database are different answers: one is a degradation
// the local phase must surface, the other is "not this distro" (SPECS.md §7).
func TestReadProblemClassifiesFailures(t *testing.T) {
	denied := readProblem("/var/lib/dpkg/status",
		&fs.PathError{Op: "open", Path: "/var/lib/dpkg/status", Err: fs.ErrPermission})
	if denied.code != engine.CodePermission {
		t.Errorf("code = %s, want permission_denied", denied.code)
	}
	if denied.message != "cannot read /var/lib/dpkg/status: permission denied" {
		t.Errorf("message = %q (the path must appear once)", denied.message)
	}

	broken := readProblem("/x", &fs.PathError{Op: "read", Path: "/x", Err: errors.New("i/o error")})
	if broken.code != engine.CodeIncomplete {
		t.Errorf("code = %s, want incomplete_data", broken.code)
	}

	missing := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrNotExist}
	if !absentDB(missing) {
		t.Error("an absent database is not a problem")
	}
	if absentDB(&fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}) {
		t.Error("a denial must not read as an absent database")
	}
}

// The §7 non-root row, end to end: a status file the probe cannot open is a
// permission problem, not an absent database and not an empty inventory.
func TestUnreadableStatusIsPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads through permission bits; the case needs a normal user")
	}
	dir := enginetest.Tree(t, map[string]string{dpkgStatus: dpkgFixture})
	if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(dpkgStatus)), 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if len(out.Packages) != 0 {
		t.Errorf("records = %d, want none: nothing could be read", len(out.Packages))
	}
	dpkg, _ := sourceOf(out, "dpkg")
	if !dpkg.Found {
		t.Error("the database exists; found must be true even when it is unreadable")
	}
}

// The exact case a real host reported: 974 `Status:` fences against 972
// records, because two entries dpkg writes on purpose — `install ok
// not-installed`, no `Version:` line, a foreign architecture never unpacked —
// were refused by our own policy. They are entries, not damage: keeping them
// with a null version makes the tally agree and the audit `ok`.
func TestDPKGKeepsEntriesWithoutAVersion(t *testing.T) {
	fixture := dpkgFixture + `
Package: docker-buildx
Status: install ok not-installed
Priority: optional
Section: admin
Architecture: arm64

Package: docker-compose-v2
Status: install ok not-installed
Priority: optional
Section: admin
Architecture: arm64
`
	dir := enginetest.Tree(t, map[string]string{dpkgStatus: fixture})

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v): these entries are dpkg following the format, not damage",
			res.Status, res.Error)
	}
	dpkg, ok := sourceOf(out, "dpkg")
	if !ok || dpkg.Tally == nil {
		t.Fatalf("dpkg source = %+v", dpkg)
	}
	if dpkg.Count != 5 || *dpkg.Tally != 5 {
		t.Errorf("count = %d tally = %d, want 5 and 5: parsed and declared must agree",
			dpkg.Count, *dpkg.Tally)
	}

	var nulls []string
	for _, rec := range out.Packages {
		if rec.Version != nil {
			continue
		}
		nulls = append(nulls, rec.Name)
		if rec.Status != "install ok not-installed" {
			t.Errorf("%s status = %q, want the entry dpkg reported", rec.Name, rec.Status)
		}
	}
	if want := "docker-buildx,docker-compose-v2"; strings.Join(nulls, ",") != want {
		t.Errorf("null versions = %q, want %s", strings.Join(nulls, ","), want)
	}

	raw, err := json.Marshal(out.Packages)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"version":null`) {
		t.Errorf("a missing version must be null in JSON, got %s", raw)
	}
}
