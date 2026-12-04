package provenance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// dpkgStatusBody is a small but complete dpkg state: one installed package, one
// held package (a held package is installed and must be attributed), and one
// removed-but-not-purged package whose file list survives.
const dpkgStatusBody = `Package: nginx
Status: install ok installed
Architecture: amd64
Version: 1.22.1-9
Source: nginx
Description: small, powerful, scalable web server

Package: mawk
Status: hold ok installed
Architecture: amd64
Version: 1.3.4.20200120-3
Description: pattern scanning and text processing language

Package: oldapp
Status: deinstall ok config-files
Architecture: amd64
Version: 0.9
Description: removed but not purged
`

func dpkgFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	if files == nil {
		files = map[string]string{}
	}
	files[dpkgStatus] = dpkgStatusBody
	files[dpkgInfoDir+"/nginx.list"] = "/.\n/usr/sbin\n/usr/sbin/nginx\n/usr/share/nginx\n"
	files[dpkgInfoDir+"/mawk.list"] = "/.\n/usr/bin\n/usr/bin/mawk\n"
	files[dpkgInfoDir+"/oldapp.list"] = "/.\n/opt\n/opt/app\n/opt/app/bin\n/opt/app/bin/app\n"
	return enginetest.Tree(t, files)
}

func TestPackageOwnedProcessIsAttributed(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "binary",
	})
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})

	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v); want ok", res.Status, res.Error)
	}
	e := pathAt(t, res, "/usr/sbin/nginx")
	if e.Owner == nil {
		t.Fatal("owner = nil; want dpkg/nginx")
	}
	if e.Owner.Manager != "dpkg" || e.Owner.Name != "nginx" {
		t.Fatalf("owner = %s/%s; want dpkg/nginx", e.Owner.Manager, e.Owner.Name)
	}
	if e.Owner.Version == nil || *e.Owner.Version != "1.22.1-9" {
		t.Fatalf("version = %v; want 1.22.1-9", e.Owner.Version)
	}
	if e.Location != locationDistro {
		t.Fatalf("location = %s; want %s", e.Location, locationDistro)
	}
	if e.State != stateOK {
		t.Fatalf("state = %s; want ok", e.State)
	}
	if e.Owner == nil {
		t.Fatal("owner = nil; want dpkg/nginx")
	}
}

// TestHeldPackageIsInstalled covers the tri-state dpkg `Status:` field: the
// desire value is `hold` for a held package, and a prefix check on "install"
// would silently drop every held package's files.
func TestHeldPackageIsInstalled(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/bin/mawk": "binary",
	})
	enginetest.Symlink(t, dir, "/usr/bin/mawk", "/proc/101/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/bin/mawk")
	if e.Owner == nil || e.Owner.Name != "mawk" {
		t.Fatalf("owner = %+v; want mawk (a held package is installed)", e.Owner)
	}
}

// TestAlternativesAreAttributedToTheTarget is the trap that makes a stock
// Debian host look compromised: /usr/bin/awk is an alternatives symlink and
// belongs to no package, while its target does.
func TestAlternativesAreAttributedToTheTarget(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/bin/mawk": "binary",
	})
	enginetest.Symlink(t, dir, "/etc/alternatives/awk", "/usr/bin/awk")
	enginetest.Symlink(t, dir, "/usr/bin/mawk", "/etc/alternatives/awk")
	enginetest.Symlink(t, dir, "/usr/bin/awk", "/proc/200/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/bin/awk")

	if e.Target == nil || *e.Target != "/usr/bin/mawk" {
		t.Fatalf("target = %v; want /usr/bin/mawk", e.Target)
	}
	if !e.ManagedByAlternatives {
		t.Fatal("managed_by_alternatives = false; want true")
	}
	if len(e.SymlinkChain) != 2 {
		t.Fatalf("symlink_chain = %v; want two hops", e.SymlinkChain)
	}
	if e.Owner == nil || e.Owner.Name != "mawk" {
		t.Fatalf("owner = %+v; want mawk (the owner of the target)", e.Owner)
	}
}

// TestRemovedPackageClaimsNothing: dpkg keeps the .list of a removed package,
// so attributing a binary to it would be a confident wrong answer.
func TestRemovedPackageClaimsNothing(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/opt/app/bin/app": "binary",
	})
	enginetest.Symlink(t, dir, "/opt/app/bin/app", "/proc/300/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/opt/app/bin/app")

	if e.Owner != nil {
		t.Fatalf("owner = %+v; want null: the package is removed", e.Owner)
	}
	if e.Location != locationOpt {
		t.Fatalf("location = %s; want %s", e.Location, locationOpt)
	}
}

// TestShadowedPathIsPublishedBothWays: the app that runs is not the packaged
// one, and both sides of that sentence have to be in the audit.
func TestShadowedPathIsPublishedBothWays(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/local/bin/nginx": "binary",
		"/usr/sbin/nginx":      "binary",
	})
	files := map[string]string{
		dpkgInfoDir + "/nginx.list": "/.\n/usr/sbin\n/usr/sbin/nginx\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	enginetest.Symlink(t, dir, "/usr/local/bin/nginx", "/proc/400/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})

	active := pathAt(t, res, "/usr/local/bin/nginx")
	if active.Owner != nil {
		t.Fatalf("owner = %+v; want null (a hand-installed copy)", active.Owner)
	}
	if len(active.Shadowed) != 1 || active.Shadowed[0] != "/usr/sbin/nginx" {
		t.Fatalf("shadowed = %v; want [/usr/sbin/nginx]", active.Shadowed)
	}
	packaged := pathAt(t, res, "/usr/sbin/nginx")
	if packaged.Owner == nil || packaged.Owner.Name != "nginx" {
		t.Fatalf("shadow candidate owner = %+v; want dpkg/nginx", packaged.Owner)
	}
	if packaged.Owner == nil || packaged.Owner.Name != "nginx" {
		t.Fatalf("owner = %+v; want the packaged nginx", packaged.Owner)
	}
}

// TestDeletedExecutableIsReported: an upgraded binary whose process was never
// restarted runs an inode that is no longer at any path.
func TestDeletedExecutableIsReported(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{})
	enginetest.Symlink(t, dir, "/usr/local/bin/gone (deleted)", "/proc/500/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/local/bin/gone")

	if e.State != stateDeleted {
		t.Fatalf("state = %s; want %s", e.State, stateDeleted)
	}
	if e.Target != nil {
		t.Fatalf("target = %v; want null: nothing is at that path any more", e.Target)
	}
	if e.Owner != nil {
		t.Fatalf("owner = %+v; want null: nothing owns a vanished path", e.Owner)
	}
}

// TestReplacedExecutableKeepsBothFacts: the path exists again (a new file) while
// the running process still holds the old inode.
func TestReplacedExecutableKeepsBothFacts(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "new binary",
	})
	enginetest.Symlink(t, dir, "/usr/sbin/nginx (deleted)", "/proc/501/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/sbin/nginx")

	if e.State != stateDeleted {
		t.Fatalf("state = %s; want %s", e.State, stateDeleted)
	}
	if e.Target == nil || *e.Target != "/usr/sbin/nginx" {
		t.Fatalf("target = %v; want the replacement at that path", e.Target)
	}
	if e.Owner == nil || e.Owner.Name != "nginx" {
		t.Fatalf("owner = %+v; want the package that owns the path", e.Owner)
	}
}

// TestContainerOverlayIsNotAttributedToTheHost: a containerized process shows
// up in /proc with a path under the overlay merged directory. The host's
// package databases do not describe it, and running them against it would call
// every containerized app hand-installed.
func TestContainerOverlayIsNotAttributedToTheHost(t *testing.T) {
	overlay := "/var/lib/docker/overlay2/abc/merged/usr/sbin/nginx"
	dir := dpkgFixture(t, map[string]string{overlay: "binary"})
	enginetest.Symlink(t, dir, overlay, "/proc/600/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, overlay)

	if e.Location != locationContainer {
		t.Fatalf("location = %s; want %s", e.Location, locationContainer)
	}
	if e.Owner != nil {
		t.Fatalf("owner = %+v; want null: the host DBs do not describe an image", e.Owner)
	}
}

// TestNonRootSurfaceDegrades: a refused /proc/<pid>/exe is a coverage gap, not
// an empty host.
func TestNonRootSurfaceDegrades(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every process; the permission branch needs a non-root runner")
	}
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "binary",
	})
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")
	enginetest.Symlink(t, dir, "/usr/local/bin/other", "/proc/555/exe")

	locked := filepath.Join(dir, "proc", "555")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})

	if res.Status != engine.StatusPartial || res.Error == nil || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%v; want partial/permission_denied", res.Status, res.Error)
	}
	out := res.Data.(data)
	if out.Coverage.ProcessesDenied != 1 {
		t.Fatalf("processes_denied = %d; want 1", out.Coverage.ProcessesDenied)
	}
	// The refused path is absent, not guessed: no identity is published here
	// (§3.1), so a refusal can only be a count in the coverage.
	for _, e := range out.Paths {
		if e.Path == "/usr/local/bin/other" {
			t.Fatalf("%s was attributed despite a refused exe", e.Path)
		}
	}
}

// TestUnreadableFileListsDegrade: when the ownership index cannot be read, an
// unowned path proves nothing, so the whole result degrades.
func TestUnreadableFileListsDegrade(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes; the permission branch needs a non-root runner")
	}
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "binary",
	})
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")

	info := filepath.Join(dir, "var", "lib", "dpkg", "info")
	if err := os.Chmod(info, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(info, 0o755) })

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s; want partial (an unreadable index must not yield a clean 'unowned')", res.Status)
	}
}

// TestOfflineImageWalksOutOfDistroRoots: with --root there is no process tree,
// and the surface is what exists outside the package manager.
func TestOfflineImageWalksOutOfDistroRoots(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/opt/app/bin/app":      "binary",
		"/usr/local/bin/helper": "binary",
		"/usr/sbin/nginx":       "binary",
		"/usr/share/doc/readme": "text",
		"/home/alice/bin/tool":  "binary",
		"/etc/os-release":       "ID=debian\n",
	})

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v); want ok", res.Status, res.Error)
	}

	out := res.Data.(data)
	if out.Coverage.Surface != surfaceWalk {
		t.Fatalf("surface = %s; want %s", out.Coverage.Surface, surfaceWalk)
	}
	for _, want := range []string{"/opt/app/bin/app", "/usr/local/bin/helper", "/home/alice/bin/tool"} {
		if e := pathAt(t, res, want); e.Location == "" {
			t.Fatalf("%s missing from the offline surface", want)
		}
	}
	if e := pathAt(t, res, "/opt/app/bin/app"); e.Owner != nil {
		t.Fatalf("owner = %+v; want null", e.Owner)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "offline mode") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v; want the offline surface substitution to be announced", res.Notes)
	}
}

// TestNoPackageDatabaseSaysSo: an empty index must not read as "nothing is
// hand-installed".
func TestNoPackageDatabaseSaysSo(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/usr/local/bin/app": "binary"})
	enginetest.Symlink(t, dir, "/usr/local/bin/app", "/proc/700/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "no package database was readable") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v; want the absence of every database to be stated", res.Notes)
	}
}

// TestLocations covers the closed vocabulary the local phase cross-tabulates.
func TestLocations(t *testing.T) {
	cases := map[string]string{
		"/usr/bin/foo":                   locationDistro,
		"/usr/libexec/foo":               locationDistro,
		"/usr/local/bin/foo":             locationUsrLocal,
		"/opt/app/foo":                   locationOpt,
		"/home/u/.local/bin/foo":         locationHome,
		"/root/foo":                      locationHome,
		"/srv/www/foo":                   locationSrv,
		"/snap/core/1234/bin/foo":        locationSnap,
		"/var/lib/flatpak/app/org.x/foo": locationFlatpak,
		"/nix/store/abc-foo/bin/foo":     locationNix,
		"/tmp/foo":                       locationTmp,
		"/var/lib/postgresql/foo":        locationVar,
		"/var/lib/docker/overlay2/abc/merged/usr/bin/foo":                                       locationContainer,
		"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/usr/bin/foo": locationContainer,
	}
	for path, want := range cases {
		if got := classify(path); got != want {
			t.Errorf("classify(%q) = %s; want %s", path, got, want)
		}
	}
}

func pathAt(t *testing.T, res *engine.Result, p string) pathEntry {
	t.Helper()
	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T", res.Data)
	}
	for _, e := range out.Paths {
		if e.Path == p {
			return e
		}
	}
	paths := make([]string, 0, len(out.Paths))
	for _, e := range out.Paths {
		paths = append(paths, e.Path)
	}
	t.Fatalf("%s is not in the attribution: %v", p, paths)
	return pathEntry{}
}

// A surface entirely inside an image never reaches the lookup: no database is
// opened, so "no package database was readable" would be a claim about files
// this run never touched — and this fixture has a perfectly readable dpkg.
// The note has to say what the surface was instead.
func TestImageOnlySurfaceDoesNotBlameTheDatabases(t *testing.T) {
	overlay := "/var/lib/docker/overlay2/abc/merged/usr/sbin/nginx"
	dir := dpkgFixture(t, map[string]string{overlay: "binary"})
	enginetest.Symlink(t, dir, overlay, "/proc/600/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})

	var said string
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "no package database") {
			said = n.Message
		}
	}
	if strings.Contains(said, "was readable") {
		t.Errorf("the note blames the databases for a surface of ours: %q", said)
	}
	if !strings.Contains(said, "no package database was consulted") {
		t.Errorf("notes = %v; want what was not consulted, and why", res.Notes)
	}
	if !strings.Contains(said, "container image") {
		t.Errorf("the note must name the cause: %q", said)
	}

	out := res.Data.(data)
	if len(out.Coverage.Managers) != 0 {
		t.Errorf("managers = %+v, want none: no lookup ran, so none may be reported",
			out.Coverage.Managers)
	}
}

// Same for a path that resolves to nothing: ownership was never asked, and a
// null target is a reason of ours, not an unreadable database.
func TestUnresolvedPathDoesNotBlameTheDatabases(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{"/usr/local/bin/app": "binary"})
	enginetest.Symlink(t, dir, "/usr/bin/gone", "/proc/700/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})

	var said string
	for _, n := range res.Notes {
		if strings.Contains(n.Message, "no package database") {
			said = n.Message
		}
	}
	if strings.Contains(said, "was readable") {
		t.Errorf("the note blames the databases for a surface of ours: %q", said)
	}
	if !strings.Contains(said, "no resolvable target") {
		t.Errorf("the note must name the cause: %q (notes: %v)", said, res.Notes)
	}
}

// The kernel renders `/proc/<pid>/exe` in the process's own mount namespace, so
// a container's `/usr/sbin/nginx` is a string that also names a host file — one
// dpkg owns. The identity that settles it is the mount namespace's inode: a
// process outside PID 1's namespace runs a file the host's databases do not
// describe, and attributing it would answer the wrong question.
func TestPathFromAnotherMountNamespaceIsNotAttributed(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "host binary",
	})
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/1/ns/mnt")
	enginetest.Symlink(t, dir, "mnt:[4026533000]", "/proc/700/ns/mnt")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/700/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/sbin/nginx")

	if e.Owner != nil {
		t.Fatalf("owner = %s/%s; want null: the host's file list does not describe the image's file",
			e.Owner.Manager, e.Owner.Name)
	}
	if e.Location != locationContainer {
		t.Fatalf("location = %s; want %s", e.Location, locationContainer)
	}
	if e.Target != nil {
		t.Fatalf("target = %q; want null: the host's symlink chain is not the image's", *e.Target)
	}
	if e.State != stateOK {
		t.Fatalf("state = %s; want ok: the host does have a file at that name, which is why the string is misleading", e.State)
	}
	if n := noteText(res); !strings.Contains(n, "another mount namespace") {
		t.Errorf("notes = %q, want the foreign namespace named", n)
	}
}

// The same fixture with one process in PID 1's namespace: nothing may be called
// foreign, and the attribution is the one it always was. This is the guard that
// keeps the new test from passing by marking everything.
func TestPathFromTheHostNamespaceIsAttributed(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "host binary",
	})
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/1/ns/mnt")
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/100/ns/mnt")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/sbin/nginx")

	if e.Owner == nil || e.Owner.Name != "nginx" {
		t.Fatalf("owner = %+v; want dpkg/nginx", e.Owner)
	}
	if e.Location != locationDistro {
		t.Fatalf("location = %s; want %s", e.Location, locationDistro)
	}
	if n := noteText(res); strings.Contains(n, "another mount namespace") {
		t.Errorf("notes = %q, want no foreign namespace: the process shares PID 1's", n)
	}
}

// One string, two files. When a host process runs it too, the row is the
// host's — and the fact that a container runs something else at that name has
// to be said, or the row hides it.
func TestPathRunByHostAndContainerBelongsToTheHost(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "host binary",
	})
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/1/ns/mnt")
	enginetest.Symlink(t, dir, "mnt:[4026533000]", "/proc/700/ns/mnt")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/700/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/sbin/nginx")

	if e.Owner == nil || e.Owner.Name != "nginx" {
		t.Fatalf("owner = %+v; want dpkg/nginx: a host process runs it", e.Owner)
	}
	if e.Location != locationDistro {
		t.Fatalf("location = %s; want %s", e.Location, locationDistro)
	}
	if n := noteText(res); !strings.Contains(n, "both by a host process") {
		t.Errorf("notes = %q, want the shared path announced", n)
	}
}

// noteText joins the result's notes, for the assertions that only need to know
// whether a sentence is there.
func noteText(res *engine.Result) string {
	var b strings.Builder
	for _, n := range res.Notes {
		b.WriteString(n.Message)
		b.WriteString("\n")
	}
	return b.String()
}

// copySelfExecutable puts this test binary in the fixture. It is a real Go
// program carrying real build information, which is the only honest way to
// exercise debug/buildinfo: a hand-built header would test the format we
// imagine instead of the one the toolchain writes.
func copySelfExecutable(t *testing.T, root, name string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("locate the test binary: %v", err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("read the test binary: %v", err)
	}
	p := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(name, "/")))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", name, err)
	}
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// A path no package owns is still something, and a Go program says exactly
// what: the toolchain that built it and the modules it was linked with. This is
// the "out-of-distro service" case §12 named.
func TestGoBinaryPublishesItsBuildInfo(t *testing.T) {
	dir := dpkgFixture(t, nil)
	copySelfExecutable(t, dir, "/opt/tool")
	enginetest.Symlink(t, dir, "/opt/tool", "/proc/100/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/opt/tool")

	if e.Go == nil {
		t.Fatal("go = nil; want the test binary's build information")
	}
	if !strings.HasPrefix(e.Go.GoVersion, "go1.") {
		t.Errorf("go_version = %q; want the toolchain that built it", e.Go.GoVersion)
	}
	if e.Go.Deps == nil {
		t.Error("deps = null; want [] — a consumer must not special-case it")
	}
	if e.Owner != nil {
		t.Errorf("owner = %+v; want null: /opt/tool is not installed by a package", e.Owner)
	}
}

// A container's binary is not at that name on the host, so there is nothing to
// read. The fixture *is* a real Go binary, which is what makes this an
// assertion: reading it would publish build information under a path it does
// not belong to.
func TestForeignBinaryIsNotRead(t *testing.T) {
	dir := dpkgFixture(t, nil)
	copySelfExecutable(t, dir, "/opt/tool")
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/1/ns/mnt")
	enginetest.Symlink(t, dir, "mnt:[4026533000]", "/proc/700/ns/mnt")
	enginetest.Symlink(t, dir, "/opt/tool", "/proc/700/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/opt/tool")

	if e.Go != nil {
		t.Fatalf("go = %+v; want nil: a foreign path is not the host's file", e.Go)
	}
	if n := noteText(res); strings.Contains(n, "Go build information") {
		t.Errorf("notes = %q; want no build-info note: nothing was attempted on a foreign path", n)
	}
}

// The normal case on a host full of C binaries: no build information, and no
// note pretending that is a problem.
func TestNonGoFileHasNoBuildInfo(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{"/opt/script.sh": "#!/bin/sh\n"})
	enginetest.Symlink(t, dir, "/opt/script.sh", "/proc/100/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/opt/script.sh")

	if e.Go != nil {
		t.Fatalf("go = %+v; want nil for a shell script", e.Go)
	}
	if n := noteText(res); strings.Contains(n, "Go build information") {
		t.Errorf("notes = %q; want no build-info note for a non-Go file", n)
	}
}

// A file we are not allowed to open is a limit of ours, and it is named: the
// null next to it must not read as "not a Go program".
func TestUnreadableBinaryIsNamed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads the file; the permission branch needs a non-root runner")
	}
	dir := dpkgFixture(t, map[string]string{"/opt/secret": "binary"})
	enginetest.Symlink(t, dir, "/opt/secret", "/proc/100/exe")
	secret := filepath.Join(dir, "opt", "secret")
	if err := os.Chmod(secret, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(secret, 0o644) })

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	if n := noteText(res); !strings.Contains(n, "could not be read for Go build information") {
		t.Errorf("notes = %q; want the refused file named", n)
	}
}

// On an offline image the surface is a walk of /opt, /usr/local and /srv: those
// files exist, and pulling build information out of each would turn a bounded
// pass into a tree scan. §6.21 asks about an application that *runs*, and a walk
// cannot say what runs — the same reason its surface is a fallback.
func TestWalkedBinaryIsNotRead(t *testing.T) {
	dir := dpkgFixture(t, nil)
	copySelfExecutable(t, dir, "/opt/tool")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{Offline: true})
	e := pathAt(t, res, "/opt/tool")

	if e.Go != nil {
		t.Fatalf("go = %+v; want nil: a walked file is not a running program", e.Go)
	}
}

// Every merged-usr host has /sbin → usr/sbin. A process that execs /sbin/nginx
// runs the packaged /usr/sbin/nginx, and dpkg records the canonical name — so
// resolving only file-level symlinks published the path as belonging to no
// package, which is the "installed by hand" claim this collector exists to
// avoid. Measured on a real host: 18 packaged binaries read that way.
func TestUsrMergeInvocationIsAttributedToThePackage(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{"/usr/sbin/nginx": "binary"})
	enginetest.Symlink(t, dir, "usr/sbin", "/sbin")
	enginetest.Symlink(t, dir, "/sbin/nginx", "/proc/100/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/sbin/nginx")

	if e.Target == nil || *e.Target != "/usr/sbin/nginx" {
		t.Fatalf("target = %v; want the canonical /usr/sbin/nginx", e.Target)
	}
	if e.Owner == nil || e.Owner.Name != "nginx" {
		t.Fatalf("owner = %+v; want dpkg/nginx: the package owns the file, not the spelling", e.Owner)
	}
}

// The same alias seen from the other side: /sbin/nginx exists, and it is the
// file /usr/sbin/nginx already is. It is not a competing binary, so it is not a
// shadow — publishing it invented an unowned duplicate of every packaged
// binary on the host and inflated the unowned count.
func TestUsrMergeAliasIsNotAShadow(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{"/usr/sbin/nginx": "binary"})
	enginetest.Symlink(t, dir, "usr/sbin", "/sbin")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	e := pathAt(t, res, "/usr/sbin/nginx")

	if len(e.Shadowed) != 0 {
		t.Errorf("shadowed = %v; want none: /sbin/nginx is the same file", e.Shadowed)
	}
	out := res.Data.(data)
	for _, p := range out.Paths {
		if p.Path == "/sbin/nginx" {
			t.Errorf("paths[] carries /sbin/nginx; want no duplicate row for one file")
		}
	}
}

// The summary has to add up, and it must not call a container's path
// hand-installed: three rows, three buckets, and the parts equal the whole.
func TestCoverageSplitsPathsThreeWays(t *testing.T) {
	dir := dpkgFixture(t, map[string]string{
		"/usr/sbin/nginx": "binary", // a package claims it
		"/opt/hand":       "binary", // the host has it, nothing claims it
		"/opt/contained":  "binary", // named by a container, not the host's file
	})
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/1/ns/mnt")
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/100/ns/mnt")
	enginetest.Symlink(t, dir, "/usr/sbin/nginx", "/proc/100/exe")
	enginetest.Symlink(t, dir, "mnt:[4026531840]", "/proc/200/ns/mnt")
	enginetest.Symlink(t, dir, "/opt/hand", "/proc/200/exe")
	enginetest.Symlink(t, dir, "mnt:[4026533000]", "/proc/700/ns/mnt")
	enginetest.Symlink(t, dir, "/opt/contained", "/proc/700/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	c := res.Data.(data).Coverage

	if c.Paths != 3 || c.Owned != 1 || c.ContainerOverlay != 1 || c.Unowned != 1 {
		t.Fatalf("coverage = paths %d, owned %d, container_overlay %d, unowned %d; want 3/1/1/1",
			c.Paths, c.Owned, c.ContainerOverlay, c.Unowned)
	}
	if c.Paths != c.Owned+c.ContainerOverlay+c.Unowned {
		t.Errorf("paths %d != owned %d + container_overlay %d + unowned %d: the parts must add up",
			c.Paths, c.Owned, c.ContainerOverlay, c.Unowned)
	}
}

// The published fixture carried `"managers": null` while the collector promises
// that a list is always an array. An audit with nothing to attribute is the case
// that produced it — an offline image whose walk found nothing worth asking a
// database about — and it is exactly the case a consumer must not have to
// special-case, because it is the one the artifact ships.
func TestEmptyManagerListIsAnArray(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{})
	enginetest.Symlink(t, dir, "/usr/local/bin/missing", "/proc/300/exe")

	res := enginetest.Run(t, enginetest.Lookup(t, "provenance"), dir, enginetest.Options{})
	out := res.Data.(data)
	if out.Coverage.Managers == nil {
		t.Fatal("managers = nil; want an empty slice")
	}
	b, err := json.Marshal(out.Coverage)
	if err != nil {
		t.Fatalf("marshal coverage: %v", err)
	}
	if !strings.Contains(string(b), `"managers":[]`) {
		t.Errorf("coverage = %s, want \"managers\":[] and never null", b)
	}
}
