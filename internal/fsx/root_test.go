package fsx

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func openRoot(t *testing.T, dir string) *Root {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, dir, target, link string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(link))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// Absolute symlinks are everywhere on a real distribution and a bare os.Root
// refuses them. This is the reason the package exists.
func TestAbsoluteSymlinkResolvesInsideRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "usr/lib/os-release", "ID=debian\n")
	symlink(t, dir, "/usr/lib/os-release", "etc/os-release")

	root := openRoot(t, dir)
	b, err := root.ReadFile("/etc/os-release")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(b) != "ID=debian\n" {
		t.Fatalf("got %q", b)
	}
}

// usrmerge: /bin is a symlink to usr/bin, and a file is reached through it.
func TestDirectorySymlinkInTheMiddle(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "usr/bin/tool", "binary")
	symlink(t, dir, "usr/bin", "bin")

	root := openRoot(t, dir)
	if !root.Exists("/bin/tool") {
		t.Fatal("/bin/tool should resolve through the usrmerge symlink")
	}
	b, err := root.ReadFile("/bin/tool")
	if err != nil || string(b) != "binary" {
		t.Fatalf("ReadFile(/bin/tool) = %q, %v", b, err)
	}
}

// A relative symlink is resolved against its own directory, not the root.
func TestRelativeSymlinkResolvesAgainstParent(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/real.conf", "x")
	symlink(t, dir, "real.conf", "etc/alias.conf")

	root := openRoot(t, dir)
	if !root.Exists("/etc/alias.conf") {
		t.Fatal("/etc/alias.conf should resolve to /etc/real.conf")
	}
}

// An absolute target is re-anchored at the root, so "../.." cannot climb out.
func TestSymlinkCannotEscapeTheRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/passwd", "fixture-user\n")
	symlink(t, dir, "/../../../../etc/passwd", "etc/evil")

	root := openRoot(t, dir)
	b, err := root.ReadFile("/etc/evil")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(b) != "fixture-user\n" {
		t.Fatalf("escaped the root, got %q", b)
	}
}

// A symlink whose target is itself must fail, not hang.
func TestSymlinkLoopIsAnError(t *testing.T) {
	dir := t.TempDir()
	symlink(t, dir, "/loop/b", "loop/a")
	symlink(t, dir, "/loop/a", "loop/b")

	root := openRoot(t, dir)
	if _, err := root.ReadFile("/loop/a"); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("want ErrSymlinkLoop, got %v", err)
	}
}

func TestReadDirIsSorted(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"c", "a", "b"} {
		writeFile(t, dir, "etc/"+name, "")
	}
	root := openRoot(t, dir)
	entries, err := root.ReadDir("/etc")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{entries[0].Name(), entries[1].Name(), entries[2].Name()}
	want := []string{"a", "b", "c"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestReadFileLimited(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/big", "0123456789")
	root := openRoot(t, dir)

	b, truncated, err := root.ReadFileLimited("/etc/big", 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "0123" || !truncated {
		t.Fatalf("got %q truncated=%v", b, truncated)
	}

	b, truncated, err = root.ReadFileLimited("/etc/big", 64)
	if err != nil || string(b) != "0123456789" || truncated {
		t.Fatalf("got %q truncated=%v err=%v", b, truncated, err)
	}
}

func TestMissingFileIsNotExist(t *testing.T) {
	root := openRoot(t, t.TempDir())
	_, err := root.ReadFile("/nope")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want fs.ErrNotExist, got %v", err)
	}
}

func TestLstatDoesNotFollowTheLastComponent(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/real", "")
	symlink(t, dir, "/etc/real", "etc/link")
	root := openRoot(t, dir)

	info, err := root.Lstat("/etc/link")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("Lstat should report the symlink itself")
	}
	info, err = root.Stat("/etc/link")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatal("Stat should follow the symlink")
	}
}

func TestRelativeCollectorPathIsRejected(t *testing.T) {
	root := openRoot(t, t.TempDir())
	if _, err := root.ReadFile("etc/passwd"); err == nil {
		t.Fatal("a relative path must be rejected: collectors always use absolute paths")
	}
}

// OSPath exists for parsers that open a file themselves. It must hand out the
// path the *resolver* sees, not the one the OS would follow: an absolute
// symlink is re-anchored inside the tree, so a mounted image cannot point a
// third-party parser at the operator's disk (SPECS.md §1.2).
func TestOSPathResolvesThroughTheRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "usr/lib/os-release", "ID=debian\n")
	symlink(t, dir, "/usr/lib/os-release", "etc/os-release")

	root := openRoot(t, dir)
	host, err := root.OSPath("/etc/os-release")
	if err != nil {
		t.Fatalf("OSPath: %v", err)
	}
	want := filepath.Join(dir, "usr", "lib", "os-release")
	if host != want {
		t.Fatalf("OSPath = %q; want the in-root target %q", host, want)
	}
	body, err := os.ReadFile(host)
	if err != nil {
		t.Fatalf("read %q: %v", host, err)
	}
	if string(body) != "ID=debian\n" {
		t.Fatalf("content = %q", body)
	}
}

// A path that does not resolve is an error: a caller that opened the wrong
// file read-only would report facts about the wrong host.
func TestOSPathOfAMissingPathIsAnError(t *testing.T) {
	root := openRoot(t, t.TempDir())
	if host, err := root.OSPath("/var/lib/rpm/rpmdb.sqlite"); err == nil {
		t.Fatalf("OSPath = %q, want an error", host)
	}
}

// On the live root the mapping is the same file, whatever "/" is spelled as.
func TestOSPathOnTheLiveRoot(t *testing.T) {
	if _, err := os.Stat("/etc/hosts"); err != nil {
		t.Skip("/etc/hosts is not present on this host")
	}
	root, err := Open("/")
	if err != nil {
		t.Fatalf("open /: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	host, err := root.OSPath("/etc/hosts")
	if err != nil {
		t.Fatalf("OSPath: %v", err)
	}
	got, err := os.Stat(host)
	if err != nil {
		t.Fatalf("stat %q: %v", host, err)
	}
	want, err := os.Stat("/etc/hosts")
	if err != nil {
		t.Fatalf("stat /etc/hosts: %v", err)
	}
	if !os.SameFile(got, want) {
		t.Fatalf("OSPath(/etc/hosts) = %q, which is another file", host)
	}
}

// Canonical is the identity of a declaration file: two spellings of one file
// must answer the same, or a collector counts a vhost twice (SPECS.md §6.22).
func TestCanonicalResolvesTheOneFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/nginx/sites-available/app", "server {}\n")
	symlink(t, dir, "/etc/nginx/sites-available/app", "etc/nginx/sites-enabled/app")

	root := openRoot(t, dir)
	enabled, err := root.Canonical("/etc/nginx/sites-enabled/app")
	if err != nil {
		t.Fatalf("Canonical(enabled): %v", err)
	}
	available, err := root.Canonical("/etc/nginx/sites-available/app")
	if err != nil {
		t.Fatalf("Canonical(available): %v", err)
	}
	if enabled != available {
		t.Fatalf("two spellings of one file: %q != %q", enabled, available)
	}
	if enabled != "/etc/nginx/sites-available/app" {
		t.Fatalf("Canonical = %q, want the target path", enabled)
	}
}

// An absolute symlink is re-anchored inside the root, so a canonical path can
// never name something outside the audited tree.
func TestCanonicalStaysInsideTheRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/real.conf", "x")
	symlink(t, dir, "/../../../../etc/real.conf", "etc/evil.conf")

	root := openRoot(t, dir)
	got, err := root.Canonical("/etc/evil.conf")
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if got != "/etc/real.conf" {
		t.Fatalf("Canonical = %q, want /etc/real.conf", got)
	}
}

func TestCanonicalLoopIsAnError(t *testing.T) {
	dir := t.TempDir()
	symlink(t, dir, "/loop/b", "loop/a")
	symlink(t, dir, "/loop/a", "loop/b")

	root := openRoot(t, dir)
	if _, err := root.Canonical("/loop/a"); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("want ErrSymlinkLoop, got %v", err)
	}
}
