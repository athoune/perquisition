package packages

import (
	"slices"
	"sort"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// apkFixture is a trimmed /lib/apk/db/installed: the single-letter keys, the
// word keys apk writes next to them, and a `p:` (provides) line that must not
// be mistaken for the `P:` name key.
const apkFixture = `C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
P:busybox
V:1.36.1-r5
A:x86_64
T:Size optimized toolbox of many common UNIX utilities
U:https://busybox.net/
L:GPL-2.0-only
o:busybox
m:maintainer <a@example.org>
D:so:libc.musl-x86_64.so.1
p:cmd:busybox=1.36.1-r5

C:Q1BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
P:zlib
V:1.2.13-r0
A:x86_64
T:Compression library implementing the deflate algorithm
o:zlib
`

func TestAPKInventory(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{apkInstalled: apkFixture})

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if got, want := names(out), []string{"apk/busybox@1.36.1-r5", "apk/zlib@1.2.13-r0"}; !equal(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}

	busybox := out.Packages[0]
	if busybox.Status != "present" {
		t.Errorf("status = %q, want apk's own vocabulary (SPECS.md §6.10)", busybox.Status)
	}
	if busybox.Source == nil || *busybox.Source != "busybox" {
		t.Errorf("source = %v, want the origin", busybox.Source)
	}
	if busybox.Arch == nil || *busybox.Arch != "x86_64" {
		t.Errorf("arch = %v", busybox.Arch)
	}

	apk, _ := sourceOf(out, "apk")
	if !apk.Found || apk.Count != 2 || apk.Tally == nil || *apk.Tally != 2 {
		t.Errorf("apk source = %+v, want 2 records and a tally of 2", apk)
	}
}

// pacmanDirFixture is /var/lib/pacman/local: one desc per package directory.
// The directory count is the manager's own tally, so a directory without a
// desc is a dropped package.
func pacmanDirFixture() map[string]string {
	return map[string]string{
		"/var/lib/pacman/local/bash-5.2.015-1/desc": `%NAME%
bash

%VERSION%
5.2.015-1

%ARCH%
x86_64

%DESC%
The GNU Bourne Again shell

%DEPENDS%
ncurses
readline
`,
		"/var/lib/pacman/local/libusb-1.0.27-1/desc": `%NAME%
libusb

%VERSION%
1.0.27-1

%ARCH%
x86_64

%DESC%
A cross-platform library for USB device access
`,
	}
}

func TestPacmanInventory(t *testing.T) {
	dir := enginetest.Tree(t, pacmanDirFixture())

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	want := []string{"pacman/bash@5.2.015-1", "pacman/libusb@1.0.27-1"}
	if got := names(out); !equal(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
	if out.Packages[0].DB != "/var/lib/pacman/local/bash-5.2.015-1/desc" {
		t.Errorf("db = %q", out.Packages[0].DB)
	}
	if out.Packages[0].Status != "installed" {
		t.Errorf("status = %q", out.Packages[0].Status)
	}
	pacman, _ := sourceOf(out, "pacman")
	if !pacman.Found || pacman.Tally == nil || *pacman.Tally != 2 {
		t.Errorf("pacman source = %+v, want a tally of 2", pacman)
	}
}

// A package directory without a desc is visible: the tally counts it, the
// parser cannot, and the difference is the whole point of the cross-check.
func TestPacmanDirectoryWithoutDescIsPartial(t *testing.T) {
	files := pacmanDirFixture()
	files["/var/lib/pacman/local/broken-1.0-1/desc"] = "%NAME%\n\n%VERSION%\n1.0-1\n"
	dir := enginetest.Tree(t, files)

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("got %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	if len(out.Packages) != 2 {
		t.Errorf("records = %d, want 2", len(out.Packages))
	}
}

func gentooDirFixture() map[string]string {
	return map[string]string{
		"/var/db/pkg/app-shells/bash-5.2_p37/PF":   "bash-5.2_p37\n",
		"/var/db/pkg/app-shells/bash-5.2_p37/SLOT": "0\n",
		"/var/db/pkg/sys-libs/zlib-1.3.1/PF":       "zlib-1.3.1\n",
		"/var/db/pkg/sys-libs/zlib-1.3.1/SLOT":     "0\n",
	}
}

func TestGentooInventory(t *testing.T) {
	dir := enginetest.Tree(t, gentooDirFixture())

	res, out := collect(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	want := []string{"gentoo/bash@5.2_p37", "gentoo/zlib@1.3.1"}
	if got := names(out); !equal(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
	if out.Packages[0].DB != "/var/db/pkg/app-shells/bash-5.2_p37" {
		t.Errorf("db = %q", out.Packages[0].DB)
	}
	// Portage records no per-package architecture: null, never a guess.
	if out.Packages[0].Arch != nil {
		t.Errorf("arch = %v, want null", *out.Packages[0].Arch)
	}
	gentoo, _ := sourceOf(out, "gentoo")
	if !gentoo.Found || gentoo.Tally == nil || *gentoo.Tally != 2 {
		t.Errorf("gentoo source = %+v, want a tally of 2", gentoo)
	}
}

// SLOT is not in the record but must be shipped by --collect-raw-pkgdb, which
// is what the local phase re-parses (SPECS.md §6.10).
func TestGentooRawIncludesSLOT(t *testing.T) {
	dir := enginetest.Tree(t, gentooDirFixture())

	_, out := collect(t, dir, enginetest.Options{RawPkgDB: true})
	if _, ok := out.RawDBs["/var/db/pkg/app-shells/bash-5.2_p37/SLOT"]; !ok {
		t.Errorf("raw_dbs keys = %v, want the SLOT file", sortedKeys(out.RawDBs))
	}
	if _, ok := out.RawDBs["/var/db/pkg/app-shells/bash-5.2_p37/PF"]; !ok {
		t.Errorf("raw_dbs keys = %v, want the PF file", sortedKeys(out.RawDBs))
	}
}

func equal(a, b []string) bool { return slices.Equal(a, b) }

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
