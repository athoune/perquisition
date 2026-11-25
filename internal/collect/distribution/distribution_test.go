package distribution

import (
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func TestParseOSReleaseQuoting(t *testing.T) {
	text := `# comment
NAME="Debian GNU/Linux"
ID=debian
ID_LIKE="debian like"
VERSION_ID='12'
VERSION_CODENAME=bookworm
export PRETTY_NAME="Debian 12 (bookworm)"
ESCAPED="a \"quoted\" word"
INVALID-KEY=nope
DUPLICATE=first
DUPLICATE=second
`
	fields := parseOSRelease(text)

	want := map[string]string{
		"NAME":             "Debian GNU/Linux",
		"ID":               "debian",
		"ID_LIKE":          "debian like",
		"VERSION_ID":       "12",
		"VERSION_CODENAME": "bookworm",
		"PRETTY_NAME":      "Debian 12 (bookworm)",
		"ESCAPED":          `a "quoted" word`,
		"DUPLICATE":        "first",
	}
	for key, value := range want {
		if fields[key] != value {
			t.Errorf("%s = %q, want %q", key, fields[key], value)
		}
	}
	if _, ok := fields["INVALID-KEY"]; ok {
		t.Error("a key with a dash is not an os-release key")
	}
}

func TestCollectorReadsOSReleaseThroughSymlink(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/usr/lib/os-release": "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
		"/etc/debian_version": "12.5\n",
	})
	// Debian ships /etc/os-release as an absolute symlink into /usr/lib.
	enginetest.Symlink(t, dir, "/usr/lib/os-release", "/etc/os-release")

	c := enginetest.Lookup(t, "distribution")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}

	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T", res.Data)
	}
	if out.Source != "/etc/os-release" {
		t.Errorf("source = %q", out.Source)
	}
	if out.ID == nil || *out.ID != "debian" {
		t.Errorf("id = %v", out.ID)
	}
	if out.VersionID == nil || *out.VersionID != "12" {
		t.Errorf("version_id = %v", out.VersionID)
	}
	if out.Corroboration["/etc/debian_version"] != "12.5" {
		t.Errorf("corroboration = %v", out.Corroboration)
	}
}

// A release file without VERSION_ID cannot be matched against an EOL table.
// Silently reading it as "not EOL" is the failure mode SPECS.md §12 warns about.
func TestMissingVersionIsPartial(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/os-release": "ID=debian\nPRETTY_NAME=\"Debian\"\n",
	})
	c := enginetest.Lookup(t, "distribution")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("code = %s", res.Error.Code)
	}
}

func TestRollingDistroMayOmitVersion(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/os-release": "ID=arch\nNAME=\"Arch Linux\"\n",
	})
	c := enginetest.Lookup(t, "distribution")
	res := enginetest.Run(t, c, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s, want ok for a rolling distro", res.Status)
	}
}

func TestNoReleaseFileIsPartial(t *testing.T) {
	c := enginetest.Lookup(t, "distribution")
	res := enginetest.Run(t, c, t.TempDir(), enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("got %s/%v", res.Status, res.Error)
	}
}
