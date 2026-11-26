package pkgdb

import (
	"slices"
	"strings"
	"testing"
)

// The parsers are pure functions over bytes, so they are tested as such: no
// fixture tree, no engine, just the format. The collector's own tests then
// check that reading, budgets and the tally cross-check are wired up.

const dpkgSample = `Package: base-files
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

// deref renders a nullable field for a message: a test comparing versions
// must not print a pointer when it fails.
func deref(p *string) string {
	if p == nil {
		return "<null>"
	}
	return *p
}

func TestParseDPKG(t *testing.T) {
	recs := ParseDPKG([]byte(dpkgSample), "/var/lib/dpkg/status")
	if len(recs) != 3 {
		t.Fatalf("records = %d, want 3", len(recs))
	}

	// A stanza without Source is its own source at its own version — the
	// spec's example record, and the fact rather than a guess.
	openssl := recs[1]
	if openssl.Name != "openssl" || openssl.Version == nil || *openssl.Version != "3.0.11-1~deb12u2" {
		t.Errorf("openssl = %s@%s", openssl.Name, deref(openssl.Version))
	}
	if openssl.Source == nil || *openssl.Source != "openssl" {
		t.Errorf("source = %v, want openssl", openssl.Source)
	}
	if openssl.SourceVersion == nil || *openssl.SourceVersion != "3.0.11-1~deb12u2" {
		t.Errorf("source_version = %v", openssl.SourceVersion)
	}
	if openssl.Status != "install ok installed" {
		t.Errorf("status = %q", openssl.Status)
	}
	if openssl.Epoch != nil || openssl.Release != nil {
		t.Errorf("dpkg has no epoch/release fields: %v %v", openssl.Epoch, openssl.Release)
	}
	if openssl.DB != "/var/lib/dpkg/status" {
		t.Errorf("db = %q", openssl.DB)
	}

	zlib := recs[2]
	if zlib.Source == nil || *zlib.Source != "zlib1g" {
		t.Errorf("zlib1g source = %v", zlib.Source)
	}
	if zlib.SourceVersion == nil || *zlib.SourceVersion != "1:1.2.13.dfsg-1" {
		t.Errorf("zlib1g source_version = %v", zlib.SourceVersion)
	}

	// The folded description must not have broken the stanza boundary: had it
	// done so, zlib1g would have been swallowed by openssl.
	if !slices.ContainsFunc(recs, func(r Record) bool { return r.Name == "zlib1g" }) {
		t.Error("the last stanza was lost to the folded description")
	}
}

func TestParseDPKGKeepsTheFirstValueOfARepeatedKey(t *testing.T) {
	body := "Package: first\nPackage: second\nVersion: 1\nStatus: install ok installed\n"
	recs := ParseDPKG([]byte(body), "/x")
	if len(recs) != 1 || recs[0].Name != "first" {
		t.Fatalf("records = %+v, want the first Package value", recs)
	}
}

// The real thing, from a real Ubuntu host: dpkg keeps entries for packages it
// has never unpacked (install ok not-installed — typically the architecture
// that does not match this machine) and writes no `Version:` line for them.
// They are kept as records with a null version, and the tally agrees: the
// cross-check exists to catch a parser that loses packages, not to punish a
// database that follows the format.
func TestParseDPKGKeepsAStanzaWithoutAVersion(t *testing.T) {
	body := "Package: docker-buildx\nStatus: install ok not-installed\n" +
		"Priority: optional\nSection: admin\nArchitecture: arm64\n"
	recs := ParseDPKG([]byte(body), "/var/lib/dpkg/status")
	if len(recs) != 1 {
		t.Fatalf("records = %+v, want the entry kept", recs)
	}
	if recs[0].Version != nil {
		t.Errorf("version = %q, want null: dpkg recorded none", *recs[0].Version)
	}
	if recs[0].Status != "install ok not-installed" {
		t.Errorf("status = %q", recs[0].Status)
	}
	if tally := CountPrefix([]byte(body), "Status:"); tally != len(recs) {
		t.Errorf("tally = %d, records = %d: they must agree", tally, len(recs))
	}
}

// A stanza without a `Package:` field has no name and cannot become a record.
// The `Status:` tally is what turns that drop into a visible `partial` — the
// only case where our own parser and dpkg's own count can disagree now.
func TestParseDPKGDropsAStanzaWithoutAName(t *testing.T) {
	body := "Status: install ok installed\nVersion: 1\n"
	recs := ParseDPKG([]byte(body), "/x")
	if len(recs) != 0 {
		t.Fatalf("records = %+v, want none: a nameless stanza is not a package", recs)
	}
	if got := CountPrefix([]byte(body), "Status:"); got != 1 {
		t.Fatalf("tally = %d, want 1: the mismatch is the point", got)
	}
}

const apkSample = `C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
P:busybox
V:1.36.1-r5
A:x86_64
T:Size optimized toolbox
o:busybox
p:cmd:busybox=1.36.1-r5

C:Q1BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
P:zlib
V:1.2.13-r0
A:x86_64
o:zlib
`

func TestParseAPK(t *testing.T) {
	recs := ParseAPK([]byte(apkSample), "/lib/apk/db/installed")
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2", len(recs))
	}
	busybox := recs[0]
	if busybox.Name != "busybox" || busybox.Version == nil || *busybox.Version != "1.36.1-r5" {
		t.Errorf("busybox = %s@%s", busybox.Name, deref(busybox.Version))
	}
	if busybox.Status != "present" {
		t.Errorf("status = %q, want apk's own vocabulary (SPECS.md §6.10)", busybox.Status)
	}
	if busybox.Arch == nil || *busybox.Arch != "x86_64" {
		t.Errorf("arch = %v", busybox.Arch)
	}
	if busybox.Source == nil || *busybox.Source != "busybox" {
		t.Errorf("source = %v, want the origin", busybox.Source)
	}
	// `p:` (provides) must not be mistaken for `P:` (name).
	if busybox.Name == "" {
		t.Error("the provides line was parsed as a package name")
	}
}

// Records separated by a blank line and records separated by a repeated `P:`
// key must parse the same way: the format is apk's, not ours to assume.
func TestParseAPKSeparatorsAgree(t *testing.T) {
	withBlank := ParseAPK([]byte("P:a\nV:1\n\nP:b\nV:2\n"), "/x")
	withoutBlank := parseAPKWithoutBlankLines(t)
	if len(withBlank) != 2 || len(withoutBlank) != 2 {
		t.Fatalf("got %d and %d records, want 2 and 2", len(withBlank), len(withoutBlank))
	}
}

func parseAPKWithoutBlankLines(t *testing.T) []Record {
	t.Helper()
	return ParseAPK([]byte("P:a\nV:1\nP:b\nV:2\n"), "/x")
}

func TestParsePacmanDesc(t *testing.T) {
	body := []byte("%NAME%\nbash\n\n%VERSION%\n5.2.015-1\n\n%ARCH%\nx86_64\n\n" +
		"%DEPENDS%\nncurses\nreadline\n")
	sections := ParsePacmanDesc(body)

	if sections["NAME"] != "bash" {
		t.Errorf("NAME = %q, want bash (the blank line must end the section)", sections["NAME"])
	}
	if sections["VERSION"] != "5.2.015-1" {
		t.Errorf("VERSION = %q", sections["VERSION"])
	}
	if sections["DEPENDS"] != "ncurses\nreadline" {
		t.Errorf("DEPENDS = %q, want both entries", sections["DEPENDS"])
	}

	rec, ok := PacmanRecord(sections, "/var/lib/pacman/local/bash-5.2.015-1/desc")
	if !ok {
		t.Fatal("record not built")
	}
	if rec.Name != "bash" || rec.Status != "installed" {
		t.Errorf("record = %+v", rec)
	}
}

func TestPacmanRecordNeedsAName(t *testing.T) {
	if _, ok := PacmanRecord(map[string]string{"VERSION": "1"}, "/x"); ok {
		t.Error("a desc without NAME must not produce a record")
	}
}

func TestSplitPF(t *testing.T) {
	cases := []struct {
		pf, name, version string
		ok                bool
	}{
		{"bash-5.2_p37", "bash", "5.2_p37", true},
		{"libpng-1.6.37-r1", "libpng", "1.6.37-r1", true},
		{"openssl-3.0.11", "openssl", "3.0.11", true},
		{"x264-0.156.2992", "x264", "0.156.2992", true},
		{"qtbase-5.15.2-r100", "qtbase", "5.15.2-r100", true},
		{"gtk+3-3.24.38", "gtk+3", "3.24.38", true},
		{"no-separator", "", "", false},
		{"", "", "", false},
		{"trailing-dash-", "", "", false},
		{"-1", "", "", false},
	}
	for _, c := range cases {
		name, version, ok := SplitPF(c.pf)
		if ok != c.ok || name != c.name || version != c.version {
			t.Errorf("SplitPF(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.pf, name, version, ok, c.name, c.version, c.ok)
		}
	}
}

func TestParseGentooPF(t *testing.T) {
	rec, ok := ParseGentooPF("bash-5.2_p37", "/var/db/pkg/app-shells/bash-5.2_p37")
	if !ok {
		t.Fatal("record not built")
	}
	if rec.Name != "bash" || rec.Version == nil || *rec.Version != "5.2_p37" {
		t.Errorf("record = %s@%s", rec.Name, deref(rec.Version))
	}
	if rec.Arch != nil {
		t.Errorf("arch = %v, want null: portage records none (SPECS.md §6.10)", *rec.Arch)
	}
	if rec.DB != "/var/db/pkg/app-shells/bash-5.2_p37" {
		t.Errorf("db = %q", rec.DB)
	}
	if _, ok := ParseGentooPF("not-a-package", "/x"); ok {
		t.Error("a PF without a version must not produce a record")
	}
}

func TestCountPrefix(t *testing.T) {
	body := []byte("Status: a\nStatus: b\nStatus: c\nDescription: Status: not one\n")
	if got := CountPrefix(body, "Status:"); got != 3 {
		t.Errorf("count = %d, want 3 (a continuation line cannot start at column 0)", got)
	}
	if got := CountPrefix(body, "P:"); got != 0 {
		t.Errorf("count = %d, want 0", got)
	}
}

// The parsers read files an attacker controls: a panic there would take the
// whole audit down (SPECS.md §11). The seed corpus runs with every `go test`;
// `go test -fuzz` explores further.
func FuzzParseDPKG(f *testing.F) {
	f.Add([]byte(dpkgSample))
	f.Add([]byte("Package: x\nStatus: install ok installed\n\n"))
	f.Add([]byte(""))
	f.Add([]byte("Package: x\nDescription: fold\n ed\n\nStatus: install ok installed\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, rec := range ParseDPKG(body, "/var/lib/dpkg/status") {
			if rec.Name == "" {
				t.Fatalf("record without a name from %q", body)
			}
		}
	})
}

func FuzzParseAPK(f *testing.F) {
	f.Add([]byte(apkSample))
	f.Add([]byte("P:a\nV:1\nA:x86_64\n"))
	f.Add([]byte(""))
	f.Add([]byte("P:a\nP:b\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, rec := range ParseAPK(body, "/lib/apk/db/installed") {
			if rec.Name == "" {
				t.Fatalf("record without a name from %q", body)
			}
		}
	})
}

func FuzzParsePacmanDesc(f *testing.F) {
	f.Add([]byte("%NAME%\nbash\n\n%VERSION%\n5.2\n\n%ARCH%\nx86_64\n"))
	f.Add([]byte(""))
	f.Add([]byte("%NAME%\n"))
	f.Add([]byte("%NAME%\na\n%NAME%\nb\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		sections := ParsePacmanDesc(body)
		// A header line must never become part of a value: that is how a
		// description starting with '%' would silently swallow the section
		// that follows it.
		for key, value := range sections {
			for _, line := range strings.Split(value, "\n") {
				if len(line) > 2 && line[0] == '%' && line[len(line)-1] == '%' {
					t.Fatalf("header %q leaked into the value of %s: %q", line, key, value)
				}
			}
		}
	})
}

func FuzzSplitPF(f *testing.F) {
	f.Add("bash-5.2_p37")
	f.Add("libpng-1.6.37-r1")
	f.Add("")
	f.Add("-1")
	f.Fuzz(func(t *testing.T, pf string) {
		name, version, ok := SplitPF(pf)
		if !ok {
			return
		}
		if name == "" || version == "" {
			t.Fatalf("SplitPF(%q) = (%q, %q)", pf, name, version)
		}
		if name+"-"+version != pf {
			t.Fatalf("SplitPF(%q) = (%q, %q) does not reassemble", pf, name, version)
		}
	})
}
