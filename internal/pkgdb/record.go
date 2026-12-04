// Package pkgdb holds the package-database parsers used by the `packages`
// collector (SPECS.md §6.10).
//
// Four of the five managers are plain text and are parsed in-tree:
//
//	dpkg     /var/lib/dpkg/status              control stanzas
//	apk      /lib/apk/db/installed             one key per line
//	pacman   /var/lib/pacman/local/*/desc      %SECTION% blocks
//	gentoo   /var/db/pkg/*/*/                  tiny key/value files
//
// rpm is the exception. Its databases are sqlite3, NDB or BDB, and
// github.com/anchore/go-rpmdb (MIT) sniffs all three from a single Open() call,
// read-only, in place. It is the one dependency this collector may add, and it
// is behind the `norpm` build tag.
//
// Everything here is a pure function of bytes: reading, budgets, privilege
// degradation and the cross-check against each manager's own tally belong to
// the collector. Keeping the parsers pure is what makes them fuzzable — they
// read files an attacker controls, and a panic there would take the whole
// audit down (SPECS.md §11).
//
// Ownership: the `packages` agent owns this package. It is shared by
// definition, so coordinate before changing its exported API — and never
// import it from another collector.
package pkgdb

import "strings"

// Record is one package, normalized across the five managers (SPECS.md §6.10).
//
// Fields a manager does not record are null, never an empty string that looks
// like a value: `epoch` and `release` exist only in rpm, `arch` is unknown for
// gentoo, `version` is absent for the dpkg entries dpkg never unpacked, and
// `source`/`source_version` are absent only where the format has no
// provenance at all. PURLs and CPEs are deliberately not built here — they
// need the distro→vendor table, which belongs to the local phase (§12).
type Record struct {
	Manager string `json:"manager"`
	Name    string `json:"name"`
	// Version is null when the manager recorded no version for the entry.
	// That is a real dpkg state, not a damaged file: a stanza with
	// `Status: install ok not-installed` (typically a package of a foreign
	// architecture that was never unpacked) carries no `Version:` line at
	// all. Dropping the entry would make the cross-check disagree with the
	// database forever, so the entry is kept and the missing field is null.
	Version       *string `json:"version"`
	Arch          *string `json:"arch"`
	Source        *string `json:"source"`
	SourceVersion *string `json:"source_version"`
	// Status is the manager's own vocabulary: the whole dpkg `Status:` value
	// ("install ok installed"), "present" for apk, "installed" elsewhere.
	Status  string  `json:"status"`
	Epoch   *int    `json:"epoch"`
	Release *string `json:"release"`
	// DB is the database the record came from, absolute inside the audited
	// root. For a container package it is a path below the MergedDir.
	DB string `json:"db"`
	// Container is the container's id verbatim — the same string §6.18
	// publishes as containers[].id, because the two results join on exactly
	// that field (§6.10). A truncated prefix is a different string: it joins
	// with nothing, and two ids can share it. Empty (and absent in JSON) for
	// the host, which is the common case.
	Container string `json:"container,omitempty"`
}

// str returns a pointer to s, or nil when s is empty: absent is absent, never
// an empty string that reads as a value (SPECS.md §6.3 makes the same rule for
// os-release, and it applies here for the same reason).
func str(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// splitLines splits a database file into lines. The tally and the parser go
// through the same split, so the two counts can only disagree when the parse
// itself is wrong — which is what the cross-check is for.
func splitLines(body []byte) []string {
	return strings.Split(string(body), "\n")
}

// CountPrefix counts the lines that start with prefix. This is a manager's own
// tally: dpkg fences every stanza with `Status:`, apk writes exactly one `P:`
// per package. Counting the raw bytes rather than trusting the parser is the
// point — the two numbers come from different code paths, so they can disagree
// (SPECS.md §6.10).
func CountPrefix(body []byte, prefix string) int {
	n := 0
	for _, line := range splitLines(body) {
		if strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}
