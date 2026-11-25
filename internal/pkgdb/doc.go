// Package pkgdb will hold the package-database parsers used by the `packages`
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
// read-only, in place. It is the one dependency this collector may add.
//
// Ownership: the `packages` agent owns this package. It is shared by definition,
// so coordinate before changing its exported API — and never import it from
// another collector.
package pkgdb
