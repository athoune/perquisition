package provenance

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// Database locations, absolute inside the audited root. The same list as §6.10
// minus the raw-package-db machinery: this collector reads the databases only
// to answer a path question.
const (
	dpkgStatus   = "/var/lib/dpkg/status"
	dpkgInfoDir  = "/var/lib/dpkg/info"
	apkInstalled = "/lib/apk/db/installed"
	pacmanLocal  = "/var/lib/pacman/local"
	gentooPkgDB  = "/var/db/pkg"
)

// Budgets. Every one of them is published when it bites, because a truncated
// ownership index turns "unowned" into a lie (AGENTS.md rule 8).
const (
	maxDBFile        = 32 << 20
	maxDpkgLists     = 20000
	maxDpkgListBytes = 4 << 20
	maxDpkgTotal     = 96 << 20
	maxPacmanDirs    = 50000
	maxPacmanBytes   = 1 << 20
	maxGentooCats    = 10000
	maxGentooPkgs    = 200000
	maxGentooBytes   = 1 << 20
)

// managerOutcome is what one database answered.
type managerOutcome struct {
	owners   map[string]*owner
	cov      manager
	problems []problem
}

// ownersLookup is the merged answer of every database.
type ownersLookup struct {
	owners   map[string]*owner
	coverage []manager
	problems []problem
	// conflicts are paths claimed by two managers (an `alien` host). The first
	// manager in spec order is published and the conflict is reported: a
	// conflict averaged into one answer is a fact destroyed (§6.13).
	conflicts []problem
	// found counts the databases that were actually read.
	found int
}

// lookupOwners asks every manager who owns a wanted path.
//
// The lookup is inverted on purpose: it walks the database once and tests each
// recorded path against the wanted set, so the cost depends on the host, not on
// how many executables are running. A per-path query would be O(paths ×
// packages) on dpkg, which has no reverse index at all.
func lookupOwners(ctx *engine.Context, wanted map[string]bool) ownersLookup {
	// `coverage` starts as an empty slice, not nil: the collector promises that
	// a list is always an array, and an audit with nothing to attribute
	// published `"managers": null` — the one array in the collector a consumer
	// had to special-case, in the artifact consumers test against.
	out := ownersLookup{owners: map[string]*owner{}, coverage: []manager{}}
	if len(wanted) == 0 {
		// No path to attribute: no database is opened, and none is claimed to
		// have been. The empty coverage block is what tells the caller (and the
		// note it writes) that nothing was consulted — a caller that announced
		// "no database was readable" from this would be reporting on files it
		// never opened.
		return out
	}

	for _, probe := range []func(*engine.Context, map[string]bool) managerOutcome{
		lookupDpkg, lookupAPK, lookupPacman, lookupGentoo, lookupRPM,
	} {
		res := probe(ctx, wanted)
		out.coverage = append(out.coverage, res.cov)
		if res.cov.Read {
			out.found++
		}
		out.problems = append(out.problems, res.problems...)
		paths := make([]string, 0, len(res.owners))
		for p := range res.owners {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			o := res.owners[p]
			if prev, ok := out.owners[p]; ok {
				out.conflicts = append(out.conflicts, problem{engine.CodeIncomplete,
					fmt.Sprintf("%s is claimed by both %s:%s and %s:%s; the first is published",
						p, prev.Manager, prev.Name, o.Manager, o.Name)})
				continue
			}
			out.owners[p] = o
		}
	}
	return out
}

// want reports whether p is one of the paths being attributed. Directories
// recorded with a trailing slash never match an executable, so they are not
// normalized away — comparing exactly is what keeps the index honest.
func want(wanted map[string]bool, p string) bool {
	return wanted[p]
}

// lookupDpkg reads /var/lib/dpkg/info/<pkg>.list for every *installed* package.
//
// Only installed packages count: dpkg keeps the .list of a removed one, and
// attributing a binary that now lives in /usr/local/bin to a package that was
// removed months ago would be a confident wrong answer. The dpkg status file is
// therefore read first, and it is the authority on what is installed.
func lookupDpkg(ctx *engine.Context, wanted map[string]bool) managerOutcome {
	res := managerOutcome{owners: map[string]*owner{}}
	db := dpkgStatus
	res.cov = manager{Manager: "dpkg", DB: &db}

	body, truncated, err := ctx.Root.ReadFileLimited(dpkgStatus, maxDBFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			note := "no dpkg status file"
			res.cov.Note = &note
			return res
		}
		res.problems = append(res.problems, problem{engine.CodeIncomplete,
			fmt.Sprintf("%s: %s", dpkgStatus, errText(err))})
		note := "dpkg status file unreadable"
		res.cov.Note = &note
		return res
	}
	if truncated {
		res.problems = append(res.problems, problem{engine.CodeBudget,
			fmt.Sprintf("%s is larger than %d bytes; the installed set may be short", dpkgStatus, maxDBFile)})
	}

	installed := map[string]pkgdb.Record{}
	for _, rec := range pkgdb.ParseDPKG(body, dpkgStatus) {
		if !dpkgPresent(rec.Status) {
			continue
		}
		installed[rec.Name] = rec
		if rec.Arch != nil {
			installed[rec.Name+":"+*rec.Arch] = rec
		}
	}

	entries, err := ctx.Root.ReadDir(dpkgInfoDir)
	if err != nil {
		note := "no /var/lib/dpkg/info: the file lists are absent"
		if !errors.Is(err, fs.ErrNotExist) {
			note = "cannot list " + dpkgInfoDir
			res.problems = append(res.problems, problem{engine.CodeIncomplete, note})
		}
		res.cov.Note = &note
		return res
	}

	var (
		read    int
		total   int
		stopped string
	)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".list") {
			continue
		}
		key := strings.TrimSuffix(name, ".list")
		rec, ok := installed[key]
		if !ok {
			// Removed-but-not-purged: dpkg keeps the file list forever, and it
			// describes files that were deleted. This is the normal state of
			// every Debian host, so it is not a coverage gap — it is why the
			// status file is read before the lists.
			continue
		}
		if read >= maxDpkgLists {
			stopped = fmt.Sprintf("stopped after %d file lists", read)
			break
		}
		if total >= maxDpkgTotal {
			stopped = fmt.Sprintf("stopped after %d bytes of file lists", total)
			break
		}

		listPath := path.Join(dpkgInfoDir, name)
		list, truncated, err := ctx.Root.ReadFileLimited(listPath, maxDpkgListBytes)
		if err != nil {
			res.problems = append(res.problems, problem{engine.CodeIncomplete,
				fmt.Sprintf("%s: %s", listPath, errText(err))})
			continue
		}
		if truncated {
			res.problems = append(res.problems, problem{engine.CodeBudget,
				fmt.Sprintf("%s is larger than %d bytes; that package's files are partly unattributed", listPath, maxDpkgListBytes)})
			continue
		}
		read++
		total += len(list)

		for _, line := range strings.Split(string(list), "\n") {
			if !want(wanted, line) {
				continue
			}
			if _, seen := res.owners[line]; seen {
				continue
			}
			res.owners[line] = dpkgOwner(rec)
		}
	}

	res.cov.Read = true
	res.cov.Files = read
	if stopped != "" {
		res.problems = append(res.problems, problem{engine.CodeBudget,
			"dpkg: " + stopped + "; some paths may look unowned for that reason"})
	}
	return res
}

// dpkgPresent reports whether dpkg believes a package's files are on disk.
//
// The three fields are desire/flag/state. The desire field is `install` *or*
// `hold` — a held package is installed, and a prefix check on "install" would
// drop every held one. The state field distinguishes the states that leave
// files behind (`installed`, and the `unpacked`/`half-configured`/triggers
// states of an interrupted upgrade, whose files are already unpacked) from the
// two that do not: `config-files` (removed, not purged) and `not-installed`.
// dpkg keeps the `.list` of a removed package forever, so attributing a
// binary to one would be a confident wrong answer.
func dpkgPresent(status string) bool {
	fields := strings.Fields(status)
	if len(fields) != 3 || fields[1] != "ok" {
		return false
	}
	switch fields[2] {
	case "installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
		return true
	}
	return false
}

// dpkgOwner turns a record into an owner. Source is carried because the local
// phase builds a PURL from it.
func dpkgOwner(rec pkgdb.Record) *owner {
	return &owner{
		Manager: rec.Manager, Name: rec.Name, Version: rec.Version,
		Arch: rec.Arch, Source: rec.Source, DB: rec.DB,
	}
}

// lookupAPK reads the file entries of /lib/apk/db/installed.
//
// The format interleaves `F:` (a directory) with the `R:` lines that follow it,
// so ownership is a piece of parser state, not a record: pkgdb.ParseAPK keeps
// the first value of a repeated key, which is right for a package record and
// wrong for a file list. Hence a dedicated scanner here rather than a change to
// the shared parser, which belongs to `packages` (§6.10).
func lookupAPK(ctx *engine.Context, wanted map[string]bool) managerOutcome {
	res := managerOutcome{owners: map[string]*owner{}}
	db := apkInstalled
	res.cov = manager{Manager: "apk", DB: &db}

	body, truncated, err := ctx.Root.ReadFileLimited(apkInstalled, maxDBFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			note := "no apk database"
			res.cov.Note = &note
			return res
		}
		res.problems = append(res.problems, problem{engine.CodeIncomplete,
			fmt.Sprintf("%s: %s", apkInstalled, errText(err))})
		note := "apk database unreadable"
		res.cov.Note = &note
		return res
	}
	if truncated {
		res.problems = append(res.problems, problem{engine.CodeBudget,
			fmt.Sprintf("%s is larger than %d bytes; the file index is partial", apkInstalled, maxDBFile)})
	}

	var (
		name, version, origin, arch string
		dir                         string
	)
	for _, line := range strings.Split(string(body), "\n") {
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		value := line[2:]
		switch line[0] {
		case 'P':
			// A second P: starts the next record even without a blank line.
			name, version, origin, arch, dir = value, "", "", "", ""
		case 'V':
			version = value
		case 'o':
			origin = value
		case 'A':
			arch = value
		case 'F':
			dir = value
		case 'R':
			if dir == "" || value == "" {
				continue
			}
			p := path.Join("/", dir, value)
			if !want(wanted, p) {
				continue
			}
			if _, seen := res.owners[p]; seen {
				continue
			}
			res.owners[p] = &owner{
				Manager: "apk", Name: name, Version: optString(version),
				Arch: optString(arch), Source: optString(origin), DB: apkInstalled,
			}
		}
	}

	res.cov.Read = true
	res.cov.Files = 1
	return res
}

// lookupPacman reads /var/lib/pacman/local/<pkg>/files, one file per package.
// The desc file is read only for a package that actually owns a wanted path,
// which keeps a two-directory listing cheap.
func lookupPacman(ctx *engine.Context, wanted map[string]bool) managerOutcome {
	res := managerOutcome{owners: map[string]*owner{}}
	db := pacmanLocal
	res.cov = manager{Manager: "pacman", DB: &db}

	entries, err := ctx.Root.ReadDir(pacmanLocal)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			note := "no pacman database"
			res.cov.Note = &note
			return res
		}
		res.problems = append(res.problems, problem{engine.CodeIncomplete,
			fmt.Sprintf("%s: %s", pacmanLocal, errText(err))})
		note := "pacman database unreadable"
		res.cov.Note = &note
		return res
	}

	var read int
	var stopped bool
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if read >= maxPacmanDirs {
			stopped = true
			break
		}
		dir := path.Join(pacmanLocal, entry.Name())
		body, truncated, err := ctx.Root.ReadFileLimited(dir+"/files", maxPacmanBytes)
		if err != nil {
			continue // a package directory without a file list owns no path
		}
		if truncated {
			res.problems = append(res.problems, problem{engine.CodeBudget,
				fmt.Sprintf("%s/files is larger than %d bytes; that package's files are partly unattributed", dir, maxPacmanBytes)})
			continue
		}
		read++

		var rec *pkgdb.Record
		for _, line := range strings.Split(string(body), "\n") {
			if line == "" || strings.HasPrefix(line, "%") || strings.HasSuffix(line, "/") {
				continue
			}
			p := "/" + line
			if !want(wanted, p) {
				continue
			}
			if _, seen := res.owners[p]; seen {
				continue
			}
			if rec == nil {
				desc, _, err := ctx.Root.ReadFileLimited(dir+"/desc", maxPacmanBytes)
				if err != nil {
					continue
				}
				r, ok := pkgdb.PacmanRecord(pkgdb.ParsePacmanDesc(desc), dir+"/desc")
				if !ok {
					continue
				}
				rec = &r
			}
			o := dpkgOwner(*rec)
			o.Manager = "pacman"
			res.owners[p] = o
		}
	}

	res.cov.Read = true
	res.cov.Files = read
	if stopped {
		res.problems = append(res.problems, problem{engine.CodeBudget,
			fmt.Sprintf("pacman: stopped after %d package directories", read)})
	}
	return res
}

// lookupGentoo reads /var/db/pkg/<cat>/<pkg>/CONTENTS.
func lookupGentoo(ctx *engine.Context, wanted map[string]bool) managerOutcome {
	res := managerOutcome{owners: map[string]*owner{}}
	db := gentooPkgDB
	res.cov = manager{Manager: "gentoo", DB: &db}

	categories, err := ctx.Root.ReadDir(gentooPkgDB)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			note := "no gentoo package database"
			res.cov.Note = &note
			return res
		}
		res.problems = append(res.problems, problem{engine.CodeIncomplete,
			fmt.Sprintf("%s: %s", gentooPkgDB, errText(err))})
		note := "gentoo package database unreadable"
		res.cov.Note = &note
		return res
	}

	var read, cats int
	var stopped bool
	for _, category := range categories {
		if !category.IsDir() {
			continue
		}
		if cats >= maxGentooCats {
			stopped = true
			break
		}
		cats++
		catDir := path.Join(gentooPkgDB, category.Name())
		packages, err := ctx.Root.ReadDir(catDir)
		if err != nil {
			res.problems = append(res.problems, problem{engine.CodeIncomplete,
				fmt.Sprintf("%s: %s", catDir, errText(err))})
			continue
		}
		for _, pkg := range packages {
			if !pkg.IsDir() {
				continue
			}
			if read >= maxGentooPkgs {
				stopped = true
				break
			}
			dir := path.Join(catDir, pkg.Name())
			body, truncated, err := ctx.Root.ReadFileLimited(dir+"/CONTENTS", maxGentooBytes)
			if err != nil {
				continue
			}
			if truncated {
				res.problems = append(res.problems, problem{engine.CodeBudget,
					fmt.Sprintf("%s/CONTENTS is larger than %d bytes; that package's files are partly unattributed", dir, maxGentooBytes)})
				continue
			}
			read++

			var rec *pkgdb.Record
			for _, line := range strings.Split(string(body), "\n") {
				fields := strings.Fields(line)
				// `obj /usr/bin/foo <md5> <mtime>`, `sym /usr/bin/foo -> …`,
				// `dir /usr/bin`. Only obj and sym name a file.
				if len(fields) < 2 || (fields[0] != "obj" && fields[0] != "sym") {
					continue
				}
				if !want(wanted, fields[1]) {
					continue
				}
				if _, seen := res.owners[fields[1]]; seen {
					continue
				}
				if rec == nil {
					pf, _, err := ctx.Root.ReadFileLimited(dir+"/PF", 64<<10)
					if err != nil {
						continue
					}
					r, ok := pkgdb.ParseGentooPF(strings.TrimSpace(string(pf)), dir)
					if !ok {
						continue
					}
					rec = &r
				}
				o := dpkgOwner(*rec)
				o.Manager = "gentoo"
				res.owners[fields[1]] = o
			}
		}
		if stopped {
			break
		}
	}

	res.cov.Read = true
	res.cov.Files = read
	if stopped {
		res.problems = append(res.problems, problem{engine.CodeBudget,
			fmt.Sprintf("gentoo: stopped after %d package directories", read)})
	}
	return res
}

// optString keeps the pkgdb rule: absent is null, never an empty string that
// reads like a value.
func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
