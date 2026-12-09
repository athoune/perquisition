package packages

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"

	"github.com/athoune/perquisition/internal/engine"
)

// The database paths, absolute inside the audited root (SPECS.md §6.10). They
// are tried in the order given here; a manager whose database is absent is
// simply not this distro.
const (
	dpkgStatus    = "/var/lib/dpkg/status"
	apkInstalled  = "/lib/apk/db/installed"
	pacmanLocal   = "/var/lib/pacman/local"
	gentooPkgDB   = "/var/db/pkg"
	maxDescBytes  = 1 << 20  // one pacman desc
	maxGentooFile = 64 << 10 // one gentoo key file
)

// rpmCandidates are the three containers of the rpm database across the two
// layouts (SPECS.md §6.10, DEPENDENCIES.md §2.1): sqlite from Fedora 33 and
// RHEL 9 on, NDB for the SUSE era, BDB for RHEL 7 and older Fedora. The
// SLE/openSUSE layout lives under /usr/lib/sysimage/rpm.
//
// go-rpmdb sniffs the format from the file itself, so order is what matters
// here: an upgraded host can carry a stale BDB next to a live sqlite, and the
// live one must win.
var rpmCandidates = []string{
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages.db",
	"/var/lib/rpm/Packages",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/Packages",
}

// maxDBFile bounds one text database read. It is a var only so a test can feed
// a truncated file without writing a 32 MiB fixture (SPECS.md §11 asks for
// exactly that assertion).
var maxDBFile int64 = 32 << 20

// Budgets for the directory listings of pacman and gentoo. Both are two levels
// deep by construction, but a hostile or corrupt root can report an unbounded
// number of entries, and an unbounded listing is a full-disk scan (§1.4). The
// limit is on *entries* — files included — because that is what a listing
// allocates; the per-package reads are bounded separately.
const (
	maxPacmanDirs       = 200000
	maxGentooCategories = 10000
	maxGentooPackages   = 200000
)

// joinPath prefixes an audited path with a container MergedDir. Empty prefix
// means the host, so the same scan serves both.
func joinPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return path.Join(prefix, name)
}

// wantsRaw reports whether a scan should hold on to the bytes it read.
//
// Only the host's databases are exported: §6.10 lists the host's four text
// managers, and a container's copy belongs to its image rather than to this
// audit. Without the gate every container scan would read its databases into
// memory — up to 32 MiB of dpkg status each — for bytes nobody ever sees.
func wantsRaw(ctx *engine.Context, prefix string) bool {
	return ctx.RawPkgDB && prefix == ""
}

// absentDB reports whether err means "this manager is not installed here",
// which is the normal case on four hosts out of five and never a problem.
func absentDB(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// readProblem turns a read failure into a machine-readable reason. A denial is
// its own code because the local phase surfaces it differently from a file
// that simply could not be understood.
func readProblem(name string, err error) problem {
	if errors.Is(err, fs.ErrPermission) {
		return problem{
			code:    engine.CodePermission,
			message: fmt.Sprintf("cannot read %s: permission denied", name),
		}
	}
	return problem{
		code:    engine.CodeIncomplete,
		message: fmt.Sprintf("cannot read %s: %s", name, errText(err)),
	}
}

// errText is the cause of a path error without the path repeated in the
// message: PathError already names the file, and the caller adds it back.
func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// listingBudgetProblem is what a listing that hit its cap produces.
func listingBudgetProblem(db string, limit int) problem {
	return problem{
		code: engine.CodeBudget,
		message: fmt.Sprintf("%s: more than %d entries; listing stopped early",
			db, limit),
	}
}

// listDirBounded lists a directory through the audited root, in batches, and
// stops at limit entries.
//
// fsx.Root.ReadDir materializes every entry before a collector can count a
// single one, so a root with ten million entries in /var/db/pkg would be
// allocated before maxGentooCategories ever fired — the budget would bound the
// work but not the memory, which is the half that gets the audit killed (§1.4
// is about both). Reading in batches and stopping at the cap bounds both; the
// result is sorted afterwards because the order getdents returns belongs to
// the filesystem, not to us (§1.6).
func listDirBounded(ctx *engine.Context, dir string, limit int) ([]fs.DirEntry, bool, error) {
	f, err := ctx.Root.Open(dir)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	rd, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, false, &fs.PathError{Op: "readdir", Path: dir, Err: errNotDir}
	}

	const batch = 128
	var (
		entries   []fs.DirEntry
		truncated bool
	)
	for {
		part, err := rd.ReadDir(batch)
		for _, de := range part {
			if len(entries) >= limit {
				truncated = true
				break
			}
			entries = append(entries, de)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, false, err
		}
		if truncated || len(part) == 0 {
			break
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, truncated, nil
}

// errNotDir is the cause reported when a candidate path is a file: reading it
// as a listing is a caller mistake, and it must not read as "not this distro".
var errNotDir = errors.New("not a directory")

// walkStats counts the packages a two-level listing yielded against the global
// cap. The cap is what stops a root with 10 000 categories of 200 000 package
// directories from being walked to the end of time.
type walkStats struct {
	limit     int
	seen      int
	truncated bool
}

// over reports whether the listing hit its budget and records it once.
func (w *walkStats) over() bool {
	w.seen++
	if w.seen > w.limit {
		w.truncated = true
		return true
	}
	return false
}
