//go:build !norpm

package packages

import (
	"fmt"
	"path/filepath"
	"strings"

	// go-rpmdb opens the database through database/sql but deliberately does
	// not choose a driver: its own cmd/rpmdb blank-imports one, and so does
	// every consumer. glebarez/go-sqlite is the pure-Go choice DEPENDENCIES.md
	// §2.1 justifies (no cgo, BSD-3), and `-tags norpm` drops it along with
	// the rest of the rpm closure.
	rpmdb "github.com/anchore/go-rpmdb/pkg"
	_ "github.com/glebarez/go-sqlite"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// scanRPM reads the one package database that is not text. go-rpmdb sniffs
// sqlite3, NDB and BDB from a single path, so the collector's whole job here
// is picking the candidate that exists and handing it over (SPECS.md §6.10).
func scanRPM(ctx *engine.Context, prefix string) scanResult {
	res := scanResult{src: source{Manager: "rpm", DB: joinPath(prefix, rpmCandidates[0])}}

	// Candidates that failed are held back until we know whether a later one
	// answered: an upgraded host keeps a stale BDB next to a live sqlite, and
	// "the leftover is unreadable" is context, not a degradation, when the
	// inventory in front of us is complete.
	var attempts []problem

	for _, candidate := range rpmCandidates {
		name := joinPath(prefix, candidate)
		if !ctx.Root.Exists(name) {
			continue
		}
		res.src.Found = true
		res.src.DB = name

		host, err := hostOSPath(ctx.Root, name)
		if err != nil {
			attempts = append(attempts, problem{
				code:    engine.CodeIncomplete,
				message: err.Error(),
			})
			continue
		}

		db, err := rpmdb.Open(host)
		if err != nil {
			attempts = append(attempts, problem{
				code: engine.CodeParseFailed,
				message: fmt.Sprintf("%s: not a database this build can read: %s",
					name, errText(err)),
			})
			continue
		}
		infos, listErr := db.ListPackages()
		_ = db.Close()
		if listErr != nil {
			attempts = append(attempts, problem{
				code:    engine.CodeParseFailed,
				message: fmt.Sprintf("%s: cannot list packages: %s", name, errText(listErr)),
			})
			continue
		}

		res.pkgs = append(res.pkgs, pkgdb.RPMRecords(infos, name)...)
		for _, a := range attempts {
			res.notes = append(res.notes, a.message)
		}
		res.finish()
		return res
	}

	// Nothing opened: every candidate that existed failed, and that is a real
	// degradation rather than a missing database.
	res.probs = append(res.probs, attempts...)
	res.finish()
	return res
}

// hostOSPath maps an audited path onto a real OS path.
//
// go-rpmdb opens the database by OS path (it sniffs the header bytes and then
// asks sqlite for `file:…?mode=ro&immutable=1`), so it cannot read through an
// fsx.Root. The root's own directory is the base, symlinks are resolved the
// same way the resolver resolves them, and the result is refused unless it
// still sits inside the audited tree — otherwise a symlink planted in a
// mounted image would point the probe at the operator's own disk (SPECS.md
// §1.2, AGENTS.md "never os.ReadFile on an absolute path").
//
// Two limitations are accepted here rather than papered over:
//
//   - False refusals. EvalSymlinks follows an absolute symlink against the
//     *host* root while fsx re-anchors it inside the audited tree, so an image
//     whose /var/lib/rpm (or its final symlink) points at
//     /usr/lib/sysimage/rpm with an absolute target is refused here even
//     though the auditor's view holds a valid file — we lose the rpm inventory
//     instead of risking the operator's disk. The honest fix is fsx exposing
//     its chroot-resolved path (Root.OSPath); that is an engine change, not a
//     collector one.
//   - TOCTOU. The containment check and rpmdb.Open are two steps with a
//     symlink swap in between. go-rpmdb accepts a path, not a file
//     descriptor, so a race-free fix is not available in-tree; the window is
//     named here instead of pretending it away. Auditing an untrusted tree
//     live is the product's premise, and the check still catches every
//     symlink that is already there.
func hostOSPath(root *fsx.Root, name string) (string, error) {
	joined := filepath.Join(root.Dir(), filepath.FromSlash(name))
	// go-rpmdb builds a sqlite DSN with fmt.Sprintf("file:%s?mode=ro…"), so a
	// '?' or '#' in the path would truncate the query and the database would
	// be opened read-write — a write on an audited tree, which §1.2 forbids
	// outright. Refuse rather than guess at sqlite's parsing.
	if strings.ContainsAny(joined, "?#") {
		return "", fmt.Errorf("%s: path contains a character that would change how the database is opened", name)
	}
	resolved, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", fmt.Errorf("%s: cannot be resolved inside the audited root: %s",
			name, errText(err))
	}
	base := filepath.Clean(root.Dir())
	// The root directory itself may sit behind a symlink (/var -> /private/var
	// on macOS): compare canonical paths or every fixture root looks like an
	// escape.
	if canonical, err := filepath.EvalSymlinks(base); err == nil {
		base = canonical
	}
	// Relative rather than a prefix match: "/" is its own prefix in a way that
	// would reject everything (base + separator is "//"), and ".." is the only
	// way out of a directory.
	rel, err := filepath.Rel(base, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s resolves outside the audited root", name)
	}
	return resolved, nil
}
