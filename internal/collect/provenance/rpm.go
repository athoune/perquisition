//go:build !norpm

package provenance

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	// go-rpmdb opens the database through database/sql without choosing a
	// driver; glebarez/go-sqlite is the pure-Go choice DEPENDENCIES.md §2.1
	// justifies, and `-tags norpm` drops it with the rest of the closure.
	rpmdb "github.com/anchore/go-rpmdb/pkg"
	_ "github.com/glebarez/go-sqlite"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// rpmCandidates are the three containers of the rpm database across the two
// layouts (§6.10). The list is duplicated from `packages` because it is
// unexported there and the two collectors are separate packages by contract:
// going through a shared export would be an engine decision, not a collector
// one (AGENTS.md, "If you need the engine changed").
var rpmCandidates = []string{
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages.db",
	"/var/lib/rpm/Packages",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/Packages",
}

// rpmFileBudget bounds the file-list walk. A large host has under a million
// recorded paths; beyond that, the deadline below usually bites first, and both
// are published when they do.
const (
	rpmFileBudget = 2000000
	rpmTimeBudget = 5 * time.Second
)

// lookupRPM reads the file lists of the rpm database.
//
// go-rpmdb gives every package's paths from one open database, so the cost is
// one read and a filter — the wanted set is built first and nothing is
// retained, which is what keeps a million-path database from becoming a
// million-path map in a 256 MB process (§4).
func lookupRPM(ctx *engine.Context, wanted map[string]bool) managerOutcome {
	res := managerOutcome{owners: map[string]*owner{}}
	db := rpmCandidates[0]
	res.cov = manager{Manager: "rpm", DB: &db}

	var attempts []problem
	for _, candidate := range rpmCandidates {
		if !ctx.Root.Exists(candidate) {
			continue
		}
		dbPath := candidate
		res.cov.DB = &dbPath

		host, err := rpmOSPath(ctx.Root, candidate)
		if err != nil {
			attempts = append(attempts, problem{engine.CodeIncomplete, err.Error()})
			continue
		}
		handle, err := rpmdb.Open(host)
		if err != nil {
			attempts = append(attempts, problem{engine.CodeParseFailed, fmt.Sprintf(
				"%s: not a database this build can read: %s", candidate, errText(err))})
			continue
		}
		infos, err := handle.ListPackages()
		if err != nil {
			_ = handle.Close()
			attempts = append(attempts, problem{engine.CodeParseFailed, fmt.Sprintf(
				"%s: cannot list packages: %s", candidate, errText(err))})
			continue
		}

		recs := pkgdb.RPMRecords(infos, candidate)
		deadline := time.Now().Add(rpmTimeBudget)
		var (
			walked  int
			stopped string
		)
		for i, info := range infos {
			if time.Now().After(deadline) {
				stopped = fmt.Sprintf("stopped after %d packages (deadline)", i)
				break
			}
			if walked >= rpmFileBudget {
				stopped = fmt.Sprintf("stopped after %d file entries (budget)", walked)
				break
			}
			files, err := info.InstalledFileNames()
			if err != nil {
				// One unreadable header is not the whole database; the count of
				// affected packages is what makes the gap visible.
				attempts = append(attempts, problem{engine.CodeIncomplete, fmt.Sprintf(
					"%s: file list of %s unreadable: %s", candidate, info.Name, errText(err))})
				continue
			}
			walked += len(files)
			for _, f := range files {
				if !want(wanted, f) {
					continue
				}
				if _, seen := res.owners[f]; seen {
					continue
				}
				rec := recs[i]
				res.owners[f] = &owner{
					Manager: "rpm", Name: rec.Name, Version: rec.Version,
					Arch: rec.Arch, Source: rec.Source, DB: candidate,
				}
			}
		}
		_ = handle.Close()

		res.cov.Read = true
		res.cov.Files = len(recs)
		if stopped != "" {
			res.problems = append(res.problems, problem{engine.CodeBudget, "rpm: " + stopped})
		}
		// A candidate that failed is context only when a later one answered:
		// an upgraded host keeps a stale BDB next to a live sqlite.
		res.problems = append(res.problems, attempts...)
		return res
	}

	note := "no rpm database"
	if len(attempts) > 0 {
		res.problems = append(res.problems, attempts...)
		note = "rpm database present but unreadable"
	}
	res.cov.Note = &note
	return res
}

// rpmOSPath maps an audited path onto a real OS path for go-rpmdb.
//
// This is a deliberate duplicate of the helper in `packages` (unexported
// there): the collector contract forbids sharing code through a private import,
// and moving it to fsx is an engine change with its own branch. The reasoning
// is the same and worth restating: the path is refused unless it resolves
// inside the audited tree, because go-rpmdb builds its sqlite DSN by
// concatenation and an absolute symlink in a mounted image must not point the
// probe at the operator's own disk (§1.2).
func rpmOSPath(root *fsx.Root, name string) (string, error) {
	joined := filepath.Join(root.Dir(), filepath.FromSlash(name))
	if strings.ContainsAny(joined, "?#") {
		return "", fmt.Errorf("%s: path contains a character that would change how the database is opened", name)
	}
	resolved, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", fmt.Errorf("%s: cannot be resolved inside the audited root: %s", name, errText(err))
	}
	base := filepath.Clean(root.Dir())
	if canonical, err := filepath.EvalSymlinks(base); err == nil {
		base = canonical
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s resolves outside the audited root", name)
	}
	return resolved, nil
}
