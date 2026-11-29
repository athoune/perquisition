//go:build !norpm

package packages

import (
	"fmt"
	"strings"

	// go-rpmdb opens the database through database/sql but deliberately does
	// not choose a driver: its own cmd/rpmdb blank-imports one, and so does
	// every consumer. glebarez/go-sqlite is the pure-Go choice DEPENDENCIES.md
	// §2.1 justifies (no cgo, BSD-3), and `-tags norpm` drops it along with
	// the rest of the rpm closure.
	rpmdb "github.com/anchore/go-rpmdb/pkg"
	_ "github.com/glebarez/go-sqlite"

	"github.com/athoune/perquisition/internal/engine"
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

		host, err := ctx.Root.OSPath(name)
		if err != nil {
			attempts = append(attempts, problem{
				code:    engine.CodeIncomplete,
				message: errText(err),
			})
			continue
		}
		// go-rpmdb builds a sqlite DSN with fmt.Sprintf("file:%s?mode=ro…"),
		// so a '?' or '#' in the path would truncate the query and the database
		// would be opened read-write — a write on an audited tree, which §1.2
		// forbids outright. Refuse rather than guess at sqlite's parsing.
		if strings.ContainsAny(host, "?#") {
			attempts = append(attempts, problem{
				code: engine.CodeIncomplete,
				message: fmt.Sprintf("%s: path contains a character that would change how the database is opened",
					name),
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
