//go:build norpm

package provenance

import (
	"fmt"

	"github.com/athoune/perquisition/internal/engine"
)

// rpmCandidates mirrors the build-tagged file so the absence of a backend is
// still detectable: a host with a database we cannot read must report a
// coverage gap, not a clean list of unowned paths (AGENTS.md rule 8).
var rpmCandidates = []string{
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages.db",
	"/var/lib/rpm/Packages",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/Packages",
}

// lookupRPM reports the database as unreadable rather than absent.
//
// This build has no rpm backend (`-tags norpm`, DEPENDENCIES.md §2.1). On a
// dpkg host that is irrelevant and silent; on an rpm host it is the difference
// between "nothing is hand-installed" and "we could not see", so it degrades
// the result.
func lookupRPM(ctx *engine.Context, wanted map[string]bool) managerOutcome {
	res := managerOutcome{owners: map[string]*owner{}}
	db := rpmCandidates[0]
	res.cov = manager{Manager: "rpm", DB: &db}

	for _, candidate := range rpmCandidates {
		if !ctx.Root.Exists(candidate) {
			continue
		}
		note := "rpm database present but this build has no rpm backend (-tags norpm)"
		res.cov.DB = &candidate
		res.cov.Note = &note
		res.problems = append(res.problems, problem{engine.CodeUnsupported, fmt.Sprintf(
			"%s: this build cannot read the rpm database (-tags norpm); paths below are not exhaustively attributed",
			candidate)})
		return res
	}

	note := "no rpm database"
	res.cov.Note = &note
	return res
}
