// Package packages is the package inventory of SPECS.md §6.10.
//
// It replaces the syft SBOM of the earlier design: the probe enumerates
// packages and stops there, because turning them into an SPDX or CycloneDX
// document is a job for the local phase, where binary size, dependency closure
// and CGO do not matter. Reading five databases is what the target has to do;
// the standards work is not.
//
// Five managers, one normalized record. Four of them are plain text and parsed
// in tree (dpkg, apk, pacman, gentoo); rpm is the one binary format, read with
// `anchore/go-rpmdb` — the one dependency, dropped by the `norpm` build tag.
//
// Two properties of this collector are load-bearing and easy to lose:
//
//   - Every parse is cross-checked against the manager's own count (the
//     `Status:` fence of a dpkg status file, the `P:` lines of an apk db, the
//     package directories of pacman and gentoo). A parser that silently drops
//     half the file is a security lie, so a mismatch is `partial`, never `ok`.
//   - The container part is a best-effort runtime extra: the Docker HTTP API
//     over its unix socket, no CLI, no jq. It degrades on its own (no socket,
//     no permission, no readable MergedDir) without taking the host inventory
//     with it.
package packages

import (
	"fmt"
	"sort"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/pkgdb"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "packages",
		Summary: "Installed package inventory (dpkg, apk, pacman, rpm, gentoo)",
		// The host inventory needs no root: package databases are world
		// readable (SPECS.md §7). The container part degrades on its own with
		// a machine-readable reason, so it does not make the collector
		// privileged — a host without Docker has nothing to degrade.
		Privileged: false,
		Priority:   90,
	}
}

// source records one manager probe: what was looked for, what was found and
// how many records it yielded against the manager's own tally. A manager whose
// database is absent is not an error — it is "not this distro" — but it stays
// visible here instead of disappearing from the output.
type source struct {
	Manager string `json:"manager"`
	DB      string `json:"db"`
	Found   bool   `json:"found"`
	Count   int    `json:"count"`
	// Tally is the manager's own count when it has one. rpm has none, and it
	// is null for a database that was not found at all.
	Tally *int `json:"tally"`
}

// container is the Docker metadata of one container, plus what its package
// databases yielded. Reason explains a zero count; it is never implicit.
type container struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
	State string `json:"state"`
	// MergedDir is the overlay upper/lower merge the API reported. Empty when
	// the runtime does not expose one (btrfs, zfs, containerd-only).
	MergedDir string `json:"merged_dir,omitempty"`
	Packages  int    `json:"packages"`
	// Distro is the container's own os-release: ID and VERSION_ID read from
	// *its* root, not the host's. Phase 2 namespaces each container's SBOM
	// with it (one SBOM per container — an Alpine container stamped with the
	// host's Ubuntu would be matched against the wrong advisory database).
	// null when no readable os-release exists (distroless, scratch, no merged
	// dir): an answer, not a gap — a scanner must refuse rather than borrow
	// the host's identity.
	Distro *containerDistro `json:"distro"`
	// Reason is why Packages is 0: "inspect failed", "no readable merged dir",
	// "no package database" or "no packages read". It is never implicit — a
	// container that could not be inventoried must be visible as such.
	Reason string `json:"reason,omitempty"`
}

// rawSkip is a database that --collect-raw-pkgdb refused to embed. Omitted
// silently would defeat the whole point of the flag (SPECS.md §6.10).
type rawSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type data struct {
	// Packages is the normalized inventory, sorted by
	// (manager, name, version, db) so two runs on the same input are
	// byte-identical (SPECS.md §1.6).
	Packages []pkgdb.Record `json:"packages"`
	// Sources is one entry per manager probed, in spec order.
	Sources []source `json:"sources"`
	// Containers is empty when no Docker socket answered.
	Containers []container `json:"containers,omitempty"`
	// RawDBs and RawDBsSkipped are only populated by --collect-raw-pkgdb.
	RawDBs        map[string]string `json:"raw_dbs,omitempty"`
	RawDBsSkipped []rawSkip         `json:"raw_dbs_skipped,omitempty"`
}

// problem is a reason to downgrade the result from ok to partial. Problems are
// ordered: the first one carries the error code of the result, the rest become
// notes, so the local phase branches on one code and still sees every cause.
type problem struct {
	code    engine.Code
	message string
}

// scans are the host managers, in the order of the SPECS.md §6.10 source
// table (dpkg, apk, pacman, rpm, gentoo). The same list is reused for a
// container MergedDir, which is why every scan takes a prefix: "" for the
// host, the merged root otherwise.
var scans = []func(*engine.Context, string) scanResult{
	scanDPKG,
	scanAPK,
	scanPacman,
	scanRPM,
	scanGentoo,
}

// scanResult is what one manager produced under one prefix. Notes are the
// causes worth telling about that are not degradations: a stale rpm sibling
// database that lost the race to the live one, for instance.
type scanResult struct {
	pkgs  []pkgdb.Record
	src   source
	raw   map[string][]byte
	probs []problem
	notes []string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	out := &data{Packages: []pkgdb.Record{}, Sources: []source{}}
	var (
		probs []problem
		notes []string
		raw   = map[string][]byte{}
	)

	for _, scan := range scans {
		res := scan(ctx, "")
		out.Sources = append(out.Sources, res.src)
		out.Packages = append(out.Packages, res.pkgs...)
		probs = append(probs, res.probs...)
		notes = append(notes, res.notes...)
		for path, body := range res.raw {
			raw[path] = body
		}
	}

	scanContainers(ctx, out, &probs, &notes)
	sortRecords(out.Packages)

	if ctx.RawPkgDB {
		maxFile, maxTotal := rawBudgets(ctx)
		out.RawDBs, out.RawDBsSkipped = exportRaw(raw, maxFile, maxTotal)
	}

	// Three outcomes, in order of what they mean:
	//
	//   - a problem anywhere means `partial`, even when nothing was found: a
	//     docker socket the probe could not dial on a host with no package
	//     database is exactly the §7 "without socket access" case, and
	//     returning `skipped` would swallow the only thing this run learned;
	//   - nothing found and nothing wrong is `skipped` — a distroless image
	//     or an empty root (SPECS.md §6.10), with the notes still attached,
	//     because "container inspection skipped" explains an empty answer;
	//   - otherwise `ok`.
	switch {
	case len(probs) > 0:
		res := engine.Partial(probs[0].code, probs[0].message, out)
		for _, p := range probs[1:] {
			res = res.WithNote(p.message)
		}
		return withNotes(res, notes)
	case anySourceFound(out):
		return withNotes(engine.OK(out), notes)
	default:
		return withNotes(engine.Skipped(engine.CodeNotFound,
			"no package database on this host"), notes)
	}
}

// withNotes appends the collector's notes to a result.
func withNotes(res *engine.Result, notes []string) *engine.Result {
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// anySourceFound reports whether the probe saw anything at all: a host
// database, or a container worth inventorying.
func anySourceFound(out *data) bool {
	for _, s := range out.Sources {
		if s.Found {
			return true
		}
	}
	return len(out.Containers) > 0
}

// sortRecords orders the inventory by (manager, name, version, db, container).
// The last two keys are not in the spec's sort order; they exist so the order
// is total and a duplicate never depends on map or directory iteration order.
// A null version sorts before every version, so the order stays total for the
// dpkg entries dpkg never gave a version to: output must be deterministic,
// and nil-pointer comparison in Go is not (it panics on == with a string).
func sortRecords(recs []pkgdb.Record) {
	sort.Slice(recs, func(i, j int) bool {
		a, b := recs[i], recs[j]
		if a.Manager != b.Manager {
			return a.Manager < b.Manager
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if c := cmpVersion(a.Version, b.Version); c != 0 {
			return c < 0
		}
		if a.DB != b.DB {
			return a.DB < b.DB
		}
		return a.Container < b.Container
	})
}

// cmpVersion orders two nullable versions, null first.
func cmpVersion(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case *a < *b:
		return -1
	case *a > *b:
		return 1
	default:
		return 0
	}
}

// finish records what this manager produced and runs the cross-check: the
// parser and the database must agree about how many packages exist
// (SPECS.md §6.10).
//
// The check is skipped when this manager already reported a problem: an
// explicit cause ("permission denied reading X") is more useful than a count,
// and the status is `partial` either way. What must never happen is an `ok`
// result over a mismatched tally, and that is guaranteed because a mismatch is
// only reachable when there is no other problem.
func (r *scanResult) finish() {
	r.src.Count = len(r.pkgs)
	if r.src.Tally == nil || len(r.probs) > 0 {
		return
	}
	if *r.src.Tally == len(r.pkgs) {
		return
	}
	r.probs = append(r.probs, problem{
		code: engine.CodeParseFailed,
		message: fmt.Sprintf("%s: parsed %d packages but the database declares %d",
			r.src.DB, len(r.pkgs), *r.src.Tally),
	})
}
