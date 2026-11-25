package packages

import (
	"fmt"
	"path"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// scanPacman reads /var/lib/pacman/local/<pkg>/desc, one INI-ish file per
// installed package. The directory listing is the manager's own tally: every
// package directory must yield one desc, and a directory that does not is a
// dropped package (SPECS.md §6.10).
func scanPacman(ctx *engine.Context, prefix string) scanResult {
	root := joinPath(prefix, pacmanLocal)
	res := scanResult{src: source{Manager: "pacman", DB: root}}

	entries, listingTruncated, err := listDirBounded(ctx, root, maxPacmanDirs)
	if err != nil {
		if !absentDB(err) {
			res.src.Found = true
			res.probs = append(res.probs, readProblem(root, err))
		}
		return res
	}
	res.src.Found = true

	// A listing that stopped early cannot be a tally: comparing a prefix of
	// the directory with the parser would report the budget as a parse error.
	// The packages found so far are still reported, with no tally at all.
	tally, tallyKnown := 0, !listingTruncated
	if listingTruncated {
		res.probs = append(res.probs, listingBudgetProblem(root, maxPacmanDirs))
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		tally++

		name := path.Join(root, entry.Name(), "desc")
		body, truncated, err := ctx.Root.ReadFileLimited(name, maxDescBytes)
		if err != nil {
			if !absentDB(err) {
				res.probs = append(res.probs, readProblem(name, err))
			}
			continue
		}
		if truncated {
			res.probs = append(res.probs, problem{
				code:    engine.CodeBudget,
				message: fmt.Sprintf("%s is larger than %d bytes; skipped", name, maxDescBytes),
			})
			continue
		}
		rec, ok := pkgdb.PacmanRecord(pkgdb.ParsePacmanDesc(body), name)
		if !ok {
			// A desc without NAME and VERSION is not a package we can name.
			// The tally mismatch that follows is the visible consequence.
			continue
		}
		res.pkgs = append(res.pkgs, rec)
		if wantsRaw(ctx, prefix) {
			if res.raw == nil {
				res.raw = map[string][]byte{}
			}
			res.raw[name] = body
		}
	}

	if tallyKnown {
		res.src.Tally = &tally
	}
	res.finish()
	return res
}
