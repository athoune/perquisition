package packages

import (
	"fmt"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// gentooExtra are the files read only when --collect-raw-pkgdb asks for them.
// SLOT is not part of the normalized record (§6.10 fixes that shape) but the
// spec lists {PF, SLOT} as the raw coverage for gentoo, and it is one tiny
// read per package.
var gentooExtra = []string{"SLOT"}

// scanGentoo reads /var/db/pkg/<category>/<package-version>/, portage's
// per-package directories of key/value files.
//
// This is a two-level listing, not a walk: nothing below a package directory
// is a package, so descending into CONTENTS and the ebuild copy would be a
// full-disk scan for no answer (SPECS.md §1.4, §6.10 "no walk").
func scanGentoo(ctx *engine.Context, prefix string) scanResult {
	root := joinPath(prefix, gentooPkgDB)
	res := scanResult{src: source{Manager: "gentoo", DB: root}}

	categories, categoriesTruncated, err := listDirBounded(ctx, root, maxGentooCategories)
	if err != nil {
		if !absentDB(err) {
			res.src.Found = true
			res.probs = append(res.probs, readProblem(root, err))
		}
		return res
	}
	res.src.Found = true

	// The tally is the number of package directories. It is only published
	// when every level of the listing ran to the end: a prefix of the tree
	// counted against a full parse would be a mismatch that means nothing.
	tally, tallyKnown := walkStats{limit: maxGentooPackages}, !categoriesTruncated
	if categoriesTruncated {
		res.probs = append(res.probs, listingBudgetProblem(root, maxGentooCategories))
	}

categories:
	for _, category := range categories {
		if !category.IsDir() {
			continue
		}
		catDir := path.Join(root, category.Name())
		pkgs, pkgsTruncated, err := listDirBounded(ctx, catDir, maxGentooPackages)
		if err != nil {
			res.probs = append(res.probs, readProblem(catDir, err))
			continue
		}
		if pkgsTruncated {
			tallyKnown = false
			res.probs = append(res.probs, listingBudgetProblem(catDir, maxGentooPackages))
		}

		for _, pkgDir := range pkgs {
			if !pkgDir.IsDir() {
				continue
			}
			if tally.over() {
				tallyKnown = false
				res.probs = append(res.probs, listingBudgetProblem(root, maxGentooPackages))
				break categories
			}

			dir := path.Join(catDir, pkgDir.Name())
			rec, ok := gentooRecord(ctx, dir, prefix, &res)
			if !ok {
				continue
			}
			res.pkgs = append(res.pkgs, rec)
		}
	}

	if tallyKnown {
		res.src.Tally = &tally.seen
	}
	res.finish()
	return res
}

// gentooRecord reads one package directory and normalizes it, reporting read
// failures on the way (a denial must not silently become a tally mismatch).
func gentooRecord(ctx *engine.Context, dir, prefix string, res *scanResult) (pkgdb.Record, bool) {
	name := path.Join(dir, "PF")
	body, truncated, err := ctx.Root.ReadFileLimited(name, maxGentooFile)
	if err != nil {
		if !absentDB(err) {
			res.probs = append(res.probs, readProblem(name, err))
		}
		return pkgdb.Record{}, false
	}
	if truncated {
		res.probs = append(res.probs, problem{
			code:    engine.CodeBudget,
			message: fmt.Sprintf("%s is larger than %d bytes; skipped", name, maxGentooFile),
		})
		return pkgdb.Record{}, false
	}

	pf := strings.TrimSpace(string(body))
	rec, ok := pkgdb.ParseGentooPF(pf, dir)
	if !ok {
		res.probs = append(res.probs, problem{
			code:    engine.CodeParseFailed,
			message: fmt.Sprintf("%s: %q is not a package-version string", name, pf),
		})
		return pkgdb.Record{}, false
	}

	if wantsRaw(ctx, prefix) {
		if res.raw == nil {
			res.raw = map[string][]byte{}
		}
		res.raw[name] = body
		for _, key := range gentooExtra {
			extra := path.Join(dir, key)
			if b, _, err := ctx.Root.ReadFileLimited(extra, maxGentooFile); err == nil {
				res.raw[extra] = b
			}
		}
	}
	return rec, true
}
