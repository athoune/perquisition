package packages

import (
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// scanAPK reads /lib/apk/db/installed, Alpine's flat database of one record
// per package with single-letter keys. /lib is a symlink to /usr/lib on a
// merged-usr system and the root resolver re-anchors it, so one path is enough
// (SPECS.md §6.10).
func scanAPK(ctx *engine.Context, prefix string) scanResult {
	name := joinPath(prefix, apkInstalled)
	res := scanResult{src: source{Manager: "apk", DB: name}}

	body, truncated, err := ctx.Root.ReadFileLimited(name, maxDBFile)
	if err != nil {
		if !absentDB(err) {
			res.src.Found = true
			res.probs = append(res.probs, readProblem(name, err))
		}
		return res
	}
	res.src.Found = true

	if truncated {
		res.probs = append(res.probs, problem{
			code:    engine.CodeBudget,
			message: name + " is larger than the read budget; refusing to parse a truncated database",
		})
		return res
	}

	// Every package carries exactly one `P:` line, so the line count is the
	// database's own tally (SPECS.md §6.10).
	tally := pkgdb.CountPrefix(body, "P:")
	res.src.Tally = &tally
	res.pkgs = pkgdb.ParseAPK(body, name)
	if wantsRaw(ctx, prefix) {
		res.raw = map[string][]byte{name: body}
	}
	res.finish()
	return res
}
