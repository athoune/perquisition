package packages

import (
	"fmt"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/pkgdb"
)

// scanDPKG reads /var/lib/dpkg/status, the control-stanza file dpkg has kept
// unchanged since 1995. Everything else on a Debian host is derived from it,
// which is why it is the one file this collector reads for dpkg.
func scanDPKG(ctx *engine.Context, prefix string) scanResult {
	name := joinPath(prefix, dpkgStatus)
	res := scanResult{src: source{Manager: "dpkg", DB: name}}

	body, truncated, err := ctx.Root.ReadFileLimited(name, maxDBFile)
	if err != nil {
		if !absentDB(err) {
			res.src.Found = true
			res.probs = append(res.probs, readProblem(name, err))
		}
		return res
	}
	res.src.Found = true

	// Refuse to parse a truncated database: half of a status file is not a
	// smaller inventory, it is an unknown one (SPECS.md §6.10).
	if truncated {
		res.probs = append(res.probs, problem{
			code: engine.CodeBudget,
			message: fmt.Sprintf("%s is larger than %d bytes; refusing to parse a truncated database",
				name, maxDBFile),
		})
		return res
	}

	// dpkg fences every stanza with `Status:`; that count is the database's
	// own tally and comes from different code than the parser (§6.10).
	tally := pkgdb.CountPrefix(body, "Status:")
	res.src.Tally = &tally
	res.pkgs = pkgdb.ParseDPKG(body, name)
	if wantsRaw(ctx, prefix) {
		res.raw = map[string][]byte{name: body}
	}
	res.finish()
	return res
}
