//go:build norpm

package packages

import (
	"fmt"

	"github.com/athoune/perquisition/internal/engine"
)

// scanRPM is the `-tags norpm` half of the collector: the binary drops
// go-rpmdb and its sqlite closure (~20 MB, DEPENDENCIES.md §2.1), so an rpm
// host must not look like a host with no packages.
//
// Finding the database and refusing to read it is the honest answer: the
// result is `partial` with an `unsupported` code, which tells the operator to
// rebuild without the tag instead of quietly reporting an empty inventory.
func scanRPM(ctx *engine.Context, prefix string) scanResult {
	res := scanResult{src: source{Manager: "rpm", DB: joinPath(prefix, rpmCandidates[0])}}

	for _, candidate := range rpmCandidates {
		name := joinPath(prefix, candidate)
		if !ctx.Root.Exists(name) {
			continue
		}
		res.src.Found = true
		res.src.DB = name
		res.probs = append(res.probs, problem{
			code: engine.CodeUnsupported,
			message: fmt.Sprintf("%s: rpm support is compiled out of this build; rebuild without -tags norpm",
				name),
		})
		res.finish()
		return res
	}
	res.finish()
	return res
}
