package packages

import (
	"encoding/base64"
	"fmt"
	"sort"

	"github.com/athoune/perquisition/internal/engine"
)

// exportRaw implements the fidelity insurance of SPECS.md §6.10: the raw text
// databases, base64-encoded, so the local phase can re-parse them with syft
// and catch a bug in the parsers above. A parser that silently drops half of
// `status` is a security lie, and ours have no mileage next to syft's.
//
// rpm is deliberately absent from this export (the spec excludes it): its
// database is 10–80 MB of sqlite or a multi-file BDB, and re-parsing it
// locally would defer to go-rpmdb anyway — the reference parser we already
// use. What is insured is our own four text parsers. Coverage is the host's:
// §6.10 lists those four, and a container's databases are attributed to its
// image rather than re-embedded here.
//
// The budgets are enforced here rather than at read time so that a database
// over the cap is still parsed (the inventory is complete) but not embedded
// (the envelope stays inside §4). Nothing is ever dropped silently: every
// omission lands in raw_dbs_skipped.
func exportRaw(raw map[string][]byte, maxFile, maxTotal int64) (map[string]string, []rawSkip) {
	if len(raw) == 0 {
		return nil, nil
	}

	paths := make([]string, 0, len(raw))
	for p := range raw {
		paths = append(paths, p)
	}
	// Sorted so the envelope is byte-identical between two runs and the
	// total budget cuts the same file every time (SPECS.md §1.6).
	sort.Strings(paths)

	encoded := make(map[string]string, len(paths))
	var skipped []rawSkip
	var total int64

	for _, p := range paths {
		body := raw[p]
		switch {
		case int64(len(body)) > maxFile:
			skipped = append(skipped, rawSkip{
				Path:   p,
				Reason: fmt.Sprintf("file is %d bytes, over the %d byte per-file budget", len(body), maxFile),
			})
		case total+int64(len(body)) > maxTotal:
			skipped = append(skipped, rawSkip{
				Path:   p,
				Reason: fmt.Sprintf("total raw budget of %d bytes exhausted", maxTotal),
			})
		default:
			encoded[p] = base64.StdEncoding.EncodeToString(body)
			total += int64(len(body))
		}
	}
	return encoded, skipped
}

// rawBudgets reads the --collect-raw-pkgdb caps from keywords.yaml, falling
// back to the spec's defaults (8 MB per file, 32 MB total) if the config does
// not carry them: a missing tunable must not mean an unbounded envelope.
func rawBudgets(ctx *engine.Context) (maxFile, maxTotal int64) {
	maxFile, maxTotal = 8<<20, 32<<20
	cfg := ctx.Config.Packages.RawDB
	if cfg.MaxFileBytes > 0 {
		maxFile = cfg.MaxFileBytes
	}
	if cfg.MaxTotalBytes > 0 {
		maxTotal = cfg.MaxTotalBytes
	}
	return maxFile, maxTotal
}
