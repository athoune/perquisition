package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/execx"
	"github.com/athoune/perquisition/internal/facts"
	"github.com/athoune/perquisition/internal/fsx"
)

// Meta describes a collector before it runs. The engine uses it for scheduling
// and --list-collectors; the coverage matrix of SPECS.md §7 is generated from
// the same fields, so the documentation cannot drift from the binary.
type Meta struct {
	// Name is the stable identifier: the results key, the --only/--skip value
	// and the package name. It never changes once shipped.
	Name string `json:"name"`
	// Summary is one line for --list-collectors.
	Summary string `json:"summary"`
	// RuntimeOnly marks a collector that is meaningless in --root mode
	// (sockets, /proc sampling, exec). The engine skips it with
	// CodeOffline, so no collector has to remember the rule itself.
	RuntimeOnly bool `json:"runtime_only"`
	// Privileged marks a collector whose full answer needs root. It still runs
	// unprivileged and degrades explicitly (SPECS.md §1.5).
	Privileged bool `json:"privileged"`
	// Prerequisite marks a collector that always runs, even when --only
	// excludes it: it publishes facts the others consume.
	Prerequisite bool `json:"prerequisite"`
	// Exclusive runs the collector alone, before the parallel fan-out. For
	// `load` this is what keeps the sample window from measuring the probe's
	// own fan-out (SPECS.md §13, collector finding 7).
	Exclusive bool `json:"exclusive"`
	// Priority orders execution; lower runs first. Non-overlapping values are
	// waves: everything in a wave may run concurrently.
	Priority int `json:"priority"`
	// Stub marks a collector that is registered but not implemented in this
	// build. --list-collectors shows it, and a release check greps for it.
	Stub bool `json:"stub"`
}

// Collector is the only interface a collector package must implement.
//
// One package per collector, one file for the meta and the entry point, tests
// next to it. The whole point of the layout is that two agents can work on two
// collectors without touching a shared file (see AGENTS.md).
type Collector interface {
	Meta() Meta
	Collect(*Context) *Result
}

// Context is everything a collector is allowed to touch.
//
// It deliberately offers no writer: no Log file, no temp dir, no network. If a
// collector needs something that is not here, the engine changes first
// (SPECS.md §1.2).
type Context struct {
	context.Context

	// Root is the audited tree: the live host, or the --root image.
	Root *fsx.Root
	// Offline is true when --root points at a mounted tree. Collectors that are
	// not RuntimeOnly may still have a runtime part; they check this flag
	// themselves and degrade with a note instead of guessing.
	Offline bool
	// Exec resolves and runs helper binaries under the exec policy.
	Exec *execx.Runner
	// Config is the parsed keywords.yaml.
	Config *config.Keywords
	// Sample is the measurement window for sampled collectors (--sample).
	Sample time.Duration
	// Log writes human diagnostics to stderr only.
	Log *slog.Logger
	// Facts carries cross-collector knowledge (init detection). It is written
	// by prerequisite collectors and read by everyone else; waves guarantee the
	// ordering.
	Facts *facts.Set
	// RawPkgDB enables --collect-raw-pkgdb. Only the packages collector reads
	// it; other collectors must ignore it.
	RawPkgDB bool
}
