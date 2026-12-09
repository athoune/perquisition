package provenance

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
)

// goInfo is the build information a Go binary carries about itself: the main
// module, the toolchain version, the VCS stamp and the modules it was linked
// with. It answers the other half of §6.21's question — a path no package owns
// is still *something*, and for a Go program it says exactly what.
//
// Every field is a fact the binary states about itself, never a guess: a
// binary with no module information (built before modules, or with
// `-buildvcs=false` and no module) publishes nulls rather than plausible
// defaults.
type goInfo struct {
	// Module is the main module path. Null when the binary carries none.
	Module *string `json:"module"`
	// Version is the module version the toolchain stamped, often "(devel)"
	// for a binary built from a working tree.
	Version *string `json:"version"`
	// GoVersion is the toolchain that built it.
	GoVersion string `json:"go_version"`
	// VCSRevision and VCSModified come from the build settings `-buildvcs`
	// writes. Null when the build was not stamped.
	VCSRevision *string `json:"vcs_revision,omitempty"`
	VCSModified *bool   `json:"vcs_modified,omitempty"`
	// Deps is the linked module list, sorted by path. Empty, never null: a
	// consumer that has to special-case a missing list forgets to.
	Deps []goDep `json:"deps"`
}

// goDep is one linked module.
type goDep struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

// maxBuildInfos bounds how many executables one audit reads build information
// from. The pass is a few milliseconds per binary, but a host with a thousand
// out-of-distro binaries must not turn it into a full-disk read (§1.4).
const maxBuildInfos = 256

// buildInfoBudget bounds the whole pass in wall-clock time, for the same
// reason: a cold page cache on a large binary is slower than the budget thinks.
const buildInfoBudget = 2 * time.Second

// fillGoBuildInfo reads the embedded build information of every host binary in
// the surface, in place.
//
// It reads only paths a process actually ran: on an offline image the surface
// is a walk of /opt and /usr/local, and the question §6.21 asks is about an
// application that runs. It never reads a foreign path: a container's binary is not at that name on
// the host (§6.21), so opening it would either fail or read the wrong file —
// the same reason those rows carry no owner. Today such a row has no target
// either, so it would fall out of the loop below; the check is kept explicit
// because a future change that resolved foreign targets must not silently start
// reading them. It never reads a path whose state is not `ok`, because there is
// nothing at it.
//
// The three outcomes are kept apart: a binary that is not Go is the normal case
// and says nothing; a file we were not allowed to open is a limit of ours and is
// named; the cap is ours too and is named with its count.
func fillGoBuildInfo(ctx *engine.Context, entries map[string]*pathEntry) (unreadable []string, capped int) {
	// One read per *target*: a symlink and the file it points at are one
	// binary, and the map keeps the order deterministic, which is what makes
	// two runs byte-identical (§1.6).
	wanted := map[string]bool{}
	for _, e := range entries {
		if !e.running || e.foreign || e.State != stateOK || e.Target == nil {
			continue
		}
		wanted[*e.Target] = true
	}
	targets := make([]string, 0, len(wanted))
	for target := range wanted {
		targets = append(targets, target)
	}
	sort.Strings(targets)

	deadline := time.Now().Add(buildInfoBudget)
	found := map[string]*goInfo{}
	for i, target := range targets {
		if i >= maxBuildInfos || time.Now().After(deadline) {
			capped = len(targets) - i
			break
		}
		info, err := readGoInfo(ctx, target)
		switch {
		case err == nil:
			found[target] = info
		case errors.Is(err, fs.ErrPermission):
			// A file we were not allowed to open is a limit of ours, and it is
			// named. Everything else is "there is no build information to
			// publish": a C binary and a Go binary whose header does not parse
			// give the same answer here, and `debug/buildinfo` exports no
			// sentinel to tell them apart — reporting every ELF as a failure
			// would bury the real gap in noise.
			unreadable = append(unreadable, target)
		}
	}
	for _, e := range entries {
		if e.Target == nil {
			continue
		}
		if info, ok := found[*e.Target]; ok {
			e.Go = info
		}
	}
	return unreadable, capped
}

// shortList renders up to max paths for a note, then an ellipsis: a note is
// evidence, not a listing.
func shortList(paths []string, max int) string {
	if len(paths) <= max {
		return strings.Join(paths, ", ")
	}
	return strings.Join(paths[:max], ", ") + ", …"
}

// readGoInfo opens one file through the audited root — never by host path, so
// an offline audit of a mounted image reads the image's binary and never the
// operator's (§1.2) — and parses the build information it carries.
func readGoInfo(ctx *engine.Context, target string) (*goInfo, error) {
	f, err := ctx.Root.Open(target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	ra, ok := f.(io.ReaderAt)
	if !ok {
		// The file cannot be read at offsets, which buildinfo needs. A limit of
		// the reader, not a property of the binary.
		return nil, fmt.Errorf("open %s: no ReaderAt", target)
	}
	bi, err := buildinfo.Read(ra)
	if err != nil {
		return nil, err
	}

	info := &goInfo{GoVersion: bi.GoVersion, Deps: []goDep{}}
	if bi.Main.Path != "" {
		path := bi.Main.Path
		info.Module = &path
	}
	if bi.Main.Version != "" {
		version := bi.Main.Version
		info.Version = &version
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev := s.Value
			info.VCSRevision = &rev
		case "vcs.modified":
			modified := s.Value == "true"
			info.VCSModified = &modified
		}
	}
	for _, d := range bi.Deps {
		info.Deps = append(info.Deps, goDep{Path: d.Path, Version: d.Version})
	}
	sort.Slice(info.Deps, func(i, j int) bool {
		if info.Deps[i].Path != info.Deps[j].Path {
			return info.Deps[i].Path < info.Deps[j].Path
		}
		return info.Deps[i].Version < info.Deps[j].Version
	})
	return info, nil
}
