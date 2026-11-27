package packages

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// containerDistro is one container's own distribution identity: the two
// fields a consumer namespaces that container's SBOM with (§6.3's vocabulary,
// not its fallback chain).
//
// It is read from the container's root, never the host's: reporting an Alpine
// container as the Ubuntu host would send its packages against the wrong
// advisory database — the same class of error as matching a package against
// the wrong distro, one step earlier in the pipeline.
type containerDistro struct {
	// ID is os-release's ID. A returned value always has one: the loop below
	// only returns a distro it could name, so this is never "" in JSON.
	ID string `json:"id"`
	// VersionID is null when the image ships no VERSION_ID (some images say
	// what they are but not which release). A consumer must not scan a distro
	// it cannot version — the same refusal the host path applies — and null
	// is the signal for that, not an empty string.
	VersionID *string `json:"version_id"`
}

// osReleaseCandidates is §6.3's order, inside the container's merged root:
// /etc first (usually a symlink), /usr/lib for merged-usr images that ship
// no /etc at all.
var osReleaseCandidates = []string{"/etc/os-release", "/usr/lib/os-release"}

// osReleaseBytes caps the read — distribution uses 64 KiB for the same file
// (§6.3). An os-release over that is a damaged file, not a distro, so it is
// treated as unreadable: no distro, rather than a half-parsed one.
const osReleaseBytes = 64 << 10

// maxLinkHops bounds manual symlink chasing, mirroring fsx's own loop guard.
const maxLinkHops = 4

var (
	errOutsideMergedRoot = errors.New("symlink target leaves the container's merged root")
	errTooManyHops       = errors.New("symlink chain too deep for a container root")
)

// readContainerDistro returns the container's own distro facts, or nil.
//
// fsx cannot be asked to do this: its chroot semantics re-anchor an absolute
// symlink at the *audited* root — the resolver says so itself, "an absolute
// target is re-anchored at the root". A container's
// `/etc/os-release → /usr/lib/os-release` would therefore be answered by the
// HOST's file, which is precisely the wrong fact this field exists to prevent.
// The link is followed by hand instead: anchored inside the merged root, with
// an escape guard so a crafted container symlink cannot make the probe read
// host files either (AGENTS.md: reads stay inside the scope they came from).
//
// Returns nil when nothing in the candidate chain yields a nameable distro —
// distroless, scratch, no merged dir, unreadable. nil is a fact to report, not
// a failure: the consumer refuses to scan what has no distro.
func readContainerDistro(ctx *engine.Context, merged string) *containerDistro {
	if merged == "" {
		return nil
	}
	merged = path.Clean(merged)
	for _, rel := range osReleaseCandidates {
		p, err := resolveInMerged(ctx, merged, joinPath(merged, rel))
		if err != nil {
			continue
		}
		raw, truncated, err := ctx.Root.ReadFileLimited(p, osReleaseBytes)
		if err != nil || truncated {
			continue
		}
		id, version := parseOSReleaseFields(raw)
		if id == "" {
			continue
		}
		out := &containerDistro{ID: id}
		if version != "" {
			out.VersionID = &version
		}
		return out
	}
	return nil
}

// resolveInMerged follows the symlink chain at p by hand, re-anchoring
// absolute targets at merged instead of at the audited root. Both directions
// are guarded: the result must stay under merged, and the chain is bounded.
func resolveInMerged(ctx *engine.Context, merged, p string) (string, error) {
	for hops := 0; hops <= maxLinkHops; hops++ {
		fi, err := ctx.Root.Lstat(p)
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			return p, nil
		}
		target, err := ctx.Root.Readlink(p)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			p = joinPath(merged, target)
		} else {
			p = path.Join(path.Dir(p), target)
		}
		if p != merged && !strings.HasPrefix(p, merged+"/") {
			return "", errOutsideMergedRoot
		}
	}
	return "", errTooManyHops
}

// parseOSReleaseFields extracts ID and VERSION_ID from an os-release file.
//
// The freedesktop format is frozen (key=value, '#' comments, quotes around
// values), and only two keys are read on purpose: the distribution collector
// owns the host's fallback chain, its full vocabulary (§6.3) and its parser,
// and a collector may not import another collector's package (AGENTS.md — one
// package per collector). A second parser for two keys is the smaller
// duplication; unifying them belongs in a shared package, not in a collector.
func parseOSReleaseFields(raw []byte) (id, version string) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ID":
			id = unquoteOSRelease(strings.TrimSpace(val))
		case "VERSION_ID":
			version = unquoteOSRelease(strings.TrimSpace(val))
		}
	}
	return id, version
}

// unquoteOSRelease strips one matching pair of quotes. Escapes are not
// unescaped: ID and VERSION_ID are defined without them, and rewriting a
// value the image wrote would be inventing one.
func unquoteOSRelease(v string) string {
	if len(v) >= 2 {
		if q := v[0]; (q == '"' || q == '\'') && v[len(v)-1] == q {
			return v[1 : len(v)-1]
		}
	}
	return v
}
