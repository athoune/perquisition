package engine

import (
	"regexp"
	"strings"
)

// ProbeVersion normalises whatever the build injected into
// internal/buildinfo.Version into the strict semver the envelope promises
// (SPECS.md §3). The mapping is total on purpose: a build whose identity cannot
// be parsed must sort *below every release*, so a consumer gating on
// `probe.version >= X` refuses it instead of accepting it by accident.
//
//	git describe output       probe.version
//	v0.1                      0.1.0
//	v0.1-3-gabc1234           0.1.0+3.gabc1234
//	v0.2.0                    0.2.0
//	abc1234  (no tag)         0.0.0-dev.gabc1234
//	0.0.0-dev (go run)        0.0.0-dev
//	unknown / empty / junk    0.0.0-dev
//
// The asymmetry between the second and fourth rows is deliberate. A build after
// a tag really has that release's capability, so the tag wins and the distance
// becomes build metadata — semver §10 ignores metadata in precedence, which is
// exactly the semantics wanted. A build before any tag has no capability to
// claim, so it lands in a prerelease, which sorts below 0.0.0 and therefore
// below every release. Putting `-3-gabc` in the prerelease instead would be the
// trap: a prerelease sorts *below* the tag it descends from.
var (
	// A tag with an optional git-describe distance suffix.
	describeTag = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-(\d+)-g([0-9A-Za-z]+)(-dirty)?)?$`)
	// An already-normalised version: leave it alone, so the function is
	// idempotent and a caller can normalise twice without surprise.
	alreadySemver = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// A bare VCS hash, which is what `git describe --always` yields before the
	// first tag.
	bareCommit = regexp.MustCompile(`^([0-9a-fA-F]{7,40})(-dirty)?$`)
)

// ProbeVersion is exported because `--version` must print the same string the
// envelope carries: two answers to "which build is this" is one too many.
func ProbeVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "unknown" {
		return "0.0.0-dev"
	}
	if m := describeTag.FindStringSubmatch(s); m != nil {
		patch := "0"
		if m[3] != "" {
			patch = m[3]
		}
		version := m[1] + "." + m[2] + "." + patch
		if m[4] != "" {
			// Build metadata: the capability is the tagged release.
			version += "+" + m[4] + ".g" + m[5]
		}
		return version
	}
	if alreadySemver.MatchString(s) {
		return s
	}
	if m := bareCommit.FindStringSubmatch(s); m != nil {
		// Prerelease: strictly below 0.0.0, hence below every release.
		return "0.0.0-dev.g" + strings.ToLower(m[1])
	}
	return "0.0.0-dev"
}
