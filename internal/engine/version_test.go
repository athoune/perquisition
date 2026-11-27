package engine

import "testing"

// The mapping in ProbeVersion is a contract: every row here is a build shape
// that exists in the wild, and the wrong answer makes a consumer either refuse
// a capable probe or accept an incapable one.
func TestProbeVersion(t *testing.T) {
	cases := []struct{ in, want, why string }{
		{"v0.1", "0.1.0", "two-component tag: pad the patch, never invent a date"},
		{"0.1", "0.1.0", "same without the v"},
		{"v0.2.0", "0.2.0", "nominal tag"},
		{"v0.1-3-gabc1234", "0.1.0+3.gabc1234", "after a tag: capability is the tag, distance is metadata"},
		{"v0.1.2-40-gdeadbeef", "0.1.2+40.gdeadbeef", "distance can be large"},
		{"v0.1-3-gabc1234-dirty", "0.1.0+3.gabc1234", "a dirty tree does not change the capability"},
		{"abc1234", "0.0.0-dev.gabc1234", "before any tag: prerelease, below every release"},
		{"DEADBEEF", "0.0.0-dev.gdeadbeef", "hashes are lower-cased"},
		{"0.0.0-dev", "0.0.0-dev", "the go run placeholder is already legal semver"},
		{"unknown", "0.0.0-dev", "no identity: fail closed"},
		{"", "0.0.0-dev", "empty: fail closed"},
		{"  0.1.0  ", "0.1.0", "whitespace from a shell substitution"},
		{"not a version", "0.0.0-dev", "garbage: fail closed"},
	}
	for _, c := range cases {
		if got := ProbeVersion(c.in); got != c.want {
			t.Errorf("ProbeVersion(%q) = %q, want %q (%s)", c.in, got, c.want, c.why)
		}
		// Idempotence: a caller may normalise an already-normalised value.
		if got := ProbeVersion(c.want); got != c.want {
			t.Errorf("ProbeVersion(%q) = %q, want it unchanged", c.want, got)
		}
	}
}

// The fail-closed property, asserted directly rather than by inspection.
func TestProbeVersionSortsUnknownBelowAnyRelease(t *testing.T) {
	for _, in := range []string{"", "unknown", "deadbeef", "garbage"} {
		got := ProbeVersion(in)
		if got != "0.0.0-dev" && got != "0.0.0-dev.gdeadbeef" {
			t.Fatalf("ProbeVersion(%q) = %q, expected a 0.0.0-dev prerelease", in, got)
		}
	}
}
