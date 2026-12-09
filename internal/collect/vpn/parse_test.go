package vpn

import (
	"errors"
	"io/fs"
	"syscall"
	"testing"
)

// TestOutcomeOf pins the mapping of a read error onto sources[].outcome. The
// table is the shared contract of internal/outcomes: a local change that
// reintroduces a divergent copy fails here first.
func TestOutcomeOf(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"read", nil, outcomeRead},
		{"absent", fs.ErrNotExist, outcomeAbsent},
		{"not a directory is absent, not a host failure", syscall.ENOTDIR, outcomeAbsent},
		{"denied", fs.ErrPermission, outcomeDenied},
		{"failed", errors.New("input/output error"), outcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := outcomeOf(tc.err); got != tc.want {
				t.Fatalf("outcomeOf(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
