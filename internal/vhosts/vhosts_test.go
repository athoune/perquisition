package vhosts

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

// TestOutcomeOf pins the mapping of a read error onto sources[].outcome. The
// table is the shared contract of internal/outcomes plus this model's budget
// sentinel: a local change that reintroduces a divergent copy fails here first.
func TestOutcomeOf(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"read", nil, OutcomeRead},
		{"absent", fs.ErrNotExist, OutcomeAbsent},
		{"not a directory is absent, not a host failure", syscall.ENOTDIR, OutcomeAbsent},
		{"denied", fs.ErrPermission, OutcomeDenied},
		{"failed", errors.New("input/output error"), OutcomeFailed},
		{"a budget is our cap, not the host's answer", ErrBudget, OutcomeNotAttempted},
		{"a wrapped budget is still ours", fmt.Errorf("reading /etc/nginx: %w", ErrBudget), OutcomeNotAttempted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := OutcomeOf(tc.err); got != tc.want {
				t.Fatalf("OutcomeOf(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
