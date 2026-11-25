package execx

import (
	"context"
	"errors"
	"os/exec"
)

// execExitError is this package's view of *exec.ExitError. Keeping the stdlib
// type behind a local struct lets the rest of the file stay readable, and gives
// a single place to adapt if the stdlib changes.
type execExitError struct {
	code int
}

func (e *execExitError) Error() string { return "exit status" }

// newCommand builds the command. It exists so the "never a shell" rule is
// enforced by construction: there is no code path that produces `sh -c`.
func newCommand(ctx context.Context, bin string, args []string) *exec.Cmd {
	return exec.CommandContext(ctx, bin, args...)
}

// asExitError converts an error returned by cmd.Run into *execExitError.
func asExitError(err error) (*execExitError, bool) {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &execExitError{code: ee.ExitCode()}, true
	}
	return nil, false
}
