// Package outcomes owns the closed vocabulary of a consulted source's outcome
// (SPECS.md §6.13) and the one classifier that maps a read error onto it.
//
// It is deliberately narrow. Every collector publishes `sources[]`, a consumer
// must be able to tell "there is nothing here" from "I could not look", and
// eleven collectors had each written their own classifier: the copies disagreed
// on a nil error and on ENOTDIR. One vocabulary, one classifier, one test.
//
// It holds nothing else: shared helpers that are not this are not a reason to
// grow this package.
package outcomes

import (
	"errors"
	"io/fs"
	"syscall"
)

// The vocabulary, as SPECS.md §6.13 closes it. Unparsable and NotAttempted are
// not produced by Of: they describe a read that succeeded and a tier that was
// skipped, which the caller knows and the error does not.
const (
	Read         = "read"
	Absent       = "absent"
	Denied       = "denied"
	Unparsable   = "unparsable"
	NotAttempted = "not_attempted"
	Failed       = "failed"
)

// Of classifies the error of one read against the audited tree.
//
// Two cases are the reason it is shared rather than copied:
//
//   - a nil error is Read. A copy that forgot the case answered Failed for a
//     read that succeeded;
//   - ENOTDIR is Absent, not Failed. A path below a regular file cannot exist,
//     and the host is not at fault for it (AGENTS.md rule 8). One copy knew it,
//     the others blamed the host.
//
// Anything else stays Failed: an I/O error, a deadline, a malformed name. A
// caller that knows more (a budget sentinel, a condition that skipped a tier)
// maps the specific error around this call.
func Of(err error) string {
	switch {
	case err == nil:
		return Read
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return Absent
	case errors.Is(err, fs.ErrPermission):
		return Denied
	default:
		return Failed
	}
}
