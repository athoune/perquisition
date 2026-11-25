package engine

import (
	"errors"
	"fmt"
)

// Status is the outcome of one collector. Four values, no more: a collector
// either answered, answered partially, failed, or had nothing to do.
type Status string

const (
	// StatusOK means the collector ran and its data is complete for the
	// privilege level of the probe.
	StatusOK Status = "ok"
	// StatusPartial means data was produced but something is missing: a
	// permission denied, a truncated budget, an unreadable journal. The reason
	// is in Error or Notes, never implicit (SPECS.md §1.3).
	StatusPartial Status = "partial"
	// StatusError means the collector could not produce usable data.
	StatusError Status = "error"
	// StatusSkipped means the collector had nothing to do on this host, or the
	// engine disabled it (offline mode). It is not a failure.
	StatusSkipped Status = "skipped"
)

// Valid reports whether s is one of the four defined statuses.
func (s Status) Valid() bool {
	switch s {
	case StatusOK, StatusPartial, StatusError, StatusSkipped:
		return true
	}
	return false
}

// Code is a machine-readable reason. The list is closed on purpose: the local
// analysis phase (Phase 2) branches on these strings, so adding one is a schema
// decision, not an implementation detail.
type Code string

// The closed list of error and note codes.
const (
	// CodeNotImplemented marks a registered collector that is still a stub.
	CodeNotImplemented Code = "not_implemented"
	// CodeOffline is used when --root disables a runtime-only collector.
	CodeOffline Code = "offline_mode"
	// CodePermission is a permission denied that the probe cannot work around.
	CodePermission Code = "permission_denied"
	// CodeNotFound means the artifact or command does not exist on this host.
	CodeNotFound Code = "not_found"
	// CodeTimeout means the collector or one of its commands hit a deadline.
	CodeTimeout Code = "timeout"
	// CodeExecFailed means a helper binary ran and failed in a way that is not
	// an allowed exit code.
	CodeExecFailed Code = "exec_failed"
	// CodeParseFailed means input was read but not understood.
	CodeParseFailed Code = "parse_error"
	// CodeUnsupported means the host has something the probe does not handle
	// (a compression format, an unknown init system).
	CodeUnsupported Code = "unsupported"
	// CodeNoData means the collector ran and this host genuinely has nothing
	// to report (no package database in a distroless image).
	CodeNoData Code = "no_data"
	// CodeIncomplete means the data is usable but incomplete: an unreadable
	// subdirectory, a skipped subsystem.
	CodeIncomplete Code = "incomplete_data"
	// CodeBudget means an explicit budget (files, bytes, matches) stopped the
	// collector before it finished.
	CodeBudget Code = "budget_exceeded"
	// CodeInternal means the collector panicked or returned nothing. It is a
	// bug in the probe, not a property of the host.
	CodeInternal Code = "internal_error"
	// CodeInvalidInput means a flag or a fixture made the request invalid.
	CodeInvalidInput Code = "invalid_input"
)

var codeDocs = map[Code]string{
	CodeNotImplemented: "collector is a stub in this build",
	CodeOffline:        "offline mode: runtime data unavailable",
	CodePermission:     "permission denied",
	CodeNotFound:       "not present on this host",
	CodeTimeout:        "deadline exceeded",
	CodeExecFailed:     "helper command failed",
	CodeParseFailed:    "input could not be parsed",
	CodeUnsupported:    "not supported",
	CodeNoData:         "nothing to collect on this host",
	CodeIncomplete:     "data is incomplete",
	CodeBudget:         "collection budget exhausted",
	CodeInternal:       "internal error",
	CodeInvalidInput:   "invalid input",
}

// Valid reports whether c is in the closed list.
func (c Code) Valid() bool {
	_, ok := codeDocs[c]
	return ok
}

// DefaultMessage is the human sentence attached to a code when the collector
// has nothing more specific to say.
func (c Code) DefaultMessage() string {
	if msg, ok := codeDocs[c]; ok {
		return msg
	}
	return string(c)
}

// Error is the machine-readable reason attached to a non-ok result.
//
// It replaces the free-text string of the v0.2 envelope (SPECS.md §13, open
// question 5): Phase 2 must be able to branch on the reason, and a sentence is
// not something you branch on.
type Error struct {
	Code    Code           `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail,omitempty"`
}

// Error implements the error interface, so a Result can be logged as a cause.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Note is a human-readable remark attached to a result. Notes carry no code:
// they are context ("PSI unavailable before kernel 4.20"), not control flow.
type Note struct {
	Message string `json:"message"`
	// Path is the file or artifact the note is about, when there is one.
	Path string `json:"path,omitempty"`
}

// Result is one collector's entry in the envelope.
type Result struct {
	Status Status `json:"status"`
	// Error is null when Status is ok. It is required for skipped and error,
	// and recommended for partial: an unexplained partial is a silent gap.
	Error      *Error `json:"error"`
	Notes      []Note `json:"notes,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Data       any    `json:"data"`
}

// Validate enforces the envelope invariants. The runner calls it on every
// result and the conformance harness calls it in tests, so a collector cannot
// quietly ship an ok-with-error or an unexplained skip.
func (r *Result) Validate() error {
	if r == nil {
		return errors.New("result is nil")
	}
	if !r.Status.Valid() {
		return fmt.Errorf("invalid status %q", r.Status)
	}
	if r.Status == StatusOK && r.Error != nil {
		return errors.New("status ok must not carry an error")
	}
	if (r.Status == StatusSkipped || r.Status == StatusError) &&
		r.Error == nil && len(r.Notes) == 0 {
		return fmt.Errorf("status %s without an error or a note", r.Status)
	}
	if r.Error != nil && !r.Error.Code.Valid() {
		return fmt.Errorf("error code %q is not in the closed list", r.Error.Code)
	}
	return nil
}

// OK builds a complete result.
func OK(data any) *Result {
	return &Result{Status: StatusOK, Data: data}
}

// Partial builds a result with usable but incomplete data.
func Partial(code Code, message string, data any) *Result {
	return &Result{
		Status: StatusPartial,
		Error:  newError(code, message, nil),
		Data:   data,
	}
}

// Partialf is Partial with a formatted message.
func Partialf(code Code, data any, format string, args ...any) *Result {
	return Partial(code, fmt.Sprintf(format, args...), data)
}

// Skipped builds a result for a collector with nothing to do, with a reason.
func Skipped(code Code, message string) *Result {
	return &Result{Status: StatusSkipped, Error: newError(code, message, nil), Data: nil}
}

// Skippedf is Skipped with a formatted message.
func Skippedf(code Code, format string, args ...any) *Result {
	return Skipped(code, fmt.Sprintf(format, args...))
}

// Failed builds a result for a collector that could not produce data.
func Failed(code Code, message string, cause error) *Result {
	detail := map[string]any(nil)
	if cause != nil {
		detail = map[string]any{"cause": cause.Error()}
	}
	return &Result{Status: StatusError, Error: newError(code, message, detail), Data: nil}
}

// Failedf is Failed with a formatted message.
func Failedf(code Code, cause error, format string, args ...any) *Result {
	return Failed(code, fmt.Sprintf(format, args...), cause)
}

// NotImplemented is the stub body: a registered collector that this build does
// not implement yet. It is a skip, not an error — the skeleton must produce a
// complete envelope before any collector exists.
func NotImplemented(what string) *Result {
	return Skipped(CodeNotImplemented, fmt.Sprintf("collector %s is a stub in this build", what))
}

// WithNote appends a note and returns the result for chaining.
func (r *Result) WithNote(message string) *Result {
	r.Notes = append(r.Notes, Note{Message: message})
	return r
}

// WithNotePath appends a note about a specific path.
func (r *Result) WithNotePath(message, path string) *Result {
	r.Notes = append(r.Notes, Note{Message: message, Path: path})
	return r
}

// WithData replaces the data and returns the result for chaining.
func (r *Result) WithData(data any) *Result {
	r.Data = data
	return r
}

func newError(code Code, message string, detail map[string]any) *Error {
	if message == "" {
		message = code.DefaultMessage()
	}
	return &Error{Code: code, Message: message, Detail: detail}
}
