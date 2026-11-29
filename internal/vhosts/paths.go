package vhosts

import (
	"path"
	"strings"
)

// Path and TLS helpers the engines share. They live here, not in a parser,
// because the same five questions are asked five times: how a relative include
// resolves, whether a component is a glob, which spelling a protocol floor
// takes, and what a nullable field needs.

// Resolve resolves ref against dir, both absolute collector paths, the way
// every engine resolves an include: a relative reference is relative to the
// directory of the file that contains it, never to the auditor's working
// directory.
func Resolve(dir, ref string) string {
	if strings.HasPrefix(ref, "/") {
		return path.Clean(ref)
	}
	if dir == "" {
		return path.Clean("/" + ref)
	}
	return path.Join(dir, ref)
}

// HasMeta reports whether a path component carries a glob metacharacter.
func HasMeta(comp string) bool { return strings.ContainsAny(comp, `*?[\`) }

// TLSVersion normalizes the protocol floor of any engine onto the one spelling
// the envelope publishes ("TLSv1.2"): nginx writes "TLSv1.2", caddy writes
// "tls1.2", haproxy "TLSv1.2". An unknown spelling is returned unchanged
// rather than guessed into a version.
func TLSVersion(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	upper = strings.ReplaceAll(upper, "V", "")
	upper = strings.TrimPrefix(upper, "TLS")
	switch upper {
	case "1.0":
		return "TLSv1.0"
	case "1.1":
		return "TLSv1.1"
	case "1.2":
		return "TLSv1.2"
	case "1.3":
		return "TLSv1.3"
	}
	return s
}

// Enabled builds the tri-state of a declaration: true (read through the path
// the engine loads), false (a disabled tree), null (the activation path is not
// a file this collector may read). A parser that cannot tell passes nil, which
// is why this takes a value and the caller keeps the pointer.
func Enabled(v bool) *bool { return &v }

// StringPtr is the pointer-taking helper the model's nullable fields need.
func StringPtr(s string) *string { return &s }

// Int and Bool build the optional fields a parser fills from a directive that
// may not be there.
func Int(v int) *int { return &v }

// Bool returns a pointer to v.
func Bool(v bool) *bool { return &v }

// Str returns a pointer to s.
func Str(s string) *string { return &s }

// Tracker records the declaration files already expanded. A diamond include and
// an include cycle answer false the second time, which is the same answer for
// the same reason: expanding twice duplicates declarations, and the audit must
// not care whether the author's graph was a loop or a convenience.
type Tracker struct{ seen map[string]bool }

// NewTracker starts an include walk.
func NewTracker() *Tracker { return &Tracker{seen: map[string]bool{}} }

// First reports whether canonical has not been expanded yet, and records it.
func (t *Tracker) First(canonical string) bool {
	if t.seen[canonical] {
		return false
	}
	t.seen[canonical] = true
	return true
}
