package vhosts

import (
	"sort"
	"strings"
)

// ClassifyName is the shared reading of a hostname's shape. Five engines spell
// the same matcher five ways; once the value is extracted, its kind is decided
// here so the parsers cannot disagree about what `*.example.com` means.
//
// The order of the cases is the precedence, and `*.x` must be read before `.x`:
// a leading dot is the *wider* claim (the bare domain and its subdomains),
// which is why it is not folded into wildcard_start.
func ClassifyName(value string) string {
	switch {
	case value == "*":
		// A catch-all: every request, not the literal asterisk.
		return NameAny
	case value == "_" || value == "_default_":
		// The engine's own discard spelling: a server that answers nothing
		// specific, kept as a row so the file count stays honest.
		return NameDiscard
	case strings.HasPrefix(value, "~"):
		return NameRegex
	case strings.HasPrefix(value, "*."):
		return NameWildcardStart
	case strings.HasPrefix(value, "."):
		return NameLeadingDot
	case strings.HasSuffix(value, ".*"):
		return NameWildcardEnd
	}
	return NameExact
}

// SortNames orders names by (value, kind), for the engines whose matcher order
// carries no meaning: an ACL's values are a set, and sorting them keeps two
// runs byte-identical (§1.6). Engines where file order decides which name wins
// (nginx's regex server names) must not call it.
func SortNames(names []Name) {
	sort.Slice(names, func(i, j int) bool {
		if names[i].Value != names[j].Value {
			return names[i].Value < names[j].Value
		}
		return names[i].Kind < names[j].Kind
	})
}
