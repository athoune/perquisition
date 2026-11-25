package distribution

import (
	"strconv"
	"strings"
)

// parseOSRelease parses the os-release/lsb-release shell-like format:
//
//	NAME="Debian GNU/Linux"
//	ID=debian
//	# comment
//
// The format is defined by os-release(5): unquoted, single-quoted and
// double-quoted values, backslash escapes inside double quotes, and no
// interpolation. We are deliberately not a shell: anything we do not understand
// is skipped rather than guessed, and a key that appears twice keeps its first
// value (as systemd-detect-virt consumers do).
func parseOSRelease(text string) map[string]string {
	out := make(map[string]string, 12)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" || !validKey(key) {
			continue
		}
		if _, seen := out[key]; seen {
			continue
		}
		out[key] = unquote(strings.TrimSpace(value))
	}
	return out
}

func unquote(v string) string {
	if len(v) >= 2 {
		switch {
		case v[0] == '"' && v[len(v)-1] == '"':
			if s, err := strconv.Unquote(v); err == nil {
				return s
			}
			// Unterminated escape: fall back to stripping the quotes rather than
			// dropping the value.
			return v[1 : len(v)-1]
		case v[0] == '\'' && v[len(v)-1] == '\'':
			// Single quotes in os-release are literal: no escapes at all.
			return v[1 : len(v)-1]
		}
	}
	return v
}

func validKey(k string) bool {
	for i, r := range k {
		switch {
		case r == '_':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}
