package traefik

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/vhosts"
)

// eachMatcher walks a router rule and calls fn for every top-level matcher
// call, skipping quoted strings. It is deliberately not a rule evaluator: it
// finds the calls whose arguments can name a host, and leaves the boolean
// structure to rules[], which is published verbatim and never evaluated
// (SPECS.md §3.1).
func eachMatcher(rule string, fn func(ident string, args []string, negated bool)) {
	i := 0
	negated := false
	for i < len(rule) {
		switch c := rule[i]; {
		case c == '`' || c == '"':
			next, ok := skipString(rule, i)
			if !ok {
				return
			}
			i = next
		case c == '!':
			negated = true
			i++
		case isIdentStart(c):
			j := i
			for j < len(rule) && isIdentChar(rule[j]) {
				j++
			}
			ident := rule[i:j]
			i = j
			for i < len(rule) && (rule[i] == ' ' || rule[i] == '\t' || rule[i] == '\n') {
				i++
			}
			if i < len(rule) && rule[i] == '(' {
				args, next := matcherArgs(rule, i)
				fn(ident, args, negated)
				i = next
			}
			negated = false
		default:
			i++
		}
	}
}

// namesFromRule extracts the names a router answers for. Only one-to-one host
// matchers qualify: a `Host`/`HostSNI`/`HostHeader` argument, or a
// `HostRegexp`/`HostSNIRegexp` pattern, which is a regex by definition. A
// negated matcher is not a name (`!Host(x)` matches everything *but* x), and
// anything richer — a map, a header, a path — stays in rules[] verbatim.
func namesFromRule(rule string) []vhosts.Name {
	// Never null: an L4 frontend and a catch-all router legitimately answer for
	// no name, and `names: []` is their normal shape (§6.22).
	out := []vhosts.Name{}
	eachMatcher(rule, func(ident string, args []string, negated bool) {
		if negated {
			return
		}
		var kind string
		switch ident {
		case "Host", "HostSNI", "HostHeader":
			kind = "name"
		case "HostRegexp", "HostSNIRegexp":
			kind = "regex"
		default:
			return
		}
		for _, arg := range args {
			if arg == "" {
				continue
			}
			out = append(out, vhosts.Name{Value: arg, Kind: nameKind(kind, arg)})
		}
	})
	return out
}

func nameKind(kind, value string) string {
	if kind == "regex" {
		return vhosts.NameRegex
	}
	return vhosts.ClassifyName(value)
}

// hasSNIMatcher reports whether the rule matches on the TLS server name, which
// is what makes a TCP router a passthrough one when it has no tls block.
func hasSNIMatcher(rule string) bool {
	found := false
	eachMatcher(rule, func(ident string, _ []string, negated bool) {
		if negated {
			return
		}
		if ident == "HostSNI" || ident == "HostSNIRegexp" {
			found = true
		}
	})
	return found
}

// matcherArgs reads the quoted argument list of a matcher call. `at` points at
// the opening parenthesis; the returned index is just past the closing one.
func matcherArgs(s string, at int) ([]string, int) {
	var args []string
	i := at + 1
	for i < len(s) {
		switch c := s[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == ',':
			i++
		case c == ')':
			return args, i + 1
		case c == '`' || c == '"':
			start := i
			next, ok := skipString(s, i)
			if !ok {
				return args, len(s)
			}
			args = append(args, unquote(s[start:next]))
			i = next
		default:
			// Traefik requires quotes; a broken rule must not swallow the rest
			// of the declaration, so an unquoted argument ends at the next
			// comma or parenthesis.
			j := i
			for j < len(s) && s[j] != ',' && s[j] != ')' {
				j++
			}
			if arg := strings.TrimSpace(s[i:j]); arg != "" {
				args = append(args, arg)
			}
			i = j
		}
	}
	return args, len(s)
}

// skipString returns the index just past the quoted string starting at `at`.
func skipString(s string, at int) (int, bool) {
	quote := s[at]
	i := at + 1
	for i < len(s) {
		switch {
		case s[i] == '\\' && quote == '"':
			i += 2
		case s[i] == quote:
			return i + 1, true
		default:
			i++
		}
	}
	return len(s), false
}

// unquote removes the delimiters and the escapes of a rule argument. Traefik
// accepts backticks precisely so a pattern need not escape its backslashes.
func unquote(raw string) string {
	if len(raw) < 2 {
		return raw
	}
	if raw[0] == '"' {
		if v, err := strconv.Unquote(raw); err == nil {
			return v
		}
	}
	return raw[1 : len(raw)-1]
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// publishTarget returns what a backend row may carry: the target as written
// with anything credential-shaped removed, the kind the target is, and whether
// something was removed.
//
// The bytes of a credential never enter the audit (§6.22, Secrets): a `user:pass`
// userinfo is dropped and its presence published as `credentials: true`, which
// is the fact a reader needs. No hostname is ever resolved: `app:8080` stays
// `app:8080` with `target_kind: hostname`, because the probe has no DNS (§8) and
// a resolver would make the output depend on when it ran.
func publishTarget(raw string) (target, kind string, credentials bool) {
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err == nil {
			if u.Scheme == "unix" {
				// §6.22: a unix target publishes the socket path, never a query
				// string that may accompany it.
				return "unix:" + u.Path, vhosts.TargetStatic, false
			}
			credentials = u.User != nil
			u.User = nil
			u.Fragment = ""
			return u.String(), hostKind(u.Hostname()), credentials
		}
	}

	// A bare `host:port`, which is the TCP and UDP spelling.
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	return raw, hostKind(host), false
}

// hostKind distinguishes a literal address from a name. Both stay as written;
// only the classification is published, so Phase 2 knows whether a join to
// `network.interfaces[]` is even possible.
func hostKind(host string) string {
	host = strings.Trim(host, "[]")
	if host == "" {
		return vhosts.TargetStatic
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return vhosts.TargetStatic
	}
	return vhosts.TargetHostname
}
