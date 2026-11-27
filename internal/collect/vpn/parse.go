package vpn

import (
	"errors"
	"io/fs"
	"sort"
	"strings"
	"syscall"
)

// The closed outcome vocabulary of sources[]. It is SPECS.md §6.13's list,
// reused verbatim so that Phase 2 has one vocabulary to branch on, not two.
const (
	outcomeRead         = "read"
	outcomeAbsent       = "absent"
	outcomeDenied       = "denied"
	outcomeUnparsable   = "unparsable"
	outcomeNotAttempted = "not_attempted"
	outcomeFailed       = "failed"
)

// The source families of sources[].
const (
	srcConfig = "config"
	srcProc   = "proc"
	srcSysfs  = "sysfs"
)

// maxDirectivesPerFile bounds the parser's work on a hostile or absurd file.
// It agrees with the byte budget it sits behind (64 KiB of four-byte lines),
// and it is deliberately larger than the largest legal peer list (2 directives
// × 256 peers) so that the peer cap, not the parser, decides what a big mesh
// looks like. Beyond it the document is marked truncated and the caller
// records the budget as ours (AGENTS.md rule 8).
const maxDirectivesPerFile = 4096

// outcomeOf maps a filesystem error onto the closed vocabulary. "Absent" and
// "denied" are different facts: a missing /etc/wireguard says this host does
// not use WireGuard, an unreadable one says we do not know — and that
// difference is the whole point of sources[] (SPECS.md §1.3).
func outcomeOf(err error) string {
	switch {
	case err == nil:
		return outcomeRead
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return outcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return outcomeDenied
	default:
		return outcomeFailed
	}
}

// directive is one `key value` line that survived the publication allowlist.
// The value is empty for a flag directive (OpenVPN's `nobind`, `tls-server`):
// the key is the fact there.
type directive struct {
	key   string // lowercase, as written in the file
	value string
}

// section is one [name] block, or the anonymous block of the directives that
// precede any heading (OpenVPN is a flat file).
//
// seen records every key the block mentioned, including the ones whose value
// was withheld: the presence of a private key is a fact worth publishing, its
// material is not.
type section struct {
	name  string
	pairs []directive
	seen  map[string]bool
}

// has reports whether the block mentions key, whether or not its value was
// published. This is how a redacted secret still produces a fact.
func (s section) has(key string) bool { return s.seen[key] }

// value returns the published value of key. A key that was seen but not
// published returns false, exactly like a key that is absent: callers that
// need the difference ask has().
func (s section) value(key string) (string, bool) {
	for _, d := range s.pairs {
		if d.key == key {
			return d.value, true
		}
	}
	return "", false
}

// values returns every published value of key in this block.
func (s section) values(key string) []string {
	var out []string
	for _, d := range s.pairs {
		if d.key == key {
			out = append(out, d.value)
		}
	}
	return out
}

// document is one parsed configuration file. A file with no heading keeps its
// directives in the anonymous section, which is how OpenVPN's flat format is
// read without a second parser.
type document struct {
	sections []section
	// truncated is set when the file exceeded the parser's budget. The caller
	// turns it into a `partial` naming our cap, never into a silent gap.
	truncated bool
}

// effective returns the value the product would apply: the last one written,
// because a later directive overrides an earlier one, includes included. It is
// the right question for a scalar (port, dev, mode); allValues is the right one
// for a list (includes, peers).
func (d document) effective(key string) (string, bool) {
	for i := len(d.sections) - 1; i >= 0; i-- {
		vals := d.sections[i].values(key)
		if len(vals) > 0 {
			return vals[len(vals)-1], true
		}
	}
	return "", false
}

// modeIs answers `mode server` — the directive is a key and a value, not a
// token of its own.
func (d document) modeIs(want string) bool {
	v, ok := d.effective("mode")
	if !ok {
		return false
	}
	fields := strings.Fields(v)
	return len(fields) > 0 && strings.EqualFold(fields[0], want)
}

// protoOf reduces a transport directive (`udp`, `udp6`, `tcp-server`) to the
// protocol name the audit publishes.
func protoOf(v string) string {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return "udp"
	}
	switch p := strings.ToLower(fields[0]); {
	case strings.HasPrefix(p, "tcp"):
		return "tcp"
	case strings.HasPrefix(p, "udp"):
		return "udp"
	default:
		return p
	}
}

// mentions reports whether any block mentions key, whether or not its value
// was published. Flat formats (OpenVPN) have a single anonymous block; framed
// ones (WireGuard, ipsec) spread their directives over several.
func (d document) mentions(key string) bool {
	for _, s := range d.sections {
		if s.has(key) {
			return true
		}
	}
	return false
}

// allValues returns every published value of key, in file order. A key may
// repeat legitimately (OpenVPN `config`, ipsec `conn` blocks), which is why
// section.value — first match — is not always the right question.
func (d document) allValues(key string) []string {
	var out []string
	for _, s := range d.sections {
		out = append(out, s.values(key)...)
	}
	return out
}

// named returns the sections whose heading is name, in file order.
func (d document) named(name string) []section {
	var out []section
	for _, s := range d.sections {
		if s.name == name {
			out = append(out, s)
		}
	}
	return out
}

// parseDocument reads the little dialect the four products share: `[heading]`,
// `key = value`, `key value`, `key` alone, `#`/`;` comments, and inline
// `<tag>…</tag>` blocks (OpenVPN puts a whole certificate or a password in
// there).
//
// Publication is allowlisted, and the redact set wins over the allowlist: a key
// nobody publishes is dropped with its value, so the first directive a vendor
// invents cannot leak into an archived audit (SPECS.md §6.15).
func parseDocument(b []byte, allow, redact map[string]bool) document {
	d := document{sections: []section{{seen: map[string]bool{}}}}
	cur := &d.sections[0]
	lines := strings.Split(string(b), "\n")
	count := 0

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if count >= maxDirectivesPerFile {
			d.truncated = true
			break
		}

		// Inline block: <auth-user-pass>…</auth-user-pass>, <tls-auth>….
		if strings.HasPrefix(line, "<") && !strings.HasPrefix(line, "</") {
			tag := strings.ToLower(strings.Trim(line[1:], "<>"))
			body := make([]string, 0, 4)
			for i++; i < len(lines); i++ {
				l := strings.TrimSpace(lines[i])
				if strings.HasPrefix(l, "</") {
					break
				}
				body = append(body, l)
			}
			cur.seen[tag] = true
			if allow[tag] && !redact[tag] {
				cur.pairs = append(cur.pairs, directive{key: tag, value: strings.Join(body, "\n")})
			}
			count++
			continue
		}

		// A heading always opens a new block, even an empty one.
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			d.sections = append(d.sections, section{name: name, seen: map[string]bool{}})
			cur = &d.sections[len(d.sections)-1]
			continue
		}

		key, value := splitKeyValue(line)
		if key == "" {
			continue
		}
		cur.seen[key] = true
		count++
		if allow[key] && !redact[key] {
			cur.pairs = append(cur.pairs, directive{key: key, value: value})
		}
	}
	return d
}

// splitKeyValue splits one line into a lowercase key and its value. WireGuard
// and ipsec use `=`, OpenVPN uses a space, and a bare word is a flag directive
// with no value at all.
func splitKeyValue(line string) (key, value string) {
	if i := strings.IndexByte(line, '='); i > 0 {
		return strings.ToLower(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:])
	}
	if i := strings.IndexAny(line, " \t"); i > 0 {
		return strings.ToLower(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:])
	}
	return strings.ToLower(line), ""
}

// setOf lowercases a keyword list into the lookup the parser wants. The file
// is authored by hand, so a stray uppercase letter must not silently disable a
// publication rule.
func setOf(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			m[s] = true
		}
	}
	return m
}

// prefix returns the first n bytes of a public key. Enough to correlate two
// artefacts, not a complete identifier (SPECS.md §6.15).
func prefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// sortedUnique returns a sorted, deduplicated copy: every array in data is
// sorted, so two runs on the same input are byte-identical (SPECS.md §1.6).
func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	uniq := out[:1]
	for _, s := range out[1:] {
		if s != uniq[len(uniq)-1] {
			uniq = append(uniq, s)
		}
	}
	return uniq
}
