package pam

import (
	"path"
	"strings"
)

// The grammar of pam.conf(5), which /etc/pam.d files share minus the leading
// service field:
//
//	type control module-path module-arguments
//
// Two spellings break a plain strings.Fields, and both are in the manual page:
// a bracketed group (`[...]`, with `\]` as its escape) is one token even when it
// contains spaces — that is how a control carries `[success=1 default=ignore]`
// and how an argument carries `[query=select … ]` — and a rule may be extended
// with an escaped end of line.

// tokens splits one rule into tokens, honouring bracketed groups. A `#` that
// starts a token, outside any bracket, ends the line: it is a comment.
func tokens(line string) []string {
	var (
		out     []string
		cur     strings.Builder
		depth   int
		escaped bool
		inToken bool
	)
	flush := func() {
		if inToken {
			out = append(out, cur.String())
			cur.Reset()
			inToken = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case escaped:
			if c == ']' {
				cur.WriteByte(']')
			} else {
				// Only `\]` is an escape; anything else keeps its backslash.
				cur.WriteByte('\\')
				cur.WriteByte(c)
			}
			escaped = false
		case c == '\\' && depth > 0:
			escaped = true
			inToken = true
		case c == '[':
			depth++
			cur.WriteByte(c)
			inToken = true
		case c == ']':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(c)
			inToken = true
		case (c == ' ' || c == '\t' || c == '\r') && depth == 0:
			flush()
		case c == '#' && depth == 0 && !inToken:
			return out
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	flush()
	return out
}

// validTypes is the closed list of management groups, which PAM rejects a rule
// for misspelling. A type may carry a leading `-` ("do not log when the module
// is missing"), published verbatim.
var validTypes = map[string]bool{
	"auth": true, "account": true, "password": true, "session": true,
}

func validType(tok string) bool { return validTypes[strings.TrimPrefix(tok, "-")] }

// isIncludeControl reports whether a control field is an edge to another file
// rather than a module's control. `@include` is Debian's spelling and travels in
// the type position; the other two are upstream's and travel in the control
// position.
func isIncludeControl(control string) bool {
	return control == "@include" || control == "include" || control == "substack"
}

// parseStack parses one service file. `cut` says the read hit our byte budget,
// so a final fragment is not a line (AGENTS.md rule 8) and is dropped rather
// than counted as unparsable.
func parseStack(text string, cut bool) (entries []entry, bad, firstBad int) {
	lines := splitLines(text, cut)
	entries = make([]entry, 0, len(lines))

	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := lines[i]
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			line = strings.TrimSuffix(line, "\\") + " " + lines[i+1]
			i++
		}
		toks := tokens(line)
		if len(toks) == 0 {
			continue // blank or comment: declares nothing
		}
		e, ok := parseRule(toks, start)
		if !ok {
			bad++
			if firstBad == 0 {
				firstBad = start
			}
			continue
		}
		entries = append(entries, e)
	}
	return entries, bad, firstBad
}

// parseRule reads one pam.d rule. Two arities are legal, and a parser fixed on
// four fields loses half the Debian hosts this tool targets:
//
//	auth required pam_unix.so nullok          // four or more tokens
//	@include common-auth                      // Debian: two tokens, no type
func parseRule(toks []string, line int) (entry, bool) {
	if len(toks) == 2 && toks[0] == "@include" {
		return entry{
			Line: line, Type: nil, Control: "@include",
			Module: toks[1], Args: []string{},
		}, true
	}
	if len(toks) < 3 || !validType(toks[0]) {
		return entry{}, false
	}

	e := entry{
		Line:    line,
		Type:    strptr(toks[0]),
		Control: toks[1],
		Module:  toks[2],
		Args:    append([]string{}, toks[3:]...),
	}
	if strings.HasPrefix(toks[1], "[") {
		flags, ok := parseControlFlags(toks[1])
		if !ok {
			return entry{}, false
		}
		e.ControlFlags = flags
	}
	return e, true
}

// parseLegacy reads one /etc/pam.conf rule, which is the same grammar with the
// service name in front. Its include edges are published without an outcome:
// the file is a legacy surface Linux-PAM ignores whenever /etc/pam.d exists, and
// the base directory of a relative include in it is not a fact this probe
// certifies.
func parseLegacy(text string, cut bool) (entries []entry, bad, firstBad int) {
	lines := splitLines(text, cut)
	entries = make([]entry, 0, len(lines))

	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := lines[i]
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			line = strings.TrimSuffix(line, "\\") + " " + lines[i+1]
			i++
		}
		toks := tokens(line)
		if len(toks) == 0 {
			continue
		}
		if len(toks) < 4 || !validType(toks[1]) {
			bad++
			if firstBad == 0 {
				firstBad = start
			}
			continue
		}
		e := entry{
			Service: toks[0],
			Line:    start,
			Type:    strptr(toks[1]),
			Control: toks[2],
			Module:  toks[3],
			Args:    append([]string{}, toks[4:]...),
		}
		if strings.HasPrefix(toks[2], "[") {
			flags, ok := parseControlFlags(toks[2])
			if !ok {
				bad++
				if firstBad == 0 {
					firstBad = start
				}
				continue
			}
			e.ControlFlags = flags
		}
		entries = append(entries, e)
	}
	return entries, bad, firstBad
}

// parseControlFlags turns `[success=1 default=ignore]` into an object. The
// actions are not interpreted: `1` is a jump count whose direction depends on
// the PAM function being called.
func parseControlFlags(control string) (map[string]string, bool) {
	if !strings.HasPrefix(control, "[") || !strings.HasSuffix(control, "]") || len(control) < 3 {
		return nil, false
	}
	fields := strings.Fields(control[1 : len(control)-1])
	if len(fields) == 0 {
		return nil, false
	}
	flags := make(map[string]string, len(fields))
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" || v == "" {
			return nil, false
		}
		flags[k] = v
	}
	return flags, true
}

// includeTarget resolves an include edge the way PAM's configuration directory
// does: an absolute token is a path inside the audited root, a relative one is a
// sibling of the including file. The result is root-relative, so it can be
// compared with the rows we published.
func includeTarget(origin, module string) string {
	if strings.HasPrefix(module, "/") {
		return rel(path.Clean(module))
	}
	return rel(path.Join(path.Dir("/"+origin), module))
}

// splitLines splits a file into physical lines, dropping the empty tail a final
// newline leaves and, when the read was cut, the fragment our budget produced.
func splitLines(text string, cut bool) []string {
	lines := strings.Split(text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	if cut && len(lines) > 0 && lines[len(lines)-1] != "" {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	return lines
}

func strptr(s string) *string { return &s }
