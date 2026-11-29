package apache

import (
	"fmt"
	"strings"
)

// node is one parsed line of an apache configuration: a directive, or a section
// header with its children.
//
// Apache has no terminator. A directive ends at the end of the line, a section
// ends at its `</Name>`, and `\` continues a line — which is why this is a
// line-oriented parser and not the nginx tokenizer one directory over.
type node struct {
	// Name is lowercased for matching; apache directive names are
	// case-insensitive.
	Name string
	// Raw is the line or the section header exactly as written, trimmed. It is
	// what rules[] publishes as `verbatim`: a human greps the file with it.
	Raw string
	// Args are the tokenised arguments, quotes removed and escapes resolved.
	Args []string
	// Line is the 1-based line the directive or the section opens on.
	Line int
	// Section is true for `<Name ...>` ... `</Name>`.
	Section bool
	// Children are the section's body, in file order.
	Children []*node
}

// parseConfig turns one configuration file into nodes.
//
// A file that does not balance is partially parsed on purpose: the nodes that
// were understood are returned with the error, so a collector can publish what
// it read and mark the file unparsable (§6.22's partial rule). Returning nothing
// would throw away a working server's configuration because of one stray `</If>`
// at the end.
func parseConfig(lines []string) ([]*node, error) {
	var (
		roots []*node
		stack []*node // open sections; pointers are stable because nodes are allocated
	)
	push := func(n *node) {
		if len(stack) == 0 {
			roots = append(roots, n)
			return
		}
		parent := stack[len(stack)-1]
		parent.Children = append(parent.Children, n)
	}

	for i := 0; i < len(lines); i++ {
		lineNo := i + 1
		text := lines[i]

		// A trailing backslash continues the directive on the next line. The
		// joined text keeps the first line's number: that is where a human
		// finds the directive.
		for i+1 < len(lines) && strings.HasSuffix(strings.TrimRight(text, " \t"), "\\") {
			trimmed := strings.TrimRight(text, " \t")
			text = strings.TrimSuffix(trimmed, "\\") + " " + strings.TrimSpace(lines[i+1])
			i++
		}

		raw := strings.TrimSpace(stripComment(text))
		if raw == "" {
			continue
		}

		if strings.HasPrefix(raw, "</") {
			name := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(raw, "</"), ">")))
			if len(stack) == 0 {
				return roots, fmt.Errorf("line %d: </%s> closes a section that was never opened", lineNo, name)
			}
			top := stack[len(stack)-1]
			if top.Name != name {
				return roots, fmt.Errorf("line %d: </%s> closes <%s>", lineNo, name, top.Name)
			}
			stack = stack[:len(stack)-1]
			continue
		}

		if strings.HasPrefix(raw, "<") {
			inner := strings.TrimSuffix(strings.TrimPrefix(raw, "<"), ">")
			fields := splitArgs(inner)
			if len(fields) == 0 {
				return roots, fmt.Errorf("line %d: empty section header", lineNo)
			}
			n := &node{
				Name:    strings.ToLower(fields[0]),
				Raw:     raw,
				Args:    fields[1:],
				Line:    lineNo,
				Section: true,
			}
			push(n)
			stack = append(stack, n)
			continue
		}

		fields := splitArgs(raw)
		if len(fields) == 0 {
			continue
		}
		push(&node{
			Name: strings.ToLower(fields[0]),
			Raw:  raw,
			Args: fields[1:],
			Line: lineNo,
		})
	}

	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return roots, fmt.Errorf("%s opened on line %d is never closed", top.Raw, top.Line)
	}
	return roots, nil
}

// splitArgs splits apache's argument syntax: whitespace-separated tokens,
// double quotes grouping spaces, and backslash escapes inside and outside
// quotes (apache's cfg parser treats `\` as an escape in both).
func splitArgs(s string) []string {
	var (
		out   []string
		cur   strings.Builder
		quote bool
		seen  bool
	)
	flush := func() {
		if cur.Len() > 0 || seen {
			out = append(out, cur.String())
			cur.Reset()
			seen = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			cur.WriteByte(s[i+1])
			seen = true
			i++
		case c == '"':
			quote = !quote
			seen = true
		case (c == ' ' || c == '\t' || c == '\r') && !quote:
			flush()
		default:
			cur.WriteByte(c)
			seen = true
		}
	}
	flush()
	return out
}

// stripComment removes a `#` comment. A `#` inside quotes is data, not a
// comment: `Header set X "#value"` must survive.
func stripComment(s string) string {
	quote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			quote = !quote
		case '#':
			if !quote {
				return s[:i]
			}
		}
	}
	return s
}
