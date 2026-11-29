package nginx

import (
	"fmt"
	"strings"
)

// tokenKind is the tokenizer's alphabet. nginx's grammar is four tokens: a
// word, `{`, `}`, `;`. Everything else — quoting, comments, variables — is
// resolved into the word itself.
type tokenKind int

const (
	tokWord tokenKind = iota
	tokOpen
	tokClose
	tokSemi
)

// token is one lexical unit. val is the unescaped value a directive argument
// uses ($variables and regexes included); raw is the original spelling with
// its quotes, so `verbatim` fields can carry what the file actually said.
type token struct {
	val  string
	raw  string
	line int
	kind tokenKind
}

// word is one directive argument.
type word struct {
	val string
	raw string
}

// text renders the word with its original quoting.
func (w word) text() string { return w.raw }

// lex splits an nginx configuration into tokens.
//
// The rules that matter, and why:
//
//   - `#` starts a comment only at the beginning of a token. Inside a word it
//     is literal, so a fragment in a URL survives.
//   - a single or double quoted string is one token; `\"`, `\'` and `\\` are
//     unescaped, any other backslash is kept, so `\.` stays a regex escape.
//   - a newline inside a quoted string increments the line counter: origin
//     lines must point at the declaration, not near it.
func lex(src []byte) ([]token, error) {
	var out []token
	line := 1
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == ';':
			out = append(out, token{val: ";", raw: ";", line: line, kind: tokSemi})
			i++
		case c == '{':
			out = append(out, token{val: "{", raw: "{", line: line, kind: tokOpen})
			i++
		case c == '}':
			out = append(out, token{val: "}", raw: "}", line: line, kind: tokClose})
			i++
		case c == '"' || c == '\'':
			start := i
			startLine := line
			quote := c
			i++
			var b strings.Builder
			for i < len(src) && src[i] != quote {
				ch := src[i]
				if ch == '\\' && i+1 < len(src) {
					n := src[i+1]
					if n == quote || n == '\\' {
						b.WriteByte(n)
						i += 2
						continue
					}
					b.WriteByte(ch)
					b.WriteByte(n)
					i += 2
					continue
				}
				if ch == '\n' {
					line++
				}
				b.WriteByte(ch)
				i++
			}
			if i >= len(src) {
				return nil, fmt.Errorf("line %d: unterminated %q string", startLine, string(quote))
			}
			i++ // closing quote
			out = append(out, token{val: b.String(), raw: string(src[start:i]), line: startLine, kind: tokWord})
		default:
			start := i
			for i < len(src) {
				ch := src[i]
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
					ch == ';' || ch == '{' || ch == '}' {
					break
				}
				i++
			}
			out = append(out, token{val: string(src[start:i]), raw: string(src[start:i]), line: line, kind: tokWord})
		}
	}
	return out, nil
}

// directive is one parsed statement: a name, arguments, and optionally a block.
// origin is where the statement starts, which is what a human has to open.
type directive struct {
	name  string
	args  []word
	block []*directive
	line  int
	// origin is copied from the file that contained the statement.
	path     string
	realpath string
	enabled  *bool
}

// hasBlock reports whether the statement opened a block.
func (d *directive) isBlock() bool { return d.block != nil }

// text renders the directive (name and arguments, no block) as the file said
// it, whitespace normalised by the tokenizer.
func (d *directive) text() string {
	parts := make([]string, 0, 1+len(d.args))
	parts = append(parts, d.name)
	for _, a := range d.args {
		parts = append(parts, a.text())
	}
	return strings.Join(parts, " ")
}

// parse turns tokens into directives. A statement that runs into end of input,
// or a closing brace with no block, is an error: a truncated configuration is
// not a configuration with fewer directives (§1.3, AGENTS.md rule 8).
func parse(tokens []token) ([]*directive, error) {
	pos := 0
	var stmts []*directive
	for pos < len(tokens) {
		if tokens[pos].kind == tokClose {
			return nil, fmt.Errorf("line %d: unexpected '}'", tokens[pos].line)
		}
		d, next, err := parseStatement(tokens, pos)
		if err != nil {
			return nil, err
		}
		stmts = append(stmts, d)
		pos = next
	}
	return stmts, nil
}

func parseStatement(tokens []token, pos int) (*directive, int, error) {
	if tokens[pos].kind != tokWord {
		return nil, pos, fmt.Errorf("line %d: expected a directive name", tokens[pos].line)
	}
	d := &directive{name: tokens[pos].val, line: tokens[pos].line}
	pos++
	for pos < len(tokens) {
		t := tokens[pos]
		switch t.kind {
		case tokWord:
			d.args = append(d.args, word{val: t.val, raw: t.raw})
			pos++
		case tokSemi:
			return d, pos + 1, nil
		case tokOpen:
			block, next, err := parseBlock(tokens, pos+1, d.line)
			if err != nil {
				return nil, next, err
			}
			d.block = block
			return d, next, nil
		case tokClose:
			return nil, pos, fmt.Errorf("line %d: unexpected '}' after %q", t.line, d.name)
		}
	}
	return nil, pos, fmt.Errorf("line %d: directive %q is not terminated", d.line, d.name)
}

func parseBlock(tokens []token, pos, openLine int) ([]*directive, int, error) {
	block := []*directive{}
	for pos < len(tokens) {
		if tokens[pos].kind == tokClose {
			return block, pos + 1, nil
		}
		d, next, err := parseStatement(tokens, pos)
		if err != nil {
			return nil, next, err
		}
		block = append(block, d)
		pos = next
	}
	return nil, pos, fmt.Errorf("line %d: block is not closed", openLine)
}

// stamp copies the containing file's origin onto every statement, recursively.
// An included file has already been stamped by its own parse, so expansion
// keeps its origin instead of inheriting the includer's.
func stamp(stmts []*directive, path, realpath string, enabled *bool) {
	for _, d := range stmts {
		d.path, d.realpath, d.enabled = path, realpath, enabled
		if d.block != nil {
			stamp(d.block, path, realpath, enabled)
		}
	}
}
