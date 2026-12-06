// The bounded HCL reader of SPECS.md §6.27.
//
// Consul accepts HCL and JSON for the same keys. JSON is stdlib; HCL is read
// here, by a subset whose supported constructs are exactly the ones the agent's
// own configuration files use. The rule that matters is the refusal: a
// construct outside the subset makes the *whole file* unparsable, with the line
// named, because half a policy file is how a collector invents a service the
// host never registered.
//
// Supported: #, // and /* */ comments; `key = value`; `key { … }` blocks,
// repeated occurrences accumulating; `key = { … }`; lists; quoted strings with
// the standard escapes; heredocs (<<EOF, <<-EOF) as opaque strings; numbers;
// true/false/null; bare words as strings; dotted keys (tls.defaults.ca_file),
// which HCL reads as nesting. `${…}` is kept verbatim and never expanded: a
// value computed from a template needs the template and its variables, and a
// probe that expanded one would publish a guess with the confidence of a fact.
package consul

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// valueKind is the three shapes a configuration value can have, plus null.
type valueKind int

const (
	kindNull valueKind = iota
	kindScalar
	kindList
	kindObject
)

// value is one parsed value. `obj` holds occurrences rather than a single
// value because two `service {}` blocks in one file are two declarations, not
// one overwritten.
type value struct {
	kind   valueKind
	scalar string
	list   []value
	obj    obj
}

// obj is a body: every key maps to the occurrences it had, in file order.
type obj map[string][]value

// maxHCLDepth bounds nesting so a crafted file cannot recurse the parser into a
// stack overflow. The deepest real file is tls.internal_rpc.https, and eight is
// already generous.
const maxHCLDepth = 8

// parser is a hand-written reader over the file's bytes. It is small on purpose:
// a full HCL implementation is a dependency (hashicorp/hcl), and the allowlist
// in DEPENDENCIES.md has two entries.
type parser struct {
	src  []byte
	pos  int
	line int
}

// parseHCL reads one file. An error means the file is outside the subset: the
// caller publishes `unparsable` and no declaration.
func parseHCL(src []byte) (obj, error) {
	p := &parser{src: src, line: 1}
	body, err := p.body(0, 0)
	if err != nil {
		return nil, err
	}
	return body, nil
}

// parseJSON reads the same shapes through encoding/json, keeping numbers as
// written so an integer stays an integer.
func parseJSON(src []byte) (obj, error) {
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	// A trailing value is not a Consul configuration file.
	if err := dec.Decode(new(any)); err == nil {
		return nil, fmt.Errorf("more than one JSON document in the file")
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("a Consul configuration file is a JSON object, not a %T", raw)
	}
	return jsonObject(m)
}

func jsonObject(m map[string]any) (obj, error) {
	out := obj{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, err := jsonValue(m[k])
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k, err)
		}
		out[k] = []value{v}
	}
	return out, nil
}

func jsonValue(raw any) (value, error) {
	switch t := raw.(type) {
	case nil:
		return value{kind: kindNull}, nil
	case bool:
		return value{kind: kindScalar, scalar: strconv.FormatBool(t)}, nil
	case string:
		return value{kind: kindScalar, scalar: t}, nil
	case json.Number:
		return value{kind: kindScalar, scalar: t.String()}, nil
	case []any:
		out := value{kind: kindList}
		for _, item := range t {
			v, err := jsonValue(item)
			if err != nil {
				return value{}, err
			}
			out.list = append(out.list, v)
		}
		return out, nil
	case map[string]any:
		o, err := jsonObject(t)
		if err != nil {
			return value{}, err
		}
		return value{kind: kindObject, obj: o}, nil
	default:
		return value{}, fmt.Errorf("unsupported JSON value %T", raw)
	}
}

// body parses entries until the closing byte (0 means end of file). depth is
// the nesting level, bounded by maxHCLDepth.
func (p *parser) body(closing byte, depth int) (obj, error) {
	if depth > maxHCLDepth {
		return nil, p.errf("nesting deeper than %d levels", maxHCLDepth)
	}
	out := obj{}
	for {
		p.skip()
		if p.eof() {
			if closing != 0 {
				return nil, p.errf("unexpected end of file, expected %q", closing)
			}
			return out, nil
		}
		if closing != 0 && p.peek() == closing {
			p.pos++
			return out, nil
		}

		path, err := p.key()
		if err != nil {
			return nil, err
		}
		p.skip()
		if p.eof() {
			return nil, p.errf("key %q has no value", strings.Join(path, "."))
		}

		var v value
		switch p.peek() {
		case '=':
			p.pos++
			p.skip()
			v, err = p.value(depth)
			if err != nil {
				return nil, err
			}
		case '{':
			p.pos++
			inner, err := p.body('}', depth+1)
			if err != nil {
				return nil, err
			}
			v = value{kind: kindObject, obj: inner}
		default:
			return nil, p.errf("key %q is followed by %q, expected = or {", strings.Join(path, "."), p.peek())
		}
		assign(out, path, v)

		// HCL allows a comma between entries; consul's files rarely use one, and
		// accepting it costs nothing.
		p.skip()
		if !p.eof() && p.peek() == ',' {
			p.pos++
		}
	}
}

// key reads a dotted key path. A quoted segment is allowed: HCL object literals
// use them (`{ "dedup_period" = "10s" }`).
func (p *parser) key() ([]string, error) {
	var path []string
	for {
		p.skip()
		if p.eof() {
			return nil, p.errf("expected a key")
		}
		var seg string
		if p.peek() == '"' {
			s, err := p.quoted()
			if err != nil {
				return nil, err
			}
			seg = s
		} else {
			s, ok := p.bare()
			if !ok || s == "" {
				return nil, p.errf("expected a key, found %q", p.peek())
			}
			seg = s
		}
		path = append(path, seg)
		if p.peek() == '.' {
			p.pos++
			continue
		}
		return path, nil
	}
}

// value reads one value: string, heredoc, list, object, number, boolean, null or
// a bare word (HCL's unquoted string).
func (p *parser) value(depth int) (value, error) {
	if depth > maxHCLDepth {
		return value{}, p.errf("nesting deeper than %d levels", maxHCLDepth)
	}
	if p.eof() {
		return value{}, p.errf("expected a value")
	}
	switch c := p.peek(); {
	case c == '"':
		s, err := p.quoted()
		if err != nil {
			return value{}, err
		}
		return value{kind: kindScalar, scalar: s}, nil
	case c == '<' && p.hasPrefix("<<"):
		s, err := p.heredoc()
		if err != nil {
			return value{}, err
		}
		return value{kind: kindScalar, scalar: s}, nil
	case c == '[':
		return p.list(depth)
	case c == '{':
		p.pos++
		inner, err := p.objectLiteral(depth + 1)
		if err != nil {
			return value{}, err
		}
		return value{kind: kindObject, obj: inner}, nil
	default:
		word, ok := p.bare()
		if !ok || word == "" {
			return value{}, p.errf("expected a value, found %q", c)
		}
		switch word {
		case "null":
			return value{kind: kindNull}, nil
		case "true", "false":
			return value{kind: kindScalar, scalar: word}, nil
		}
		if looksNumeric(word) {
			// A word that reads as a number is published as one; `10s` and
			// `24h` are durations and stay strings, which is why the class is
			// decided on the whole word and not on its first byte.
			if _, err := strconv.ParseFloat(word, 64); err != nil {
				return value{}, p.errf("%q starts like a number but is not one", word)
			}
		}
		return value{kind: kindScalar, scalar: word}, nil
	}
}

// looksNumeric reports whether a bare word is written in the numeric alphabet.
// It does not decide validity: the caller parses it when the character class
// matches, and refuses a malformed literal.
func looksNumeric(word string) bool {
	if word == "" {
		return false
	}
	for i, c := range []byte(word) {
		if c >= '0' && c <= '9' {
			continue
		}
		if i > 0 && (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
			continue
		}
		return false
	}
	return true
}

// objectLiteral reads `{ key = value, … }`, the inline object HCL allows. A
// block syntax inside it is not HCL and is refused.
func (p *parser) objectLiteral(depth int) (obj, error) {
	if depth > maxHCLDepth {
		return nil, p.errf("nesting deeper than %d levels", maxHCLDepth)
	}
	out := obj{}
	for {
		p.skip()
		if p.eof() {
			return nil, p.errf("unexpected end of file in an object")
		}
		if p.peek() == '}' {
			p.pos++
			return out, nil
		}
		path, err := p.key()
		if err != nil {
			return nil, err
		}
		p.skip()
		if p.eof() || p.peek() != '=' {
			return nil, p.errf("object key %q needs = (an object literal has no blocks)", strings.Join(path, "."))
		}
		p.pos++
		p.skip()
		v, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		assign(out, path, v)
		p.skip()
		if !p.eof() && p.peek() == ',' {
			p.pos++
		}
	}
}

func (p *parser) list(depth int) (value, error) {
	p.pos++ // '['
	out := value{kind: kindList}
	for {
		p.skip()
		if p.eof() {
			return value{}, p.errf("unexpected end of file in a list")
		}
		if p.peek() == ']' {
			p.pos++
			return out, nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return value{}, err
		}
		out.list = append(out.list, v)
		p.skip()
		switch {
		case p.eof():
			return value{}, p.errf("unexpected end of file in a list")
		case p.peek() == ',':
			p.pos++
		case p.peek() == ']':
			p.pos++
			return out, nil
		default:
			return value{}, p.errf("list elements are separated by commas, found %q", p.peek())
		}
	}
}

// quoted reads a double-quoted string with HCL's escapes. Anything after a
// backslash that is not a known escape is refused rather than quietly kept: a
// wrong byte in a path is worse than an unparsable file.
func (p *parser) quoted() (string, error) {
	p.pos++ // opening quote
	var b strings.Builder
	for {
		if p.eof() {
			return "", p.errf("unterminated string")
		}
		c := p.peek()
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c != '\\' {
			if c == '\n' {
				p.line++
			}
			b.WriteByte(c)
			p.pos++
			continue
		}
		p.pos++
		if p.eof() {
			return "", p.errf("unterminated escape")
		}
		switch p.peek() {
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			if p.pos+4 >= len(p.src) {
				return "", p.errf("truncated \\u escape")
			}
			hex := string(p.src[p.pos+1 : p.pos+5])
			n, err := strconv.ParseUint(hex, 16, 32)
			if err != nil {
				return "", p.errf("invalid \\u escape %q", hex)
			}
			b.WriteRune(rune(n))
			p.pos += 4
		default:
			return "", p.errf("unknown escape \\%c", p.peek())
		}
		p.pos++
	}
}

// heredoc reads <<MARKER … MARKER, or the indented form <<-MARKER.
func (p *parser) heredoc() (string, error) {
	p.pos += 2 // '<<'
	indented := false
	if !p.eof() && p.peek() == '-' {
		indented = true
		p.pos++
	}
	marker, ok := p.bare()
	if !ok || marker == "" {
		return "", p.errf("heredoc has no marker")
	}
	// The rest of the opening line is not part of the body.
	for !p.eof() && p.peek() != '\n' {
		p.pos++
	}
	if !p.eof() {
		p.pos++
		p.line++
	}

	var lines []string
	for {
		if p.eof() {
			return "", p.errf("heredoc %s is not closed", marker)
		}
		start := p.pos
		for !p.eof() && p.peek() != '\n' {
			p.pos++
		}
		lineText := string(p.src[start:p.pos])
		if !p.eof() {
			p.pos++
			p.line++
		}
		if strings.TrimSpace(lineText) == marker {
			body := strings.Join(lines, "\n")
			if indented {
				body = stripCommonIndent(lines)
			}
			return body, nil
		}
		lines = append(lines, lineText)
	}
}

func stripCommonIndent(lines []string) string {
	min := -1
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if min < 0 || indent < min {
			min = indent
		}
	}
	if min <= 0 {
		return strings.Join(lines, "\n")
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		if len(line) >= min {
			out[i] = line[min:]
		} else {
			out[i] = strings.TrimLeft(line, " \t")
		}
	}
	return strings.Join(out, "\n")
}

// bare reads an unquoted word: a key, a value, a heredoc marker. The character
// class is the one HCL accepts in an identifier, plus `/` and `.` for the
// unquoted paths consul's examples sometimes use.
func (p *parser) bare() (string, bool) {
	start := p.pos
	for !p.eof() {
		c := p.peek()
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
			c == '=' || c == '{' || c == '}' || c == '[' || c == ']' ||
			c == ',' || c == '"' || c == '#' {
			break
		}
		p.pos++
	}
	return string(p.src[start:p.pos]), p.pos > start
}

// skip consumes whitespace and comments.
func (p *parser) skip() {
	for !p.eof() {
		switch {
		case p.peek() == '\n':
			p.line++
			p.pos++
		case p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r':
			p.pos++
		case p.peek() == '#' || p.hasPrefix("//"):
			for !p.eof() && p.peek() != '\n' {
				p.pos++
			}
		case p.hasPrefix("/*"):
			p.pos += 2
			for !p.eof() && !p.hasPrefix("*/") {
				if p.peek() == '\n' {
					p.line++
				}
				p.pos++
			}
			if !p.eof() {
				p.pos += 2
			}
		default:
			return
		}
	}
}

func (p *parser) eof() bool  { return p.pos >= len(p.src) }
func (p *parser) peek() byte { return p.src[p.pos] }
func (p *parser) hasPrefix(s string) bool {
	return bytes.HasPrefix(p.src[p.pos:], []byte(s))
}
func (p *parser) errf(format string, args ...any) error {
	return fmt.Errorf("line %d: %s", p.line, fmt.Sprintf(format, args...))
}

// assign stores one value at a dotted path, creating the intermediate objects.
// A repeated key accumulates: two `service {}` blocks are two occurrences.
func assign(o obj, path []string, v value) {
	if len(path) == 1 {
		o[path[0]] = append(o[path[0]], v)
		return
	}
	occurrences := o[path[0]]
	if len(occurrences) == 0 || occurrences[len(occurrences)-1].kind != kindObject {
		occurrences = append(occurrences, value{kind: kindObject, obj: obj{}})
		o[path[0]] = occurrences
	}
	last := occurrences[len(occurrences)-1]
	assign(last.obj, path[1:], v)
}

// flatten reduces a body to two views the merge can compare: scalar leaves by
// dotted path (last occurrence wins *within* a file, which is HCL's own rule),
// and list leaves as values to accumulate. The four service keys are not
// flattened: they are declarations of their own, read by services.go.
func flatten(o obj) (scalars map[string]string, lists map[string][]string, complex []string) {
	scalars = map[string]string{}
	lists = map[string][]string{}
	var walk func(prefix string, o obj)
	walk = func(prefix string, o obj) {
		keys := make([]string, 0, len(o))
		for k := range o {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if prefix == "" && isServiceKey(k) {
				continue
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			for _, v := range o[k] {
				switch v.kind {
				case kindScalar:
					scalars[path] = v.scalar
				case kindList:
					for _, item := range v.list {
						if item.kind != kindScalar {
							// A list of objects is not a setting this build
							// models; name the path rather than stringify it.
							complex = append(complex, path)
							continue
						}
						lists[path] = append(lists[path], item.scalar)
					}
				case kindObject:
					walk(path, v.obj)
				}
			}
		}
	}
	walk("", o)
	return scalars, lists, complex
}
