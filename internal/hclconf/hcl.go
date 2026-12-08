// Package hclconf reads the HashiCorp agent configuration files described in
// SPECS.md §6.27: HCL, plus the JSON form the same keys accept. It serves every
// collector that audits one of those agents, which is why it is a package of its
// own rather than a file inside the collector that needed it first.
//
// The grammar is one contract: Consul, Nomad and Vault all accept HCL and the
// JSON form of the same keys, and all three refuse a file they cannot read
// whole. What they do **not** share is the order and the meaning of a merge —
// see the paragraph below. §6.27 states the rule that matters here: a construct
// outside the subset makes the *whole file* unparsable, with the line named,
// because half a configuration file is how a collector invents a declaration the
// host never made — worse than publishing nothing, which at least says so.
//
// Supported: #, // and /* */ comments; `key = value`; `key { … }` blocks,
// repeated occurrences accumulating; `key "label" { … }` labelled blocks, the
// labels kept with the block (Nomad writes `plugin "docker" { … }`, Vault writes
// `listener "tcp" { … }`); `key = { … }`; lists; quoted strings with the
// standard escapes; heredocs (<<EOF, <<-EOF) as opaque strings; numbers;
// true/false/null; bare words as strings; dotted keys (`tls.defaults.ca_file`),
// kept as **one** key: the reader does not split a bare dotted key into nested
// blocks, so a collector reads the leaves through its own dotted-path walk (the
// merge is where the path is spelled). A label is a **quoted** string, which is
// how both agents write them: a bare word after a key is not distinguishable from
// a second key path, and guessing which one it is would attach a block to the
// wrong name. Anything else — a function call, a `%{ if }` template directive, an
// unquoted value with a space, HCL2 `for` — is refused. `${…}` is kept verbatim
// and never expanded: a value computed from a template needs the template and its
// variables, and a probe that expanded one would publish a guess with the
// confidence of a fact.
//
// What this package deliberately does not decide is what a daemon's *merge*
// means. Consul loads a directory in lexical order and lets the later file win a
// scalar and append a list; Nomad discards a later empty value and replaces a
// whole `plugin` block — a bool's empty value being `false`; Vault documents no
// order at all for `-config=<dir>`, refuses two `storage` stanzas and accumulates
// `listener` ones. Each collector owns its own rule because the rule is a
// property of the daemon, not of the grammar. A shared merge would be a shared
// lie.
package hclconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Kind is the three shapes a configuration value can have, plus null.
type Kind int

const (
	KindNull Kind = iota
	KindScalar
	KindList
	KindObject
)

// Value is one parsed value. `Obj` holds occurrences rather than a single value
// because two `service {}` blocks in one file are two declarations, not one
// overwritten. `Labels` is empty for an unlabelled block and for every scalar,
// list and JSON value; a labelled block keeps its labels in the order the file
// wrote them, because `plugin "docker"` and `plugin "docker" "extra"` are two
// different declarations.
type Value struct {
	Kind   Kind
	Scalar string
	List   []Value
	Obj    Body
	Labels []string
}

// Body is a parsed file: every key maps to the occurrences it had, in file
// order.
type Body map[string][]Value

// maxHCLDepth bounds nesting so a crafted file cannot recurse the parser into a
// stack overflow. Real agent files nest three levels at most (a TLS block inside
// a listener block); eight is already generous.
const maxHCLDepth = 8

// parser is a hand-written reader over the file's bytes. It is small on purpose:
// a full HCL implementation is a dependency (hashicorp/hcl), and the allowlist
// in DEPENDENCIES.md has two entries.
type parser struct {
	src  []byte
	pos  int
	line int
}

// Parse reads one configuration file, choosing the grammar from its extension
// the way the agents do: `.json` through encoding/json, anything else as HCL.
func Parse(path string, src []byte) (Body, error) {
	if strings.HasSuffix(path, ".json") {
		return ParseJSON(src)
	}
	return ParseHCL(src)
}

// Format names the grammar Parse would use, for a source row that has to say
// which one answered.
func Format(path string) string {
	if strings.HasSuffix(path, ".json") {
		return "json"
	}
	return "hcl"
}

// ParseHCL reads one file. An error means the file is outside the subset: the
// caller publishes `unparsable` and no declaration.
func ParseHCL(src []byte) (Body, error) {
	p := &parser{src: src, line: 1}
	body, err := p.body(0, 0)
	if err != nil {
		return nil, err
	}
	return body, nil
}

// ParseJSON reads the same shapes through encoding/json, keeping numbers as
// written so an integer stays an integer.
func ParseJSON(src []byte) (Body, error) {
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	// A trailing value is not a configuration file.
	if err := dec.Decode(new(any)); err == nil {
		return nil, fmt.Errorf("more than one JSON document in the file")
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("a HashiCorp agent configuration file is a JSON object, not a %T", raw)
	}
	return jsonObject(m)
}

func jsonObject(m map[string]any) (Body, error) {
	out := Body{}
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
		out[k] = []Value{v}
	}
	return out, nil
}

func jsonValue(raw any) (Value, error) {
	switch t := raw.(type) {
	case nil:
		return Value{Kind: KindNull}, nil
	case bool:
		return Value{Kind: KindScalar, Scalar: strconv.FormatBool(t)}, nil
	case string:
		return Value{Kind: KindScalar, Scalar: t}, nil
	case json.Number:
		return Value{Kind: KindScalar, Scalar: t.String()}, nil
	case []any:
		out := Value{Kind: KindList}
		for _, item := range t {
			v, err := jsonValue(item)
			if err != nil {
				return Value{}, err
			}
			out.List = append(out.List, v)
		}
		return out, nil
	case map[string]any:
		o, err := jsonObject(t)
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindObject, Obj: o}, nil
	default:
		return Value{}, fmt.Errorf("unsupported JSON value %T", raw)
	}
}

// body parses entries until the closing byte (0 means end of file). depth is
// the nesting level, bounded by maxHCLDepth.
func (p *parser) body(closing byte, depth int) (Body, error) {
	if depth > maxHCLDepth {
		return nil, p.errf("nesting deeper than %d levels", maxHCLDepth)
	}
	out := Body{}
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

		var v Value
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
			v = Value{Kind: KindObject, Obj: inner}
		case '"':
			labels, err := p.labels()
			if err != nil {
				return nil, err
			}
			if p.eof() || p.peek() != '{' {
				return nil, p.errf("labelled block %q has no body; labels introduce a block, not a value",
					strings.Join(append(append([]string{}, path...), labels...), " "))
			}
			p.pos++
			inner, err := p.body('}', depth+1)
			if err != nil {
				return nil, err
			}
			v = Value{Kind: KindObject, Obj: inner, Labels: labels}
		default:
			return nil, p.errf("key %q is followed by %q; expected = or { (a label must be quoted)",
				strings.Join(path, "."), p.peek())
		}
		assign(out, path, v)

		// HCL allows a comma between entries; the agents' files rarely use one,
		// and accepting it costs nothing.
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

// labels reads the quoted labels that introduce a block: `plugin "docker" { … }`,
// or `job "group" "task" { … }` for a construct HCL allows and neither agent
// writes. A label must be quoted: a bare word is refused by the caller, because
// after a key it is not distinguishable from a second key path and guessing
// which one it is would attach a block to the wrong name.
func (p *parser) labels() ([]string, error) {
	var out []string
	for {
		p.skip()
		if p.eof() || p.peek() != '"' {
			return out, nil
		}
		s, err := p.quoted()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
}

// value reads one value: string, heredoc, list, object, number, boolean, null or
// a bare word (HCL's unquoted string).
func (p *parser) value(depth int) (Value, error) {
	if depth > maxHCLDepth {
		return Value{}, p.errf("nesting deeper than %d levels", maxHCLDepth)
	}
	if p.eof() {
		return Value{}, p.errf("expected a value")
	}
	switch c := p.peek(); {
	case c == '"':
		s, err := p.quoted()
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindScalar, Scalar: s}, nil
	case c == '<' && p.hasPrefix("<<"):
		s, err := p.heredoc()
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindScalar, Scalar: s}, nil
	case c == '[':
		return p.list(depth)
	case c == '{':
		p.pos++
		inner, err := p.objectLiteral(depth + 1)
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindObject, Obj: inner}, nil
	default:
		word, ok := p.bare()
		if !ok || word == "" {
			return Value{}, p.errf("expected a value, found %q", c)
		}
		switch word {
		case "null":
			return Value{Kind: KindNull}, nil
		case "true", "false":
			return Value{Kind: KindScalar, Scalar: word}, nil
		}
		if looksNumeric(word) {
			// A word that reads as a number is published as one; `10s` and
			// `24h` are durations and stay strings, which is why the class is
			// decided on the whole word and not on its first byte.
			if _, err := strconv.ParseFloat(word, 64); err != nil {
				return Value{}, p.errf("%q starts like a number but is not one", word)
			}
		}
		return Value{Kind: KindScalar, Scalar: word}, nil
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
func (p *parser) objectLiteral(depth int) (Body, error) {
	if depth > maxHCLDepth {
		return nil, p.errf("nesting deeper than %d levels", maxHCLDepth)
	}
	out := Body{}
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

func (p *parser) list(depth int) (Value, error) {
	p.pos++ // '['
	out := Value{Kind: KindList}
	for {
		p.skip()
		if p.eof() {
			return Value{}, p.errf("unexpected end of file in a list")
		}
		if p.peek() == ']' {
			p.pos++
			return out, nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		out.List = append(out.List, v)
		p.skip()
		switch {
		case p.eof():
			return Value{}, p.errf("unexpected end of file in a list")
		case p.peek() == ',':
			p.pos++
		case p.peek() == ']':
			p.pos++
			return out, nil
		default:
			return Value{}, p.errf("list elements are separated by commas, found %q", p.peek())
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
// unquoted paths the agents' examples sometimes use.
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
func assign(o Body, path []string, v Value) {
	if len(path) == 1 {
		o[path[0]] = append(o[path[0]], v)
		return
	}
	occurrences := o[path[0]]
	if len(occurrences) == 0 || occurrences[len(occurrences)-1].Kind != KindObject {
		occurrences = append(occurrences, Value{Kind: KindObject, Obj: Body{}})
		o[path[0]] = occurrences
	}
	last := occurrences[len(occurrences)-1]
	assign(last.Obj, path[1:], v)
}
