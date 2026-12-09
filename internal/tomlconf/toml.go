// Package tomlconf reads the TOML configuration files of the observability
// agents described in SPECS.md §6.30: Vector and Telegraf are TOML by default,
// and those two are the reason the reader exists.
//
// # Why a reader and not a dependency
//
// A TOML implementation is a dependency (BurntSushi/toml, pelletier/go-toml),
// and the allowlist in DEPENDENCIES.md has two entries. The subset the two
// agents actually write is small: tables, arrays of tables, dotted and quoted
// keys, the four string forms, the numeric forms and booleans. That is a few
// hundred lines with a test per construct, against a module in the binary's
// closure forever. The trade is recorded in the commit that introduced this
// package.
//
// # The refusal rule
//
// A construct outside the subset makes the *whole file* unparsable, with the
// line named, exactly as internal/hclconf does for the HashiCorp agents
// (SPECS.md §6.27). Half a configuration file is how a collector invents a
// declaration the host never made — worse than publishing nothing, which at
// least says so.
//
// Refused on purpose, and named in the error: date and time literals (no agent
// in §6.30's scope writes one, and a half-decoded timestamp is a value nobody
// asked for), a table redefined after a dotted key defined it, and an inline
// table spanning several lines.
//
// Kept verbatim and never expanded, for the same reason hclconf keeps `${…}`:
// a value computed from a template or an environment variable needs the
// template and its context. The *reference* is the fact, and expanding it would
// publish a guess with the confidence of a fact.
//
// This is a loader, not a validator, and the difference is stated rather than
// hidden: it accepts a handful of forms TOML forbids (a leading dot in a float,
// a leading zero in an integer, a redundant sign on a hexadecimal literal, an
// underscore that is not between two digits). Refusing them would cost a host
// its whole configuration for a difference that changes no meaning. What it
// does *not* do is guess: every construct whose meaning it cannot carry — a
// date, a redefinition, an unknown escape — is an error that names its line.
//
// # The shape it shares with hclconf
//
// Body is a map from key to the occurrences the file wrote, and Value is a
// closed set of kinds. An engine parser therefore reads TOML, HCL and YAML with
// the same walk. The one deliberate difference is that TOML has real types, so
// Value says which one instead of collapsing everything into a string: a port
// written `24224` and a port written `"24224"` are two different declarations,
// and a reader that could not tell them apart would have to guess.
package tomlconf

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// Kind is the type of one value. TOML has no null, so there is no KindNull.
type Kind int

const (
	// KindString is a basic or literal string, single- or multi-line.
	KindString Kind = iota
	// KindInteger is a decimal, hexadecimal, octal or binary integer, already
	// parsed: Int carries the value.
	KindInteger
	// KindFloat is a float, including inf and nan.
	KindFloat
	// KindBool is true or false.
	KindBool
	// KindArray is `[ … ]`; elements may be of different kinds, which TOML
	// allows and agent files use.
	KindArray
	// KindTable is a table, whether written `[a.b]`, `[[a]]` once per element,
	// or `{ … }` inline.
	KindTable
)

// Value is one parsed value. Line is the line the value was declared on, so a
// collector can publish `origin.line` without re-reading the file.
type Value struct {
	Kind  Kind
	Str   string
	Int   int64
	Float float64
	Bool  bool
	Array []Value
	Table Body
	Line  int
}

// Body is a parsed file: every key maps to the occurrences the file wrote, in
// file order. One occurrence is a plain table; several are `[[array]]`
// elements, which are N declarations rather than one overwritten.
type Body map[string][]Value

// Table returns the occurrences of key that are tables, in file order, and
// whether the key exists at all. It is the accessor an engine parser wants:
// telling "absent" from "present but not a table" is the difference between a
// default and a malformed declaration.
func (b Body) Table(key string) ([]Body, bool) {
	occs, ok := b[key]
	if !ok {
		return nil, false
	}
	out := make([]Body, 0, len(occs))
	for _, v := range occs {
		if v.Kind != KindTable {
			return nil, false
		}
		out = append(out, v.Table)
	}
	return out, true
}

// Scalar returns the first scalar occurrence of key, and whether it was one.
func (b Body) Scalar(key string) (Value, bool) {
	occs, ok := b[key]
	if !ok || len(occs) == 0 {
		return Value{}, false
	}
	v := occs[0]
	switch v.Kind {
	case KindString, KindInteger, KindFloat, KindBool:
		return v, true
	}
	return Value{}, false
}

// String returns a string scalar, and false when the key is absent or is
// another kind. It is the one accessor that must never coerce: a collector that
// read `port = 24224` as the string "24224" would publish a value the file did
// not write.
func (b Body) String(key string) (string, bool) {
	if v, ok := b.Scalar(key); ok && v.Kind == KindString {
		return v.Str, true
	}
	return "", false
}

// Strings returns a string array, and false when the key is absent or not an
// array of strings. Absent and wrong-shaped are the same answer on purpose:
// both mean "this declaration does not give a list of strings".
func (b Body) Strings(key string) ([]string, bool) {
	occs, ok := b[key]
	if !ok || len(occs) != 1 || occs[0].Kind != KindArray {
		return nil, false
	}
	out := make([]string, 0, len(occs[0].Array))
	for _, v := range occs[0].Array {
		if v.Kind != KindString {
			return nil, false
		}
		out = append(out, v.Str)
	}
	return out, true
}

// Int returns an integer scalar.
func (b Body) Int(key string) (int64, bool) {
	if v, ok := b.Scalar(key); ok && v.Kind == KindInteger {
		return v.Int, true
	}
	return 0, false
}

// Bool returns a boolean scalar.
func (b Body) Bool(key string) (bool, bool) {
	if v, ok := b.Scalar(key); ok && v.Kind == KindBool {
		return v.Bool, true
	}
	return false, false
}

// maxDepth bounds nesting so a crafted file cannot recurse the parser into a
// stack overflow. Real agent files nest four levels at most
// (`[[inputs.cpu]]` › `[[inputs.cpu.tags]]`), and eight is already generous.
const maxDepth = 8

// defKind records how a path was defined, which is what decides whether a later
// definition is a duplicate, an append, or a redefinition TOML forbids.
type defKind int

const (
	defScalar defKind = iota + 1
	defTable
	defDotted
	defArray
)

// parser is a hand-written reader over the file's bytes.
type parser struct {
	src  []byte
	pos  int
	line int

	root Body
	// cur is the table key–values are assigned into, and curPath is its
	// canonical path: a fresh `[[a]]` element has its own path, so two elements
	// cannot shadow each other's keys.
	cur     Body
	curPath []string

	// defined maps a canonical path to how it was defined. A path absent from
	// this map is unknown or implicitly created by a table header, which TOML
	// allows to be defined later.
	defined map[string]defKind
}

// Parse reads one TOML document. An error means the file is outside the subset
// described in the package comment: the caller publishes `unparsable` and no
// declaration.
func Parse(src []byte) (Body, error) {
	p := &parser{
		src:     trimBOM(src),
		line:    1,
		root:    Body{},
		defined: map[string]defKind{},
	}
	p.cur = p.root
	for {
		p.skipBlank()
		if p.eof() {
			return p.root, nil
		}
		if p.peek() == '[' {
			if err := p.header(); err != nil {
				return nil, err
			}
			continue
		}
		if err := p.keyValue(0); err != nil {
			return nil, err
		}
	}
}

// header reads `[a.b]` or `[[a.b]]` and moves the current table.
func (p *parser) header() error {
	line := p.line
	array := p.hasPrefix("[[")
	if array {
		p.pos += 2
	} else {
		p.pos++
	}

	path, err := p.dottedKey()
	if err != nil {
		return err
	}
	if len(path) == 0 {
		return p.errf("empty table header")
	}
	p.skipSpaces()
	if array {
		if !p.hasPrefix("]]") {
			return p.errf("array-of-tables header [[%s]] is not closed", strings.Join(path, "."))
		}
		p.pos += 2
	} else {
		if p.eof() || p.peek() != ']' {
			return p.errf("table header [%s] is not closed", strings.Join(path, "."))
		}
		p.pos++
	}
	if err := p.endOfLine(); err != nil {
		return err
	}

	parent, prefix, err := p.tableAt(path[:len(path)-1], true)
	if err != nil {
		return err
	}
	name := path[len(path)-1]
	key := canon(append(prefix, name))
	occs := parent[name]

	if array {
		switch p.defined[key] {
		case defArray:
			// The normal case: another element.
		case defTable, defDotted:
			return p.errf("[[%s]] cannot append to a table already defined", strings.Join(path, "."))
		case defScalar:
			return p.errf("[[%s]] names a value, not a table", strings.Join(path, "."))
		default:
			if len(occs) > 0 {
				return p.errf("[[%s]] cannot append to an existing table", strings.Join(path, "."))
			}
		}
		elem := Body{}
		parent[name] = append(occs, Value{Kind: KindTable, Table: elem, Line: line})
		p.defined[key] = defArray
		p.cur = elem
		p.curPath = append(append([]string{}, prefix...), name, "#"+strconv.Itoa(len(parent[name])-1))
		return nil
	}

	switch p.defined[key] {
	case defTable:
		return p.errf("table [%s] is defined more than once", strings.Join(path, "."))
	case defDotted:
		return p.errf("table [%s] was defined by dotted keys and cannot be reopened", strings.Join(path, "."))
	case defArray:
		return p.errf("[%s] is an array of tables; a plain table header cannot reopen it", strings.Join(path, "."))
	case defScalar:
		return p.errf("[%s] names a value, not a table", strings.Join(path, "."))
	}

	if len(occs) == 1 && occs[0].Kind == KindTable {
		// The table was created implicitly by a deeper header (`[a.b]` creates
		// `a`): a later `[a]` defines it, and must not create a second one.
		p.defined[key] = defTable
		p.cur = occs[0].Table
		p.curPath = append(append([]string{}, prefix...), name)
		return nil
	}
	if len(occs) > 0 {
		return p.errf("[%s] names a value, not a table", strings.Join(path, "."))
	}
	table := Body{}
	parent[name] = []Value{{Kind: KindTable, Table: table, Line: line}}
	p.defined[key] = defTable
	p.cur = table
	p.curPath = append(append([]string{}, prefix...), name)
	return nil
}

// tableAt walks path from the root, creating the intermediate tables a header
// implies, and descends into the last element of an array of tables — which is
// where TOML puts a subtable declared after `[[a]]`.
//
// It returns the body and the canonical prefix that identifies it, because the
// caller needs the prefix to name the path it is about to define: two elements
// of the same `[[a]]` must not share a canonical key.
func (p *parser) tableAt(path []string, create bool) (Body, []string, error) {
	body := p.root
	prefix := []string{}
	for _, seg := range path {
		occs := body[seg]
		if len(occs) == 0 {
			if !create {
				return nil, nil, p.errf("table %q is not defined", strings.Join(path, "."))
			}
			elem := Body{}
			body[seg] = []Value{{Kind: KindTable, Table: elem, Line: p.line}}
			prefix = append(prefix, seg)
			body = elem
			continue
		}
		last := occs[len(occs)-1]
		if last.Kind != KindTable {
			return nil, nil, p.errf("%q is a value, not a table", strings.Join(append(append([]string{}, prefix...), seg), "."))
		}
		key := canon(append(prefix, seg))
		if p.defined[key] == defDotted {
			return nil, nil, p.errf("%q was defined by dotted keys and cannot be reopened",
				strings.Join(append(append([]string{}, prefix...), seg), "."))
		}
		prefix = append(prefix, seg)
		if p.defined[key] == defArray {
			prefix = append(prefix, "#"+strconv.Itoa(len(occs)-1))
		}
		body = last.Table
	}
	return body, prefix, nil
}

// keyValue reads one `key = value` line into the current table.
func (p *parser) keyValue(depth int) error {
	line := p.line
	path, err := p.dottedKey()
	if err != nil {
		return err
	}
	if len(path) == 0 {
		return p.errf("expected a key")
	}
	p.skipSpaces()
	if p.eof() || p.peek() != '=' {
		return p.errf("expected = after key %q", strings.Join(path, "."))
	}
	p.pos++
	p.skipSpaces()
	v, err := p.value(depth)
	if err != nil {
		return err
	}
	v.Line = line

	cur := p.cur
	prefix := append([]string{}, p.curPath...)
	named := func(n int) string { return strings.Join(path[:n+1], ".") }
	for i, seg := range path {
		key := canon(append(prefix, seg))
		if i == len(path)-1 {
			if _, defined := p.defined[key]; defined {
				return p.errf("key %q is defined more than once", named(i))
			}
			if _, exists := cur[seg]; exists {
				return p.errf("key %q is defined more than once", named(i))
			}
			cur[seg] = []Value{v}
			p.defined[key] = defScalar
			break
		}
		occs := cur[seg]
		if len(occs) == 0 {
			elem := Body{}
			cur[seg] = []Value{{Kind: KindTable, Table: elem, Line: line}}
			p.defined[key] = defDotted
			prefix = append(prefix, seg)
			cur = elem
			continue
		}
		last := occs[len(occs)-1]
		if last.Kind != KindTable {
			return p.errf("%q is a value, not a table", named(i))
		}
		prefix = append(prefix, seg)
		cur = last.Table
	}
	return p.endOfLine()
}

// dottedKey reads `a`, `a.b` or `"a.b".c`, with spaces allowed around the dots.
func (p *parser) dottedKey() ([]string, error) {
	var path []string
	for {
		p.skipSpaces()
		if p.eof() {
			return path, nil
		}
		var seg string
		switch c := p.peek(); {
		case c == '"':
			s, err := p.basicString()
			if err != nil {
				return nil, err
			}
			seg = s
		case c == '\'':
			s, err := p.literalString()
			if err != nil {
				return nil, err
			}
			seg = s
		default:
			start := p.pos
			for !p.eof() && isBareKeyByte(p.peek()) {
				p.pos++
			}
			if p.pos == start {
				return path, nil
			}
			seg = string(p.src[start:p.pos])
		}
		path = append(path, seg)
		p.skipSpaces()
		if p.eof() || p.peek() != '.' {
			return path, nil
		}
		p.pos++
	}
}

func isBareKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// value reads one value of any kind.
func (p *parser) value(depth int) (Value, error) {
	if depth > maxDepth {
		return Value{}, p.errf("nesting deeper than %d levels", maxDepth)
	}
	if p.eof() {
		return Value{}, p.errf("expected a value")
	}
	switch c := p.peek(); {
	case c == '"':
		if p.hasPrefix(`"""`) {
			return p.multilineBasic()
		}
		s, err := p.basicString()
		return Value{Kind: KindString, Str: s}, err
	case c == '\'':
		if p.hasPrefix("'''") {
			return p.multilineLiteral()
		}
		s, err := p.literalString()
		return Value{Kind: KindString, Str: s}, err
	case c == '[':
		return p.array(depth)
	case c == '{':
		return p.inlineTable(depth)
	}
	return p.scalar()
}

// scalar reads a number, a boolean, or refuses the word with the line named.
func (p *parser) scalar() (Value, error) {
	start := p.pos
	for !p.eof() && !isTokenEnd(p.peek()) {
		p.pos++
	}
	word := string(p.src[start:p.pos])
	if word == "" {
		return Value{}, p.errf("expected a value, found %q", p.peek())
	}
	switch word {
	case "true":
		return Value{Kind: KindBool, Bool: true}, nil
	case "false":
		return Value{Kind: KindBool, Bool: false}, nil
	}
	if n, ok := parseInteger(word); ok {
		return Value{Kind: KindInteger, Int: n}, nil
	}
	if f, ok := parseFloat(word); ok {
		return Value{Kind: KindFloat, Float: f}, nil
	}
	if looksLikeDateTime(word) {
		return Value{}, p.errf("date and time literal %q is outside this reader's subset", word)
	}
	return Value{}, p.errf("%q is not a TOML value", word)
}

func isTokenEnd(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '#', ',', ']', '}':
		return true
	}
	return false
}

// parseInteger accepts the four TOML integer forms and their sign, with
// underscores between digits. Underscores are stripped before the conversion;
// the strict position rule (between two digits) is not enforced, which is the
// one place this reader is wider than the specification — a file that writes
// `1__0` is read as `10` instead of being refused.
func parseInteger(word string) (int64, bool) {
	s := strings.ReplaceAll(word, "_", "")
	body := s
	neg := false
	switch {
	case strings.HasPrefix(body, "+"):
		body = body[1:]
	case strings.HasPrefix(body, "-"):
		neg = true
		body = body[1:]
	}
	base := 10
	switch {
	case strings.HasPrefix(body, "0x"):
		base, body = 16, body[2:]
	case strings.HasPrefix(body, "0o"):
		base, body = 8, body[2:]
	case strings.HasPrefix(body, "0b"):
		base, body = 2, body[2:]
	}
	if body == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(body, base, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		n = -n
	}
	return n, true
}

// parseFloat accepts a dotted or exponent form, plus inf and nan. A word with
// neither a dot nor an exponent is an integer, or not a number at all.
func parseFloat(word string) (float64, bool) {
	s := strings.ReplaceAll(word, "_", "")
	if !strings.ContainsAny(s, ".eE") && !isSpecialFloat(s) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

func isSpecialFloat(s string) bool {
	switch strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(s, "+"), "-")) {
	case "inf", "nan":
		return true
	}
	return false
}

// looksLikeDateTime reports whether a refused word is a TOML date or time, so
// the error names the construct instead of saying "not a value".
func looksLikeDateTime(word string) bool {
	if strings.Contains(word, ":") {
		return true
	}
	// yyyy-mm-dd: four digits, a hyphen, two digits.
	if len(word) < 10 {
		return false
	}
	for i := 0; i < 4; i++ {
		if word[i] < '0' || word[i] > '9' {
			return false
		}
	}
	return word[4] == '-' && word[7] == '-'
}

// array reads `[ … ]`, with newlines and comments between elements and an
// optional trailing comma.
func (p *parser) array(depth int) (Value, error) {
	p.pos++ // '['
	out := Value{Kind: KindArray, Array: []Value{}}
	for {
		p.skipBlank()
		if p.eof() {
			return Value{}, p.errf("unexpected end of file in an array")
		}
		if p.peek() == ']' {
			p.pos++
			return out, nil
		}
		elem, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		out.Array = append(out.Array, elem)
		p.skipBlank()
		if p.eof() {
			return Value{}, p.errf("unexpected end of file in an array")
		}
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return Value{}, p.errf("array elements are separated by commas, found %q", p.peek())
		}
	}
}

// inlineTable reads `{ k = v, … }`. TOML 1.0 forbids a newline inside an inline
// table, so one here is refused rather than silently accepted: the value would
// be one TOML does not define.
func (p *parser) inlineTable(depth int) (Value, error) {
	p.pos++ // '{'
	body := Body{}
	defined := map[string]bool{}
	for {
		p.skipSpaces()
		if p.eof() {
			return Value{}, p.errf("unexpected end of file in an inline table")
		}
		if p.peek() == '\n' {
			return Value{}, p.errf("an inline table must stay on one line")
		}
		if p.peek() == '}' {
			p.pos++
			return Value{Kind: KindTable, Table: body}, nil
		}
		path, err := p.dottedKey()
		if err != nil {
			return Value{}, err
		}
		if len(path) == 0 {
			return Value{}, p.errf("inline table: expected a key, found %q", p.peek())
		}
		p.skipSpaces()
		if p.eof() || p.peek() != '=' {
			return Value{}, p.errf("inline table key %q needs =", strings.Join(path, "."))
		}
		p.pos++
		p.skipSpaces()
		v, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		key := strings.Join(path, ".")
		if defined[key] {
			return Value{}, p.errf("inline table key %q is defined more than once", key)
		}
		defined[key] = true
		assign(body, path, v)
		p.skipSpaces()
		if p.eof() {
			return Value{}, p.errf("unexpected end of file in an inline table")
		}
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return Value{Kind: KindTable, Table: body}, nil
		case '\n':
			return Value{}, p.errf("an inline table must stay on one line")
		default:
			return Value{}, p.errf("inline table entries are separated by commas, found %q", p.peek())
		}
	}
}

// assign stores a dotted value inside an inline table, creating the
// intermediate tables dotted keys imply.
func assign(body Body, path []string, v Value) {
	cur := body
	for i, seg := range path {
		if i == len(path)-1 {
			cur[seg] = []Value{v}
			return
		}
		occs := cur[seg]
		var next Body
		if len(occs) > 0 && occs[len(occs)-1].Kind == KindTable {
			next = occs[len(occs)-1].Table
		} else {
			next = Body{}
			cur[seg] = []Value{{Kind: KindTable, Table: next, Line: v.Line}}
		}
		cur = next
	}
}

// basicString reads a single-line double-quoted string.
func (p *parser) basicString() (string, error) {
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
		if c == '\n' {
			return "", p.errf("a single-line string cannot span lines")
		}
		if c == '\\' {
			p.pos++
			if err := p.escape(&b); err != nil {
				return "", err
			}
			continue
		}
		b.WriteByte(c)
		p.pos++
	}
}

// literalString reads a single-line single-quoted string: no escapes, which is
// why it is the form a path or a regular expression is written in.
func (p *parser) literalString() (string, error) {
	p.pos++ // opening quote
	start := p.pos
	for {
		if p.eof() {
			return "", p.errf("unterminated literal string")
		}
		if p.peek() == '\n' {
			return "", p.errf("a single-line string cannot span lines")
		}
		if p.peek() == '\'' {
			s := string(p.src[start:p.pos])
			p.pos++
			return s, nil
		}
		p.pos++
	}
}

// multilineBasic reads `"""…"""`, including the line-ending backslash that
// trims the whitespace that follows it.
func (p *parser) multilineBasic() (Value, error) {
	p.pos += 3
	p.skipLeadingNewline()
	var b strings.Builder
	for {
		if p.eof() {
			return Value{}, p.errf("unterminated multi-line string")
		}
		if p.hasPrefix(`"""`) {
			p.pos += 3
			return Value{Kind: KindString, Str: b.String()}, nil
		}
		c := p.peek()
		if c == '\\' {
			p.pos++
			// A backslash that ends the line removes the line break and every
			// space and tab that follows it, which is how a long query is
			// wrapped without inserting a space.
			saved, savedLine := p.pos, p.line
			for !p.eof() && (p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r') {
				p.pos++
			}
			if !p.eof() && p.peek() == '\n' {
				for !p.eof() && (p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r' || p.peek() == '\n') {
					if p.peek() == '\n' {
						p.line++
					}
					p.pos++
				}
				continue
			}
			p.pos, p.line = saved, savedLine
			if err := p.escape(&b); err != nil {
				return Value{}, err
			}
			continue
		}
		if c == '\n' {
			p.line++
		}
		b.WriteByte(c)
		p.pos++
	}
}

// multilineLiteral reads `”'…”'`: no escapes, ever.
func (p *parser) multilineLiteral() (Value, error) {
	p.pos += 3
	p.skipLeadingNewline()
	var b strings.Builder
	for {
		if p.eof() {
			return Value{}, p.errf("unterminated multi-line literal string")
		}
		if p.hasPrefix("'''") {
			p.pos += 3
			return Value{Kind: KindString, Str: b.String()}, nil
		}
		if p.peek() == '\n' {
			p.line++
		}
		b.WriteByte(p.peek())
		p.pos++
	}
}

// skipLeadingNewline drops the newline that immediately follows the opening
// delimiter of a multi-line string, which TOML does not include in the value.
func (p *parser) skipLeadingNewline() {
	if !p.eof() && p.peek() == '\r' {
		p.pos++
	}
	if !p.eof() && p.peek() == '\n' {
		p.pos++
		p.line++
	}
}

// escape reads one escape sequence. The backslash has already been consumed.
// An unknown escape is refused rather than kept: a wrong byte in a path is
// worse than an unparsable file (the same rule internal/hclconf states).
func (p *parser) escape(b *strings.Builder) error {
	if p.eof() {
		return p.errf("unterminated escape")
	}
	switch p.peek() {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case '"':
		b.WriteByte('"')
	case '\\':
		b.WriteByte('\\')
	case 'u':
		return p.unicodeEscape(b, 4)
	case 'U':
		return p.unicodeEscape(b, 8)
	default:
		return p.errf("unknown escape \\%c", p.peek())
	}
	p.pos++
	return nil
}

func (p *parser) unicodeEscape(b *strings.Builder, width int) error {
	if p.pos+width >= len(p.src) {
		return p.errf("truncated \\%c escape", p.peek())
	}
	hex := string(p.src[p.pos+1 : p.pos+1+width])
	n, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return p.errf("invalid \\%c escape %q", p.peek(), hex)
	}
	b.WriteRune(rune(n))
	p.pos += 1 + width
	return nil
}

// endOfLine requires the rest of the line to be empty or a comment. A key–value
// pair is one line in TOML, so anything else is a malformed file rather than a
// value to guess at.
func (p *parser) endOfLine() error {
	p.skipSpaces()
	if p.eof() {
		return nil
	}
	if p.peek() == '#' {
		p.skipComment()
	}
	if p.eof() {
		return nil
	}
	if p.peek() == '\r' {
		p.pos++
	}
	if !p.eof() && p.peek() == '\n' {
		p.pos++
		p.line++
		return nil
	}
	if p.eof() {
		return nil
	}
	return p.errf("unexpected %q after a value; one declaration per line", p.peek())
}

// skipBlank consumes whitespace, newlines and comments.
func (p *parser) skipBlank() {
	for !p.eof() {
		switch p.peek() {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			p.line++
			p.pos++
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

// skipSpaces consumes spaces and tabs only: inside a dotted key, a newline ends
// the declaration.
func (p *parser) skipSpaces() {
	for !p.eof() {
		switch p.peek() {
		case ' ', '\t', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) skipComment() {
	for !p.eof() && p.peek() != '\n' {
		p.pos++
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

// canon builds the key a defined path is looked up under. The separator is a
// byte no key can contain, so `a.b` written as one quoted key and `a.b` written
// as two components never collide.
func canon(parts []string) string { return strings.Join(parts, "\x1f") }

// trimBOM drops a UTF-8 byte-order mark. A text editor on Windows writes one,
// and a parser that refused the file over it would report the host as
// unparsable for a reason that is not the host's.
func trimBOM(src []byte) []byte { return bytes.TrimPrefix(src, []byte("\xef\xbb\xbf")) }
