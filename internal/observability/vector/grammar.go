package vector

// This file is the grammar layer: two readers, one tree.
//
// Vector accepts TOML (the default), YAML and JSON. This build carries the two
// grammars the agent's own packages and documentation use — TOML through
// internal/tomlconf and YAML through go.yaml.in/yaml/v3 — and refuses the rest
// by name. The refusal is the point: half a configuration file is how a parser
// invents a declaration the host never made (§6.30, internal/hclconf's rule).
//
// The two readers are reduced to one `value` tree so the declaration reader in
// vector.go is written once, and the tree keeps two things that matter as much
// as the payload:
//
//   - the line of every value, because `origin.line` is what points a human at
//     the declaration;
//   - the kind, because `port = 8686` and `port = "8686"` are two different
//     declarations and an accessor that coerced one into the other would
//     publish a value the file did not write (the same rule tomlconf states).
//
// One shape is refused at this layer rather than later: a key written twice.
// TOML allows it only as `[[array of tables]]`, which no Vector component uses,
// and a repeated YAML key is a document whose meaning depends on the reader.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/tomlconf"
)

// valueKind is the closed set of shapes a declaration can have.
type valueKind int

const (
	kindNull valueKind = iota
	kindString
	kindInt
	kindFloat
	kindBool
	kindList
	kindMap
)

// value is one configuration value. `line` is the line it was declared on, 0
// when the grammar carries none.
type value struct {
	kind  valueKind
	line  int
	s     string
	flag  bool
	items []*value
	m     map[string]*value
}

// at returns the child of a map, or nil. A missing key and a key of another
// shape are the same answer on purpose: both mean "this declaration does not
// say", and a caller that could not tell them apart would have to guess.
func (v *value) at(key string) *value {
	if v == nil || v.kind != kindMap {
		return nil
	}
	return v.m[key]
}

// names returns the keys of a map in sorted order, so two runs publish the same
// rows in the same order whatever the parser's internal map did.
func (v *value) names() []string {
	if v == nil || v.kind != kindMap {
		return nil
	}
	out := make([]string, 0, len(v.m))
	for k := range v.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// text returns a string scalar.
func (v *value) text(key string) (string, bool) {
	c := v.at(key)
	if c == nil || c.kind != kindString {
		return "", false
	}
	return c.s, true
}

// boolean returns a boolean scalar.
func (v *value) boolean(key string) (bool, bool) {
	c := v.at(key)
	if c == nil || c.kind != kindBool {
		return false, false
	}
	return c.flag, true
}

// strings returns an array of string scalars. An array with one element of
// another kind is false, not a partial list: a declaration that mixes kinds is
// not the list of paths it looks like.
func (v *value) strings(key string) ([]string, bool) {
	c := v.at(key)
	if c == nil || c.kind != kindList {
		return nil, false
	}
	out := make([]string, 0, len(c.items))
	for _, item := range c.items {
		if item.kind != kindString {
			return nil, false
		}
		out = append(out, item.s)
	}
	return out, true
}

// emptyMap is the value of a document that declares nothing.
func emptyMap(line int) *value {
	return &value{kind: kindMap, line: line, m: map[string]*value{}}
}

// fromTOML converts a parsed TOML body. tomlconf already refuses the constructs
// it cannot carry and names their line; this layer adds the one refusal TOML
// itself allows and Vector never uses: a key written several times.
func fromTOML(body tomlconf.Body) (*value, error) {
	out := emptyMap(0)
	for _, key := range sortedBodyKeys(body) {
		occs := body[key]
		if len(occs) != 1 {
			return nil, fmt.Errorf("line %d: key %q is declared %d times (an array of tables), which this build does not carry",
				occs[0].Line, key, len(occs))
		}
		v, err := fromTOMLValue(occs[0])
		if err != nil {
			return nil, err
		}
		out.m[key] = v
	}
	return out, nil
}

func sortedBodyKeys(body tomlconf.Body) []string {
	out := make([]string, 0, len(body))
	for k := range body {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fromTOMLValue(v tomlconf.Value) (*value, error) {
	switch v.Kind {
	case tomlconf.KindString:
		return &value{kind: kindString, line: v.Line, s: v.Str}, nil
	case tomlconf.KindInteger:
		return &value{kind: kindInt, line: v.Line, s: strconv.FormatInt(v.Int, 10)}, nil
	case tomlconf.KindFloat:
		return &value{kind: kindFloat, line: v.Line, s: strconv.FormatFloat(v.Float, 'g', -1, 64)}, nil
	case tomlconf.KindBool:
		return &value{kind: kindBool, line: v.Line, flag: v.Bool}, nil
	case tomlconf.KindArray:
		out := &value{kind: kindList, line: v.Line}
		for _, item := range v.Array {
			elem, err := fromTOMLValue(item)
			if err != nil {
				return nil, err
			}
			out.items = append(out.items, elem)
		}
		return out, nil
	case tomlconf.KindTable:
		sub, err := fromTOML(v.Table)
		if err != nil {
			return nil, err
		}
		sub.line = v.Line
		return sub, nil
	}
	return nil, fmt.Errorf("line %d: a value of an unknown TOML kind is outside this build's Vector subset", v.Line)
}

// fromYAML converts one YAML document. A second document in the same file is
// refused rather than ignored: Vector loads one configuration per file, and
// silently dropping the rest would publish a pipeline the daemon is not running.
func fromYAML(src []byte) (*value, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc yaml.Node
	err := dec.Decode(&doc)
	if errors.Is(err, io.EOF) {
		return emptyMap(1), nil
	}
	if err != nil {
		return nil, err
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, err
	default:
		return nil, fmt.Errorf("line %d: a second YAML document is outside this build's Vector subset, and it would not be published", extra.Line)
	}
	return fromYAMLValue(&doc)
}

func fromYAMLValue(n *yaml.Node) (*value, error) {
	if n == nil {
		return &value{kind: kindNull}, nil
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return &value{kind: kindNull, line: n.Line}, nil
		}
		return fromYAMLValue(n.Content[0])
	case yaml.AliasNode:
		// An anchor is a spelling of one value, not a second declaration: the
		// alias is resolved and only the value is published.
		return fromYAMLValue(n.Alias)
	case yaml.ScalarNode:
		return fromYAMLScalar(n)
	case yaml.SequenceNode:
		out := &value{kind: kindList, line: n.Line}
		for _, item := range n.Content {
			v, err := fromYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out.items = append(out.items, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := emptyMap(n.Line)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Tag == "!!merge" || (k.Kind == yaml.ScalarNode && k.Value == "<<") {
				// A merge key is a second way to declare the same table, and
				// resolving it means re-implementing YAML's precedence rules.
				return nil, fmt.Errorf("line %d: a YAML merge key (`<<`) is outside this build's Vector subset", k.Line)
			}
			if k.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: a mapping key that is not a scalar is outside this build's Vector subset", k.Line)
			}
			if _, dup := out.m[k.Value]; dup {
				return nil, fmt.Errorf("line %d: key %q is declared more than once", k.Line, k.Value)
			}
			elem, err := fromYAMLValue(v)
			if err != nil {
				return nil, err
			}
			out.m[k.Value] = elem
		}
		return out, nil
	}
	return nil, fmt.Errorf("line %d: an unknown YAML node kind is outside this build's Vector subset", n.Line)
}

func fromYAMLScalar(n *yaml.Node) (*value, error) {
	switch n.Tag {
	case "!!str":
		return &value{kind: kindString, line: n.Line, s: n.Value}, nil
	case "!!bool":
		// YAML 1.2 spells booleans true/false; yaml.v3 has already resolved the
		// spelling, so an unparsable body here is a document we cannot read.
		b, err := strconv.ParseBool(strings.ToLower(n.Value))
		if err != nil {
			return nil, fmt.Errorf("line %d: %q is not a boolean this build can read", n.Line, n.Value)
		}
		return &value{kind: kindBool, line: n.Line, flag: b}, nil
	case "!!int":
		return &value{kind: kindInt, line: n.Line, s: n.Value}, nil
	case "!!float":
		return &value{kind: kindFloat, line: n.Line, s: n.Value}, nil
	case "!!null":
		return &value{kind: kindNull, line: n.Line}, nil
	case "!!timestamp":
		// Same refusal as tomlconf's: no agent in §6.30's scope declares a
		// timestamp, and a half-decoded one is a value nobody asked for.
		return nil, fmt.Errorf("line %d: a YAML timestamp is outside this build's Vector subset", n.Line)
	}
	return nil, fmt.Errorf("line %d: the YAML tag %q is outside this build's Vector subset", n.Line, n.Tag)
}
