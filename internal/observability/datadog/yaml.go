package datadog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/observability"
)

// This file is the grammar's YAML subset. It is a node walk rather than a
// `map[string]any`, for one reason: in these files the *presence* of a key is
// the fact (`logs_enabled: false` and no `logs_enabled` at all are different
// findings), and the line a declaration opens on is published in `origin`.
//
// The subset is about constructs, never about keys. `datadog.yaml` ships
// hundreds of settings this model has no field for, and ignoring them is not
// the same thing as refusing the file: a key nobody models is a fact §6.30 does
// not publish, not a grammar this build cannot read. What does refuse the whole
// file (SPECS.md §6.30, Status) is a construct the walk cannot honour:
//
//   - more than one YAML document in the stream, which this grammar does not
//     merge;
//   - a `<<` merge key, which would silently change which declaration wins;
//   - a non-scalar key, which no Datadog file uses and which no consumer of a
//     dotted key could address;
//   - a value whose type the agent itself would reject (a port that is not a
//     number, a list where a mapping is required).
//
// A key written twice keeps its last value, which is what the agent's own
// decoder does, so two runs of the same audit agree and the parse matches the
// daemon.
const maxAliasHops = 8

// subsetError is a construct outside the subset. It is a distinct type so the
// parser can tell its own refusals from an I/O failure, and so the sentence it
// publishes names the grammar rather than blaming the host (AGENTS.md rule 8).
type subsetError struct{ detail string }

func (e *subsetError) Error() string { return e.detail }

func unsupported(format string, args ...any) error {
	return &subsetError{detail: fmt.Sprintf(format, args...)}
}

// parseYAML decodes exactly one document and returns its root node. An empty
// file answers (nil, nil): it declares nothing, which the caller publishes as
// its own fact rather than as a parse failure.
func parseYAML(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}

	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return nil, unsupported(
			"the stream holds more than one YAML document; this grammar reads exactly one and does not merge them")
	case errors.Is(err, io.EOF):
	default:
		return nil, err
	}
	return unwrap(&doc)
}

// unwrap follows document and alias nodes to the node they name. Aliases are
// ordinary YAML and the agent resolves them, so this grammar does too; the hop
// cap keeps a hostile or accidental self-referencing anchor finite.
func unwrap(n *yaml.Node) (*yaml.Node, error) {
	for hops := 0; n != nil && (n.Kind == yaml.DocumentNode || n.Kind == yaml.AliasNode); hops++ {
		if hops >= maxAliasHops {
			return nil, unsupported("an alias chain deeper than %d hops", maxAliasHops)
		}
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) == 0 {
				return nil, nil
			}
			n = n.Content[0]
		case yaml.AliasNode:
			if n.Alias == nil {
				return nil, unsupported("an alias node without an anchor")
			}
			n = n.Alias
		}
	}
	return n, nil
}

// fields is one mapping, keyed by its scalar spelling. A nil fields is the
// empty mapping, so every lookup of an absent key answers "not written" without
// a second nil check at each call site.
type fields map[string]*yaml.Node

func mappingOf(n *yaml.Node) (fields, error) {
	n, err := unwrap(n)
	if err != nil {
		return nil, err
	}
	out := fields{}
	if n == nil {
		return out, nil
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return out, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, unsupported("line %d: a %s where a mapping is required", n.Line, kindName(n.Kind))
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		key, err := unwrap(key)
		if err != nil {
			return nil, err
		}
		if key == nil || key.Kind != yaml.ScalarNode {
			return nil, unsupported("line %d: a non-scalar mapping key", n.Content[i].Line)
		}
		if key.Tag == "!!merge" || key.Value == "<<" {
			return nil, unsupported("line %d: a `<<` merge key, which this grammar does not expand", key.Line)
		}
		// The last occurrence wins, as the agent's decoder has it.
		out[key.Value] = value
	}
	return out, nil
}

func (f fields) has(key string) bool {
	_, ok := f[key]
	return ok
}

func (f fields) node(key string) *yaml.Node { return f[key] }

func (f fields) str(key string) (string, bool, error) { return textOf(f[key]) }

func (f fields) integer(key string) (*int, error) { return intOf(f[key]) }

func (f fields) boolean(key string) (*bool, error) { return boolOf(f[key]) }

// child reads one nested mapping. A present-but-null key is the empty mapping,
// which is how an operator "enables" a block whose defaults then apply.
func (f fields) child(key string) (fields, bool, error) {
	n, ok := f[key]
	if !ok {
		return nil, false, nil
	}
	m, err := mappingOf(n)
	if err != nil {
		return nil, true, err
	}
	return m, true, nil
}

// textOf reads one scalar. `present` is false for an absent key and for an
// explicit null, because `api_key:` and no `api_key` are two different answers
// (one is a declared slot left empty, the other is a slot that does not exist).
func textOf(n *yaml.Node) (string, bool, error) {
	n, err := unwrap(n)
	if err != nil {
		return "", false, err
	}
	if n == nil {
		return "", false, nil
	}
	if n.Kind != yaml.ScalarNode {
		return "", false, unsupported("line %d: a %s where a scalar is required", n.Line, kindName(n.Kind))
	}
	if n.Tag == "!!null" {
		return "", false, nil
	}
	return n.Value, true, nil
}

// maybeText is textOf without the refusal, for detection scans over values this
// grammar does not model (a check instance's option bag). It never errors, so a
// nested option cannot fail a file whose declaration we did read.
func maybeText(n *yaml.Node) (string, bool) {
	n, err := unwrap(n)
	if err != nil || n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", false
	}
	return n.Value, true
}

// boolOf reads a tri-state: nil when the key is absent or null, a pointer
// otherwise. The accepted spellings are the YAML 1.1 set the agent's own
// decoder understands, so a file the daemon accepts is never refused here.
func boolOf(n *yaml.Node) (*bool, error) {
	s, present, err := textOf(n)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, nil
	}
	switch strings.ToLower(s) {
	case "true", "yes", "on":
		return observability.Ptr(true), nil
	case "false", "no", "off":
		return observability.Ptr(false), nil
	}
	return nil, unsupported("line %d: %q is not a boolean", nodeLine(n), s)
}

func intOf(n *yaml.Node) (*int, error) {
	s, present, err := textOf(n)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, nil
	}
	text := strings.TrimSpace(s)
	if v, err := strconv.Atoi(text); err == nil {
		return observability.Ptr(v), nil
	}
	// The agent's own getter casts a YAML float to an integer, so `5001.0` is a
	// port it honours; refusing it here would blame the host for our parser.
	if f, err := strconv.ParseFloat(text, 64); err == nil && f == math.Trunc(f) && f >= math.MinInt32 && f <= math.MaxInt32 {
		return observability.Ptr(int(f)), nil
	}
	return nil, unsupported("line %d: %q is not a number", nodeLine(n), s)
}

func seqOf(n *yaml.Node) ([]*yaml.Node, error) {
	n, err := unwrap(n)
	if err != nil {
		return nil, err
	}
	if n == nil {
		return nil, nil
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, unsupported("line %d: a %s where a list is required", n.Line, kindName(n.Kind))
	}
	return n.Content, nil
}

// stringList reads a list of scalars, sorted: these are tags, and the model
// sorts every array it publishes (AGENTS.md rule 5).
func stringList(n *yaml.Node) ([]string, error) {
	items, err := seqOf(n)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, present, err := textOf(item)
		if err != nil {
			return nil, err
		}
		if present {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func nodeLine(n *yaml.Node) int {
	u, err := unwrap(n)
	if err != nil || u == nil {
		return 0
	}
	return u.Line
}

func kindName(k yaml.Kind) string {
	switch k {
	case yaml.DocumentNode:
		return "document"
	case yaml.SequenceNode:
		return "list"
	case yaml.MappingNode:
		return "mapping"
	case yaml.ScalarNode:
		return "scalar"
	case yaml.AliasNode:
		return "alias"
	}
	return "node"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
