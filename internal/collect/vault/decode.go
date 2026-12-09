// Typed access to a Vault configuration body, and the two walks this collector
// needs: one that compares files (scalar leaves by dotted path) and one that
// names what this build does not model.
//
// The rule the file keeps is the refusal. Vault's own grammar is weakly typed —
// `ui = true` is a boolean and `tls_disable = "true"` is the *string* its
// documentation asks for — so a value that is neither is refused with a note
// rather than coerced: a manufactured boolean is the kind of guess a reader acts
// on.
package vault

import (
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/hclconf"
	"github.com/athoune/perquisition/internal/outcomes"
)

// The published outcome vocabulary, reused from §6.22, §6.25 and §6.27.
const (
	outcomeRead       = outcomes.Read
	outcomeAbsent     = outcomes.Absent
	outcomeDenied     = outcomes.Denied
	outcomeUnparsable = outcomes.Unparsable
	outcomePresent    = "present"
)

// stanza is one block of one type: `storage "raft" { … }` in HCL,
// `{"storage": {"raft": { … }}}` in JSON. Both spellings are one declaration,
// which is why the normalisation lives in the collector and not in the reader.
type stanza struct {
	Type string
	Body hclconf.Body
}

// typedBlocks are the keys whose block type is written as a label in HCL and as
// a nesting level in JSON. The set is exactly Vault's labelled stanza list: it
// is what lets one walk read both spellings of the same file.
var typedBlocks = map[string]bool{
	"storage":              true,
	"ha_storage":           true,
	"listener":             true,
	"seal":                 true,
	"service_registration": true,
	"method":               true,
	"sink":                 true,
}

// blocks reads every occurrence of a stanza key, normalised to (type, body). An
// unlabelled HCL block and a JSON object without a type nesting come back with
// an empty type: the caller decides whether that is a declaration it can use.
func blocks(b hclconf.Body, key string) []stanza {
	out := []stanza{}
	for _, v := range b[key] {
		out = append(out, valueStanzas(v, typedBlocks[key])...)
	}
	return out
}

func valueStanzas(v hclconf.Value, typed bool) []stanza {
	switch v.Kind {
	case hclconf.KindObject:
		return objectStanzas(v, typed)
	case hclconf.KindList:
		out := []stanza{}
		for _, item := range v.List {
			out = append(out, objectStanzas(item, typed)...)
		}
		return out
	}
	return nil
}

func objectStanzas(v hclconf.Value, typed bool) []stanza {
	if v.Kind != hclconf.KindObject {
		return nil
	}
	if len(v.Labels) > 0 {
		// HCL: the label names the block's type, and more than one label is not
		// a Vault stanza — it is published as an untyped block, which the caller
		// names rather than guesses.
		if len(v.Labels) == 1 {
			return []stanza{{Type: v.Labels[0], Body: v.Obj}}
		}
		return []stanza{{Body: v.Obj}}
	}
	if typed && len(v.Obj) == 1 {
		// JSON: one key under the block is its type.
		for name, inner := range v.Obj {
			if len(inner) == 1 && inner[0].Kind == hclconf.KindObject {
				return []stanza{{Type: name, Body: inner[0].Obj}}
			}
		}
	}
	return []stanza{{Body: v.Obj}}
}

// first returns the last occurrence of a key in one file: HCL's own rule within
// a file is that a later assignment wins, and reading the first would publish a
// value the daemon does not use.
func first(b hclconf.Body, key string) (hclconf.Value, bool) {
	occs := b[key]
	if len(occs) == 0 {
		return hclconf.Value{}, false
	}
	return occs[len(occs)-1], true
}

// str reads a scalar. A block or a list where the daemon expects a string is
// refused rather than stringified: `api_addr = { … }` is not an address.
func str(v hclconf.Value) (string, bool) {
	if v.Kind != hclconf.KindScalar {
		return "", false
	}
	return v.Scalar, true
}

// boolStrict reads a boolean from either spelling Vault accepts, and refuses
// anything else instead of manufacturing one.
func boolStrict(v hclconf.Value) (bool, bool) {
	if v.Kind != hclconf.KindScalar {
		return false, false
	}
	switch strings.ToLower(v.Scalar) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// listOrCSV reads a value Vault accepts as an array *or* as a comma-separated
// string (`x_forwarded_for_authorized_addrs` is documented that way).
func listOrCSV(v hclconf.Value) ([]string, bool) {
	if v.Kind == hclconf.KindScalar {
		parts := strings.Split(v.Scalar, ",")
		out := []string{}
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out, true
	}
	return scalarList(v)
}

// scalarList reads a list of scalars. A list that carries an object is refused:
// the collector models arrays of strings only, and a stringified object is a
// value no operator wrote.
func scalarList(v hclconf.Value) ([]string, bool) {
	if v.Kind != hclconf.KindList {
		return nil, false
	}
	out := []string{}
	for _, item := range v.List {
		if item.Kind != hclconf.KindScalar {
			return nil, false
		}
		out = append(out, item.Scalar)
	}
	return out, true
}

// leaves flattens a body to its scalar and list leaves, by dotted path, with the
// block's type segment consumed — `storage "raft" { path = … }` is
// `storage.path`, and the JSON nesting says the same thing. The walk descends
// every block: a repeated block's leaves collapse onto one path deliberately,
// because the comparison is "do two files agree about this parameter", and two
// `listener` blocks declaring two addresses is a legitimate repetition the
// caller reads with blocks(), not a conflict.
func leaves(b hclconf.Body, out map[string]hclconf.Value) {
	walkLeaves(b, "", out)
}

func walkLeaves(b hclconf.Body, prefix string, out map[string]hclconf.Value) {
	for _, key := range sortedKeys(b) {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		for _, v := range b[key] {
			switch v.Kind {
			case hclconf.KindObject:
				if len(v.Labels) == 1 {
					walkLeaves(v.Obj, path, out)
					continue
				}
				if typedBlocks[key] && len(v.Obj) == 1 {
					if nested, ok := jsonTyped(v.Obj); ok {
						walkLeaves(nested, path, out)
						continue
					}
				}
				walkLeaves(v.Obj, path, out)
			case hclconf.KindList:
				for _, item := range v.List {
					if item.Kind != hclconf.KindObject {
						continue
					}
					if len(item.Labels) == 1 {
						walkLeaves(item.Obj, path, out)
						continue
					}
					if typedBlocks[key] && len(item.Obj) == 1 {
						if nested, ok := jsonTyped(item.Obj); ok {
							walkLeaves(nested, path, out)
							continue
						}
					}
					walkLeaves(item.Obj, path, out)
				}
				out[path] = v
			default:
				out[path] = v
			}
		}
	}
}

// jsonTyped unwraps `{"raft": { … }}`, the JSON spelling of a labelled block.
func jsonTyped(b hclconf.Body) (hclconf.Body, bool) {
	if len(b) != 1 {
		return nil, false
	}
	for _, inner := range b {
		if len(inner) == 1 && inner[0].Kind == hclconf.KindObject {
			return inner[0].Obj, true
		}
	}
	return nil, false
}

// flatten is the per-file view the merge compares: scalar leaves and list leaves
// by dotted path. Two files declaring different arrays disagree, which is why the
// lists are kept rather than dropped.
func flatten(b hclconf.Body) (map[string]string, map[string][]string) {
	all := map[string]hclconf.Value{}
	leaves(b, all)
	scalars := map[string]string{}
	lists := map[string][]string{}
	for path, v := range all {
		switch v.Kind {
		case hclconf.KindScalar:
			scalars[path] = v.Scalar
		case hclconf.KindList:
			items := []string{}
			for _, item := range v.List {
				if item.Kind == hclconf.KindScalar {
					items = append(items, item.Scalar)
				}
			}
			lists[path] = items
		}
	}
	return scalars, lists
}

// secretKeys are the leaf names whose *value* is credential material. The list is
// a name allowlist on purpose: a key this build does not model is published as a
// name in unmapped[] and never valued, so a forgotten key cannot leak by being
// forgotten. It is here so that a recognised one is also named in secret_refs[],
// with the form the file used.
var secretKeys = map[string]bool{
	"pin":               true,
	"token":             true,
	"password":          true,
	"secret_key":        true,
	"secret_access_key": true,
	"access_key":        true,
	"access_key_id":     true,
	"secret_id":         true,
	"client_secret":     true,
	"api_key":           true,
	"hmac_key":          true,
	"passphrase":        true,
	"private_key":       true,
}

// secretForm reads the seal stanza's documented indirection. It is the reason
// this section publishes a secret's *form*: "the PIN is in this environment
// variable" and "the PIN is written in clear in the configuration" are two
// different findings, and neither archives a byte.
func secretForm(value string) (string, *string) {
	switch {
	case strings.HasPrefix(value, "env://"):
		ref := strings.TrimPrefix(value, "env://")
		return "env", &ref
	case strings.HasPrefix(value, "file://"):
		ref := strings.TrimPrefix(value, "file://")
		return "file", &ref
	case strings.HasPrefix(value, "string://"):
		return "literal", nil
	}
	return "literal", nil
}

// collectSecrets walks a body and records every leaf whose name is in the
// allowlist, with the form and the reference it carries.
func collectSecrets(b hclconf.Body, out *[]secretRef) {
	all := map[string]hclconf.Value{}
	leaves(b, all)
	for _, path := range sortedKeys(all) {
		v := all[path]
		name := path
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		if !secretKeys[name] {
			continue
		}
		source := "unknown"
		var ref *string
		if v.Kind == hclconf.KindScalar {
			source, ref = secretForm(v.Scalar)
		}
		*out = append(*out, secretRef{Key: path, Source: source, Ref: ref})
	}
}

// typeOf reads a block's type label and names its absence: Vault refuses a
// `storage` or `listener` block without one, and this build publishes the
// absence instead of inventing a backend.
func typeOf(st stanza, block string, notes *[]string) string {
	if st.Type == "" {
		*notes = append(*notes, block+" carries no type label, which Vault requires; its type is not published")
	}
	return st.Type
}

// bodyStr reads one scalar from one block's body.
func bodyStr(b hclconf.Body, key string) *string {
	if v, ok := first(b, key); ok {
		if s, ok := str(v); ok {
			return &s
		}
	}
	return nil
}

// bodyBool reads one boolean from one block's body, with the refusal that keeps a
// manufactured boolean out of the audit.
func bodyBool(b hclconf.Body, key string, notes *[]string, where string) *bool {
	v, ok := first(b, key)
	if !ok {
		return nil
	}
	if value, ok := boolStrict(v); ok {
		return &value
	}
	if s, ok := str(v); ok {
		*notes = append(*notes, where+" is spelled "+strconv.Quote(s)+
			", which is not a boolean this build reads; the field is not published")
	}
	return nil
}

// sortedKeys is the deterministic iteration order every map in this collector
// needs: Go randomises map order, and a collector that publishes it is not
// reproducible (§1.6).
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
