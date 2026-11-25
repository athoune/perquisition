package engine

import (
	"bytes"
	"encoding/json"
)

// Marshal renders the envelope. HTML escaping is off: audit data is full of
// paths and URLs, and \u0026 in a JSON document meant for humans is noise.
//
// Map keys are sorted by encoding/json, so two runs on the same input produce
// byte-identical output apart from the volatile fields (SPECS.md §1.6).
func Marshal(env *Envelope, pretty bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(env); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
