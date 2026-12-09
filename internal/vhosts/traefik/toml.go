package traefik

// Traefik accepts its configuration in three formats — YAML, TOML and JSON —
// for the static file and for the file provider's dynamic documents. Until
// this file existed, `.toml` was published as `unsupported` with the reason
// naming our own limit, which was right when the build had no TOML reader and
// became a lie the moment `internal/tomlconf` landed (SPECS.md §6.30 gave it a
// reason to exist: Vector and Telegraf are TOML).
//
// The adapter is deliberately small and deliberately lossy in one named place:
// TOML is converted to JSON, and JSON is decoded as YAML — YAML 1.2 is a
// superset of JSON, which is why the `.json` dynamic documents already answer
// through the same call. What is lost is the *line number*: a YAML node parsed
// from JSON carries none, so a dynamic TOML file publishes `origin.line: 0`
// where its YAML twin would publish the real offset. §6.22's origin is a
// convenience for a human, and 0 is the honest value for a document whose
// grammar does not carry one here; `internal/tomlconf` does know the line, and a
// later branch can thread it through if an auditor asks for it.
//
// A TOML construct outside the reader's subset is a parse error for the whole
// file, with the line named by the reader — the same rule §6.22 applies to a
// half-parsed YAML document.

import (
	"encoding/json"
	"fmt"

	"github.com/athoune/perquisition/internal/tomlconf"
)

// tomlAsJSON converts one TOML document into bytes the YAML decoder accepts.
// The error carries the reader's line number and is meant to be published
// verbatim: a refusal that names a line is what makes it actionable.
func tomlAsJSON(data []byte) ([]byte, error) {
	body, err := tomlconf.Parse(data)
	if err != nil {
		return nil, err
	}
	doc := bodyAsValue(body)
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("a TOML value cannot be re-encoded: %w", err)
	}
	return out, nil
}

// bodyAsValue renders a TOML body as the generic tree the JSON encoder takes.
// Several occurrences of one key are an array of tables (`[[entryPoints]]`),
// which is exactly how TOML spells a repeated block.
func bodyAsValue(body tomlconf.Body) map[string]any {
	out := make(map[string]any, len(body))
	for key, occs := range body {
		if len(occs) == 1 {
			out[key] = valueAsAny(occs[0])
			continue
		}
		items := make([]any, 0, len(occs))
		for _, occ := range occs {
			items = append(items, valueAsAny(occ))
		}
		out[key] = items
	}
	return out
}

func valueAsAny(v tomlconf.Value) any {
	switch v.Kind {
	case tomlconf.KindString:
		return v.Str
	case tomlconf.KindInteger:
		return v.Int
	case tomlconf.KindFloat:
		return v.Float
	case tomlconf.KindBool:
		return v.Bool
	case tomlconf.KindArray:
		items := make([]any, 0, len(v.Array))
		for _, item := range v.Array {
			items = append(items, valueAsAny(item))
		}
		return items
	case tomlconf.KindTable:
		return bodyAsValue(v.Table)
	}
	return nil
}
