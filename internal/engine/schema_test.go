package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// schema/ is the published source of truth for the envelope (SPECS.md §3). This
// test is its upstream enforcement: it does not evaluate the schema (that would
// need a JSON-Schema engine and a new dependency), it checks the drift that
// actually happens — a required field the probe never emits, or a field the
// probe emits that the schema does not declare.
//
// The semantic parts of the schema (`if`/`then`: ok carries no error, a skipped
// collector explains itself) are not evaluated here. They are duplicates of
// Result.Validate(), which runs on every result at emission time, and they are
// evaluated for real by the Python reference library.
func TestFixturesMatchPublishedSchema(t *testing.T) {
	schema := readJSON(t, filepath.Join("..", "..", "schema", "envelope.schema.json"))

	major, ok := schema["x-envelope-major"].(float64)
	if !ok {
		t.Fatal("schema/envelope.schema.json: missing x-envelope-major")
	}
	if int(major) != schemaMajor(t, SchemaVersion) {
		t.Fatalf("schema declares envelope major %v, engine.SchemaVersion is %q", major, SchemaVersion)
	}

	entries, err := os.ReadDir(filepath.Join("..", "..", "schema", "fixtures"))
	if err != nil {
		t.Fatalf("reading schema/fixtures: %v", err)
	}
	found := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		found++
		name := entry.Name()
		t.Run(name, func(t *testing.T) {
			env := readJSON(t, filepath.Join("..", "..", "schema", "fixtures", name))
			checkAgainstSchema(t, schema, schema, env, "$")
		})
	}
	if found == 0 {
		// Without a fixture this test passes vacuously, which is worse than
		// failing: the schema would then be enforced nowhere.
		t.Fatal("no fixture under schema/fixtures: the schema is unchecked")
	}
}

// TestFixturesCarryAReleaseIdentity guards the one part of a committed fixture
// that the schema validates but nothing could object to: `go run` stamps
// internal/buildinfo's placeholders (Version "0.0.0-dev", Commit "unknown"),
// and a fixture carrying them claims facts from no release — 0.0.0-dev sorts
// below every release by design (the envelope schema says so), so every
// `probe.version >= …` rule a consumer writes rejects the project's own
// reference audit. The reference library's semver module refuses no less:
// "no >= gate must ever accept it".
//
// `audit.root` is checked for the same reason in kind: a fixture naming a tree
// nobody committed cannot be regenerated, which is how the previous one came
// to say `analysis/tests/fixtures/root` years-worth of builds after analysis/
// left this repository.
//
// The identity block is the one part scripts/sanitize-fixture.py must not
// rewrite; this test is why it cannot drift. Semantics (statuses, errors) stay
// with check-schema above and with the real validator the Python library runs.
func TestFixturesCarryAReleaseIdentity(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "..", "schema", "fixtures"))
	if err != nil {
		t.Fatalf("reading schema/fixtures: %v", err)
	}
	identified := regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	found := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		found++
		name := entry.Name()
		t.Run(name, func(t *testing.T) {
			env := readJSON(t, filepath.Join("..", "..", "schema", "fixtures", name))

			probe, _ := env["probe"].(map[string]any)
			if probe == nil {
				t.Fatal("fixture carries no probe block: no source can be named")
			}
			version, _ := probe["version"].(string)
			if version == "0.0.0-dev" || !identified.MatchString(version) {
				t.Errorf("probe.version %q is not an identified build: "+
					"a fixture must come from a stamped `make build`, never `go run` "+
					"(0.0.0-dev is the placeholder, and consumers' >= gates all reject it)",
					version)
			}
			commit, _ := probe["commit"].(string)
			if commit == "" || commit == "unknown" {
				t.Errorf("probe.commit %q does not name a source: the fixture must say "+
					"which commit produced these facts", commit)
			}

			audit, _ := env["audit"].(map[string]any)
			root, _ := audit["root"].(string)
			if root == "" {
				t.Error("audit.root is missing: the fixture cannot say which tree it read")
				return
			}
			if _, err := os.Stat(filepath.Join("..", "..", root)); err != nil {
				t.Errorf("audit.root %q is not committed beside the fixture (%v): "+
					"an artifact nobody can regenerate drifts in silence", root, err)
			}
		})
	}
	if found == 0 {
		t.Fatal("no fixture under schema/fixtures: there is no identity to check")
	}
}

// checkAgainstSchema walks the parts of the schema that describe structure:
// properties, required, additionalProperties, items, $ref, anyOf and allOf.
// Type, enum and pattern are deliberately ignored — the Python library runs a
// real validator, and duplicating that here would mean two validators to keep
// in step.
func checkAgainstSchema(t *testing.T, root, node map[string]any, value any, path string) {
	t.Helper()

	if ref, ok := node["$ref"].(string); ok {
		if !strings.HasPrefix(ref, "#/") {
			t.Fatalf("%s: unsupported $ref %q", path, ref)
		}
		target, err := resolveRef(root, ref)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		checkAgainstSchema(t, root, target, value, path)
		return
	}

	if branches, ok := node["allOf"].([]any); ok {
		for _, b := range branches {
			if branch, ok := b.(map[string]any); ok {
				checkAgainstSchema(t, root, branch, value, path)
			}
		}
	}

	if branches, ok := node["anyOf"].([]any); ok && value != nil {
		// Several shapes are allowed; check the ones that describe an object.
		// A value that matches none of them is the Python validator's problem,
		// not this test's.
		for _, b := range branches {
			if branch, ok := b.(map[string]any); ok {
				if _, isRef := branch["$ref"]; isRef {
					checkAgainstSchema(t, root, branch, value, path)
					return
				}
			}
		}
	}

	obj, isObject := value.(map[string]any)
	props, hasProps := node["properties"].(map[string]any)
	if hasProps && isObject {
		for _, required := range stringList(node["required"]) {
			if _, present := obj[required]; !present {
				t.Errorf("%s: required property %q is missing from the probe's output", path, required)
			}
		}
		for key, child := range obj {
			childPath := path + "." + key
			if sub, ok := props[key].(map[string]any); ok {
				checkAgainstSchema(t, root, sub, child, childPath)
				continue
			}
			switch ap := node["additionalProperties"].(type) {
			case bool:
				if !ap {
					t.Errorf("%s: undeclared property %q (the schema says additionalProperties: false)", path, key)
				}
			case map[string]any:
				checkAgainstSchema(t, root, ap, child, childPath)
			}
		}
		return
	}

	// A map whose keys are not fixed, e.g. `results` keyed by collector name.
	if ap, ok := node["additionalProperties"].(map[string]any); ok && isObject {
		for key, child := range obj {
			checkAgainstSchema(t, root, ap, child, path+"."+key)
		}
		return
	}

	// `notes`: an array of objects with their own required keys.
	if items, ok := node["items"].(map[string]any); ok {
		if list, ok := value.([]any); ok {
			for i, item := range list {
				checkAgainstSchema(t, root, items, item, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
}

func resolveRef(root map[string]any, ref string) (map[string]any, error) {
	var current any = root
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("$ref %q: %q is not an object", ref, part)
		}
		current, ok = m[part]
		if !ok {
			return nil, fmt.Errorf("$ref %q: no such key", ref)
		}
	}
	target, ok := current.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("$ref %q does not point at an object", ref)
	}
	return target, nil
}

func stringList(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func schemaMajor(t *testing.T, version string) int {
	t.Helper()
	parts := strings.SplitN(version, ".", 2)
	if len(parts) != 2 {
		t.Fatalf("SchemaVersion %q is not semver", version)
	}
	var major int
	if _, err := fmt.Sscanf(parts[0], "%d", &major); err != nil {
		t.Fatalf("SchemaVersion %q: %v", version, err)
	}
	return major
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	return out
}
