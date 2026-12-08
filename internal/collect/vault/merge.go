// The merge of the files that declare one daemon.
//
// Vault loads every file a -config directory holds and merges them, so a server
// split between 10-common.hcl and 20-storage.hcl is one declaration. What is not
// legitimate is a singleton stanza declared twice — Vault refuses to start with
// two `storage` stanzas — or a scalar declared twice with two values: there is no
// documented order that would pick one, so the field is published null and the
// disagreement is a conflict row.
package vault

import (
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/hclconf"
)

// merged is the union of the files of one kind.
type merged struct {
	files       []*fileDecl
	scalars     map[string]string
	lists       map[string][]string
	conflicts   []conflict
	maxUnmapped int
	unmappedCut bool
}

// mergeFiles unions the scalar and list leaves of the files, and reports every
// key they disagree about.
func mergeFiles(files []*fileDecl, maxUnmapped int) *merged {
	m := &merged{
		files:       files,
		scalars:     map[string]string{},
		lists:       map[string][]string{},
		maxUnmapped: maxUnmapped,
	}
	seen := map[string][]string{} // key -> distinct values, in file order
	paths := map[string][]string{}
	for _, f := range files {
		for _, key := range sortedKeys(f.Scalars) {
			value := f.Scalars[key]
			if !contains(seen[key], value) {
				seen[key] = append(seen[key], value)
			}
			if p := f.Path; !contains(paths[key], p) {
				paths[key] = append(paths[key], p)
			}
		}
		for _, key := range sortedKeys(f.Lists) {
			value := strings.Join(f.Lists[key], "|")
			if !contains(seen[key], value) {
				seen[key] = append(seen[key], value)
			}
			if p := f.Path; !contains(paths[key], p) {
				paths[key] = append(paths[key], p)
			}
		}
	}

	for _, key := range sortedKeys(seen) {
		if len(seen[key]) > 1 {
			// A scalar inside a block unit is not a file-wide scalar: two
			// `storage` blocks do not "disagree about path", they are two
			// backends, and two `listener` blocks are two listeners.
			if unitCovers(key) {
				continue
			}
			m.conflicts = append(m.conflicts, conflict{Key: key, Paths: paths[key]})
			continue
		}
		if list, ok := m.listOf(files, key); ok {
			m.lists[key] = list
			continue
		}
		m.scalars[key] = seen[key][0]
	}
	return m
}

// listOf recovers a list value from the first file that declares one, which is
// the same value in every file or the key would be a conflict.
func (m *merged) listOf(files []*fileDecl, key string) ([]string, bool) {
	for _, f := range files {
		if list, ok := f.Lists[key]; ok {
			return list, true
		}
	}
	return nil, false
}

// str reads one agreed scalar.
func (m *merged) str(key string) *string {
	if s, ok := m.scalars[key]; ok {
		return &s
	}
	return nil
}

// boolean reads one agreed boolean from either spelling Vault accepts, and
// refuses anything else with a note instead of manufacturing one.
func (m *merged) boolean(key string, notes *[]string) *bool {
	s, ok := m.scalars[key]
	if !ok {
		return nil
	}
	switch strings.ToLower(s) {
	case "true":
		v := true
		return &v
	case "false":
		v := false
		return &v
	}
	*notes = append(*notes, key+" is spelled "+strconv.Quote(s)+
		", which is not a boolean this build reads; the field is not published")
	return nil
}

// integer reads one agreed count, refusing `5s` and `1.5` where the daemon wants
// a number.
func (m *merged) integer(key string, notes *[]string) *int64 {
	s, ok := m.scalars[key]
	if !ok {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		*notes = append(*notes, key+" is spelled "+strconv.Quote(s)+
			", which is not an integer; the field is not published")
		return nil
	}
	return &n
}

// csv reads a value Vault accepts as an array or as a comma-separated string.
func (m *merged) csv(key string) []string {
	if list, ok := m.lists[key]; ok {
		return list
	}
	if s, ok := m.scalars[key]; ok {
		return splitCSV(s)
	}
	return []string{}
}

// singleBlock reads a stanza Vault allows once. A second declaration is a
// conflict and the block is not published: picking one would describe a daemon
// the files cannot start.
func (m *merged) singleBlock(key string, notes *[]string) (stanza, bool) {
	var found []stanza
	var paths []string
	for _, f := range m.files {
		for _, st := range blocks(f.Body, key) {
			found = append(found, st)
			if !contains(paths, f.Path) {
				paths = append(paths, f.Path)
			}
		}
	}
	switch len(found) {
	case 0:
		return stanza{}, false
	case 1:
		return found[0], true
	}
	m.conflicts = append(m.conflicts, conflict{Key: key, Paths: paths})
	return stanza{}, false
}

// allBlocks accumulates a stanza Vault allows many of (listener, template, …).
// Repetition is the design, across files as well as within one, and is never a
// conflict.
func (m *merged) allBlocks(key string) []stanza {
	out := []stanza{}
	for _, f := range m.files {
		out = append(out, blocks(f.Body, key)...)
	}
	return out
}

// unmapped names every leaf this build saw and does not model, by its path with
// the block type removed. `prefixes` are the names a collector consumes wholesale
// (a method's config is published as its key names), and they are not unmapped.
func (m *merged) unmapped(modelled map[string]bool, prefixes []string) []string {
	names := map[string]bool{}
	for _, f := range m.files {
		all := map[string]hclconf.Value{}
		leaves(f.Body, all)
		for name := range all {
			if modelled[name] {
				continue
			}
			if matchPrefix(name, prefixes) {
				continue
			}
			names[name] = true
		}
	}
	out := sortedKeys(names)
	if m.maxUnmapped <= 0 || len(out) <= m.maxUnmapped {
		return out
	}
	m.unmappedCut = true
	return out[:m.maxUnmapped]
}

// secretRefs collects the sensitive leaves of every file, sorted by key.
func (m *merged) secretRefs() []secretRef {
	out := []secretRef{}
	seen := map[string]bool{}
	for _, f := range m.files {
		var found []secretRef
		collectSecrets(f.Body, &found)
		for _, ref := range found {
			if seen[ref.Key] {
				continue
			}
			seen[ref.Key] = true
			out = append(out, ref)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// blockUnits are the stanzas whose interior is read block by block, never as a
// file-wide scalar: a singleton because a second copy is its own finding, and a
// repeating one because two `listener "tcp"` blocks declare two listeners and
// their two addresses are not a disagreement about one address. Flattening them
// onto a single path is what the conflict scan does, so it is exactly what this
// list has to exclude — otherwise every host with two listeners reports a
// fabricated conflict and a `partial` that says the files contradict each other.
var blockUnits = map[string]bool{
	// singletons
	"storage": true, "ha_storage": true, "seal": true, "service_registration": true,
	"vault": true, "cache": true, "api_proxy": true, "exec": true,
	"template_config": true, "auto_auth": true,
	// repeating blocks
	"listener": true, "template": true, "method": true, "sink": true,
	"retry_join": true, "env_template": true, "pki_external_ca": true, "tpm_cert": true,
}

func unitCovers(key string) bool {
	root, _, _ := strings.Cut(key, ".")
	return blockUnits[root]
}

func matchPrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
