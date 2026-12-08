// Small helpers shared by the two halves: ordering of optional strings, stat
// checks that say "refused" instead of "absent", and the conversions the data
// shape needs.
package vault

import (
	"errors"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

// cmpStr orders two optional strings with the absent value first, so a null name
// sorts before "a" rather than crashing the sort.
func cmpStr(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case *a < *b:
		return -1
	case *a > *b:
		return 1
	}
	return 0
}

func sortSlice[T any](list []T, less func(a, b T) bool) {
	sort.Slice(list, func(i, j int) bool { return less(list[i], list[j]) })
}

func sortStrings(list []string) { sort.Strings(list) }

func sortSecretRefs(refs []secretRef) {
	sortSlice(refs, func(a, b secretRef) bool { return a.Key < b.Key })
}

func pointerOf(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func itoa(n int) string { return strconv.Itoa(n) }

// pathsOf returns the contributing files, sorted: Vault documents no load order,
// so a sorted list is the only one that does not invent a winner.
func pathsOf(files []*fileDecl) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.Path)
	}
	sort.Strings(out)
	return out
}

// formatOf says which grammar answered, and `mixed` when both did.
func formatOf(files []*fileDecl) string {
	formats := map[string]bool{}
	for _, f := range files {
		formats[f.Format] = true
	}
	switch len(formats) {
	case 0:
		return ""
	case 1:
		for f := range formats {
			return f
		}
	}
	return "mixed"
}

// splitCSV splits a comma-separated value, trimming the spaces Vault's examples
// write after each comma.
func splitCSV(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// exists is a Stat that keeps the third answer: a path we were refused is
// neither present nor absent, and publishing either would be a guess.
func (s *scan) exists(path string) *bool {
	_, err := s.root.Stat(path)
	switch {
	case err == nil:
		v := true
		return &v
	case errors.Is(err, fs.ErrNotExist):
		v := false
		return &v
	}
	return nil
}

// sizeOf is a Stat for a store file: null when it is not there, and silent about
// a refusal, which the caller turns into a present directory with a null size.
func sizeOf(s *scan, path string) *int64 {
	st, err := s.root.Stat(path)
	if err != nil || st.IsDir() {
		return nil
	}
	n := st.Size()
	return &n
}
