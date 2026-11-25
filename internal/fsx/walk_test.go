package fsx

import (
	"os"
	"testing"
)

func TestWalkIsDeterministicAndBounded(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"etc/a.conf", "etc/b.conf", "etc/deep/c.conf", "etc/deep/deeper/d.conf",
	} {
		writeFile(t, dir, name, "x")
	}
	root := openRoot(t, dir)

	var first []string
	stats, err := Walk(root, "/etc", WalkOptions{MaxDepth: 6, MaxFiles: 100}, func(name string, _ os.DirEntry) {
		first = append(first, name)
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Files != 4 {
		t.Fatalf("files=%d, want 4", stats.Files)
	}

	var second []string
	if _, err := Walk(root, "/etc", WalkOptions{MaxDepth: 6, MaxFiles: 100}, func(name string, _ os.DirEntry) {
		second = append(second, name)
	}); err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("walk order is not deterministic: %v vs %v", first, second)
		}
	}
}

func TestWalkRespectsMaxDepth(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/top", "")
	writeFile(t, dir, "etc/a/mid", "")
	writeFile(t, dir, "etc/a/b/deep", "")
	root := openRoot(t, dir)

	var seen int
	stats, err := Walk(root, "/etc", WalkOptions{MaxDepth: 1, MaxFiles: 100}, func(string, os.DirEntry) {
		seen++
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 1 {
		t.Fatalf("saw %d files, want 1 (depth 1)", seen)
	}
	if stats.Skipped == 0 {
		t.Fatal("pruned directories should be counted")
	}
}

func TestWalkTruncatesAtMaxFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"etc/1", "etc/2", "etc/3"} {
		writeFile(t, dir, name, "")
	}
	root := openRoot(t, dir)

	var seen int
	stats, err := Walk(root, "/etc", WalkOptions{MaxFiles: 2}, func(string, os.DirEntry) { seen++ })
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 || !stats.Truncated {
		t.Fatalf("seen=%d truncated=%v, want 2/true", seen, stats.Truncated)
	}
}

func TestWalkSkipsConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "etc/keep", "")
	writeFile(t, dir, "etc/ssl/keys/secret", "")
	root := openRoot(t, dir)

	var seen []string
	if _, err := Walk(root, "/etc", WalkOptions{
		MaxFiles: 100,
		SkipDirs: []string{"/etc/ssl"},
	}, func(name string, _ os.DirEntry) {
		seen = append(seen, name)
	}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "/etc/keep" {
		t.Fatalf("skip dirs not honoured: %v", seen)
	}
}
