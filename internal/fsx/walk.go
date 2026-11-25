package fsx

import (
	"io/fs"
	"path"
)

// WalkOptions bounds a directory walk. Every field has a safe zero value except
// MaxFiles, which callers should always set: an unbounded walk is a full-disk
// scan, and SPECS.md §1.4 forbids it.
type WalkOptions struct {
	// MaxDepth limits how many path components below start are visited, with
	// find(1) -maxdepth semantics: MaxDepth 1 reports start's own entries and
	// nothing deeper. 0 means unlimited.
	MaxDepth int
	// MaxFiles stops the walk after this many regular files were reported.
	// 0 means unlimited, which no collector should use.
	MaxFiles int
	// SkipDirs are absolute paths pruned entirely (subtree included).
	SkipDirs []string
	// SkipNames are base names pruned wherever they appear.
	SkipNames []string
	// FollowSymlinks walks into symlinked directories. Off by default: a
	// symlink loop is a hang, and following links is rarely worth it.
	FollowSymlinks bool
}

// WalkStats is what the walk cost. Collectors publish it so a truncated scan is
// visible in the audit instead of looking like an empty result.
type WalkStats struct {
	Dirs       int  `json:"dirs"`
	Files      int  `json:"files"`
	Skipped    int  `json:"skipped"`
	Unreadable int  `json:"unreadable"`
	Truncated  bool `json:"truncated"`
}

type walkItem struct {
	dir   string
	depth int
}

// Walk calls fn for every regular file below start, in a deterministic order
// (directories are listed sorted by name). Unreadable subdirectories are
// counted and skipped: one permission error must not abort an audit
// (SPECS.md §1.3).
func Walk(root *Root, start string, opt WalkOptions, fn func(name string, de fs.DirEntry)) (WalkStats, error) {
	var st WalkStats
	skipDirs := make(map[string]struct{}, len(opt.SkipDirs))
	for _, d := range opt.SkipDirs {
		skipDirs[path.Clean(d)] = struct{}{}
	}
	skipNames := make(map[string]struct{}, len(opt.SkipNames))
	for _, n := range opt.SkipNames {
		skipNames[n] = struct{}{}
	}

	stack := []walkItem{{dir: path.Clean(start)}}
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if _, skip := skipDirs[item.dir]; skip {
			st.Skipped++
			continue
		}
		entries, err := root.ReadDir(item.dir)
		if err != nil {
			if item.dir == path.Clean(start) {
				return st, err
			}
			st.Unreadable++
			continue
		}
		st.Dirs++

		// Push directories in reverse so the stack pops them in sorted order.
		var subdirs []walkItem
		for _, de := range entries {
			if _, skip := skipNames[de.Name()]; skip {
				st.Skipped++
				continue
			}
			child := path.Join(item.dir, de.Name())

			// find(1) -maxdepth semantics: every entry of the start directory
			// is at depth 1.
			if opt.MaxDepth > 0 && item.depth+1 > opt.MaxDepth {
				st.Skipped++
				continue
			}

			// Some filesystems (NFS, some XFS configurations) report DT_UNKNOWN,
			// and os.ReadDir then hands back Type() == 0 for everything. Stat on
			// demand rather than walking a directory as if it were a file.
			mode := de.Type()
			if mode == 0 {
				if info, err := root.Stat(child); err == nil {
					mode = info.Mode().Type()
				}
			}

			if mode.IsDir() || (opt.FollowSymlinks && mode&fs.ModeSymlink != 0 && root.IsDir(child)) {
				subdirs = append(subdirs, walkItem{dir: child, depth: item.depth + 1})
				continue
			}
			if mode&fs.ModeSymlink != 0 && !opt.FollowSymlinks {
				// Symlinked files are reported; only directory traversal would
				// create a loop.
				if info, err := root.Stat(child); err != nil || info.IsDir() {
					st.Skipped++
					continue
				}
			}
			if !mode.IsRegular() && mode&fs.ModeSymlink == 0 {
				st.Skipped++
				continue
			}
			if opt.MaxFiles > 0 && st.Files >= opt.MaxFiles {
				st.Truncated = true
				return st, nil
			}
			st.Files++
			fn(child, de)
		}
		for i := len(subdirs) - 1; i >= 0; i-- {
			stack = append(stack, subdirs[i])
		}
	}
	return st, nil
}
