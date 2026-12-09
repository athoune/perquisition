// Package fsx gives collectors one read-only view of a filesystem tree.
//
// Every collector reads through a [Root], never through an absolute OS path.
// That indirection is what makes `--root` (offline audit of a mounted image or
// a container MergedDir) and fixture-driven unit tests possible with a single
// code path, and it is the reason a malicious symlink cannot walk the collector
// out of the audited tree.
//
// # Why not just os.Root
//
// os.Root refuses to escape the tree, which is exactly what we want, but it
// also refuses *absolute symlinks* — and those are everywhere in a real
// distribution: /etc/os-release → /usr/lib/os-release, /var/run → /run,
// /bin → usr/bin on merged-usr systems. With a bare os.Root, half of the
// config-level collectors fail on Debian.
//
// So this package resolves symlinks itself, one component at a time, and
// re-anchors absolute targets at the root: chroot semantics, which is what an
// auditor expects from `--root`. os.Root stays the enforcement layer — every
// call it serves is given an already-resolved, symlink-free relative path.
//
// The resolver never follows ".." above the root and caps symlink hops, so a
// loop is an error, not a hang. Nothing in this package writes.
package fsx

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// MaxSymlinkHops bounds symlink resolution. A longer chain is a loop or an
// attack, not a distribution layout.
const MaxSymlinkHops = 40

// ErrSymlinkLoop is returned when resolution exceeds [MaxSymlinkHops].
var ErrSymlinkLoop = errors.New("too many levels of symbolic links")

// Root is a read-only view of a directory tree addressed by absolute paths.
type Root struct {
	dir  string
	r    *os.Root
	live bool
}

// Open opens dir as a root. Open("/") is the live host. The path is kept for
// diagnostics only, and Live reports whether the live host is being audited.
func Open(dir string) (*Root, error) {
	if dir == "" {
		return nil, errors.New("fsx: empty root directory")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("fsx: resolve %q: %w", dir, err)
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("fsx: open root %q: %w", abs, err)
	}
	return &Root{dir: abs, r: r, live: abs == string(filepath.Separator)}, nil
}

// Close releases the root handle.
func (r *Root) Close() error { return r.r.Close() }

// Dir is the directory this root was opened on.
func (r *Root) Dir() string { return r.dir }

// Live reports whether the root is the live host rather than an offline tree.
func (r *Root) Live() bool { return r.live }

// resolve maps an absolute, slash-separated collector path onto a relative,
// symlink-free path usable with os.Root. followFinal controls whether a symlink
// in the last component is followed (ReadFile) or reported (Lstat, Readlink).
func (r *Root) resolve(name string, followFinal bool) (string, error) {
	if !path.IsAbs(name) {
		return "", fmt.Errorf("fsx: %q: collector paths must be absolute", name)
	}
	var out []string
	rest := splitPath(path.Clean(name))
	hops := 0

	for len(rest) > 0 {
		comp := rest[0]
		rest = rest[1:]

		switch comp {
		case "", ".":
			continue
		case "..":
			// path.Clean already collapsed these; this is belt and braces so a
			// crafted symlink target cannot walk above the root.
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}

		cand := path.Join(strings.Join(out, "/"), comp)
		info, err := r.r.Lstat(cand)
		if err != nil {
			return "", &fs.PathError{Op: "lstat", Path: name, Err: unwrapPathError(err)}
		}
		if info.Mode()&fs.ModeSymlink == 0 || (len(rest) == 0 && !followFinal) {
			out = append(out, comp)
			continue
		}

		hops++
		if hops > MaxSymlinkHops {
			return "", &fs.PathError{Op: "open", Path: name, Err: ErrSymlinkLoop}
		}
		target, err := r.r.Readlink(cand)
		if err != nil {
			return "", &fs.PathError{Op: "readlink", Path: name, Err: unwrapPathError(err)}
		}
		if path.IsAbs(target) {
			// chroot semantics: an absolute target is re-anchored at the root.
			out = out[:0]
		}
		rest = append(splitPath(path.Clean(target)), rest...)
	}

	if len(out) == 0 {
		return ".", nil
	}
	return strings.Join(out, "/"), nil
}

// Open opens a file, following symlinks inside the root.
func (r *Root) Open(name string) (fs.File, error) {
	rel, err := r.resolve(name, true)
	if err != nil {
		return nil, err
	}
	f, err := r.r.Open(rel)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: unwrapPathError(err)}
	}
	return f, nil
}

// ReadFile reads a file, following symlinks inside the root.
func (r *Root) ReadFile(name string) ([]byte, error) {
	rel, err := r.resolve(name, true)
	if err != nil {
		return nil, err
	}
	b, err := r.r.ReadFile(rel)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: unwrapPathError(err)}
	}
	return b, nil
}

// ReadFileLimited reads at most max bytes and reports whether the file was
// longer than that. A collector reading an attacker-controlled file must always
// use this rather than ReadFile (SPECS.md §1.4).
func (r *Root) ReadFileLimited(name string, max int64) (data []byte, truncated bool, err error) {
	f, err := r.Open(name)
	if err != nil {
		return nil, false, err
	}
	// The handle is read-only: a Close error here cannot lose data, so it is
	// discarded rather than turned into a read failure. Same policy at every
	// Close in this package, and errcheck wants the discard named.
	defer func() { _ = f.Close() }()

	if max <= 0 {
		data, err = io.ReadAll(f)
		return data, false, err
	}
	data, err = io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}

// Stat follows symlinks inside the root.
func (r *Root) Stat(name string) (fs.FileInfo, error) {
	rel, err := r.resolve(name, true)
	if err != nil {
		return nil, err
	}
	info, err := r.r.Stat(rel)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: unwrapPathError(err)}
	}
	return info, nil
}

// Lstat does not follow a symlink in the last component.
func (r *Root) Lstat(name string) (fs.FileInfo, error) {
	rel, err := r.resolve(name, false)
	if err != nil {
		return nil, err
	}
	info, err := r.r.Lstat(rel)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: unwrapPathError(err)}
	}
	return info, nil
}

// Readlink returns the target of a symlink, unresolved.
func (r *Root) Readlink(name string) (string, error) {
	rel, err := r.resolve(name, false)
	if err != nil {
		return "", err
	}
	target, err := r.r.Readlink(rel)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: unwrapPathError(err)}
	}
	return target, nil
}

// ReadDir lists a directory, sorted by name so output is deterministic
// (SPECS.md §1.6).
func (r *Root) ReadDir(name string) ([]fs.DirEntry, error) {
	rel, err := r.resolve(name, true)
	if err != nil {
		return nil, err
	}
	f, err := r.r.Open(rel)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: unwrapPathError(err)}
	}
	defer func() { _ = f.Close() }()

	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: unwrapPathError(err)}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

// Exists reports whether name resolves to something.
func (r *Root) Exists(name string) bool {
	_, err := r.Stat(name)
	return err == nil
}

// IsDir reports whether name resolves to a directory.
func (r *Root) IsDir(name string) bool {
	info, err := r.Stat(name)
	return err == nil && info.IsDir()
}

// Canonical returns the in-root path of name with every symlink resolved — the
// same resolution ReadFile performs, so it names the file that will actually be
// read rather than the path it is reached by. Two spellings of one file
// (/etc/nginx/sites-enabled/app and its target in sites-available) get the same
// answer, which is what makes a declaration countable once (SPECS.md §6.22).
//
// It stays inside the tree for the same reason resolve does: an absolute
// symlink target is re-anchored at the root, and a loop is an error rather than
// a best guess. The answer is a collector path ("/etc/…"), never a host path:
// a caller that only needs identity cannot learn where the tree is mounted.
func (r *Root) Canonical(name string) (string, error) {
	rel, err := r.resolve(name, true)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "/", nil
	}
	return "/" + rel, nil
}

// OSPath returns the host path of an audited path, for the one kind of reader
// that cannot go through the root at all: a third-party parser that takes a
// path and opens the file itself (go-rpmdb does, and builds a sqlite DSN by
// concatenation). Everything in this package stays inside the tree; this method
// is how that guarantee is handed to a caller that will not.
//
// The returned path comes from the same resolver [Root.Stat] uses, so it is
// already symlink-free inside the root and has chroot semantics: an absolute
// symlink in a mounted image points at its in-root target, never at the
// operator's disk. The caller still owes two things, and they are its business,
// not this package's:
//
//   - refuse characters that change how *its* parser opens the file (a '?' or
//     '#' in a sqlite DSN silently changes a read-only open into something
//     else);
//   - accept the TOCTOU window: a path is not a descriptor, so a component
//     replaced by a symlink between this call and the open is not caught here.
//     What is caught is every symlink that was already there, which is the
//     case that matters for an audit.
//
// A path that does not resolve is an error, not a best guess: a caller that
// opened the wrong file read-only would report facts about the wrong host.
func (r *Root) OSPath(name string) (string, error) {
	rel, err := r.resolve(name, true)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return r.dir, nil
	}
	return filepath.Join(r.dir, filepath.FromSlash(rel)), nil
}

// splitPath turns a cleaned absolute path into components.
func splitPath(p string) []string {
	p = strings.TrimPrefix(p, "/")
	if p == "" || p == "." {
		return nil
	}
	return strings.Split(p, "/")
}

// unwrapPathError strips the *fs.PathError os.Root adds so callers see one
// error layer, not two nested PathErrors with the relative path inside.
func unwrapPathError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
