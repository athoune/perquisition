// The shape of the agent's state, as Stats and one bounded count. The raft log
// and the client's state are databases §6.22 refused by name, and the audit
// stores nothing it cannot re-derive, so none of them is parsed.
package nomad

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// inspectDataDir publishes the shape of the configured data directory. The three
// paths below it are the daemon's documented defaults, each of which the files
// can override.
func (s *scan) inspectDataDir(base string, d *declared) *dataDir {
	base = strings.TrimSuffix(base, "/")
	dd := &dataDir{Path: base}

	info, err := s.root.Stat(base)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.denied = append(s.denied, base)
		}
		return dd
	}
	dd.Present = true
	if !info.IsDir() {
		// A data_dir that is a file is a configuration the daemon refuses; the
		// path is published and nothing below it is inspected.
		return dd
	}

	serverDir := subdir(base, "server", d.Server.DataDir)
	dd.Server = s.inspectServerDir(serverDir)
	dd.Client = s.statPath(subdir(base, "client", d.Client.StateDir))
	dd.Alloc = s.inspectAllocDir(subdir(base, "alloc", d.Client.AllocDir))
	// The keyring lives under the *server* directory, not under data_dir: the
	// daemon resolves its data directory first and joins "keystore" to it
	// (nomad/server.go). Observed on 2.1.1 — /opt/nomad/data/keystore is absent
	// while /opt/nomad/data/server/keystore holds the keyring.
	dd.Keystore = s.statPath(serverDir + "/keystore")
	return dd
}

// subdir resolves a documented default under the data directory, unless the file
// declared an absolute override.
func subdir(base, name string, declared *string) string {
	if declared != nil && strings.HasPrefix(*declared, "/") {
		return strings.TrimSuffix(*declared, "/")
	}
	return base + "/" + name
}

// inspectServerDir Stats the replicated log and the gossip identity. A server on
// the experimental WAL backend publishes the directory without the BoltDB file;
// which backend it is, the declaration already said.
func (s *scan) inspectServerDir(path string) serverState {
	st := serverState{Path: path}
	if info, err := s.root.Stat(path); err == nil {
		st.Present = info.IsDir()
	} else if errors.Is(err, fs.ErrPermission) {
		s.denied = append(s.denied, path)
		return st
	} else {
		return st
	}
	st.RaftDirPresent = s.root.IsDir(path + "/raft")
	st.SerfDirPresent = s.root.IsDir(path + "/serf")
	if fi, err := s.root.Stat(path + "/raft/raft.db"); err == nil {
		st.RaftDBPresent = true
		size := fi.Size()
		st.RaftDBBytes = &size
	} else if errors.Is(err, fs.ErrPermission) {
		s.denied = append(s.denied, path+"/raft/raft.db")
	}
	return st
}

// statPath is a directory the collector only Stats.
func (s *scan) statPath(path string) pathState {
	ps := pathState{Path: path}
	if _, err := s.root.Stat(path); err == nil {
		ps.Present = true
	} else if errors.Is(err, fs.ErrPermission) {
		s.denied = append(s.denied, path)
	}
	return ps
}

// inspectAllocDir counts the client's allocations, bounded: a listing of ids is
// an inventory the cluster owns, and a count is the fact that this client has run
// work. `present` comes from a Stat, so a directory that exists but refuses its
// listing is `present: true, entries: null` — a `present: false` there would
// blame the host for a limit of ours (rule 8).
func (s *scan) inspectAllocDir(path string) allocState {
	a := allocState{Path: path}
	if _, err := s.root.Stat(path); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.denied = append(s.denied, path)
		}
		return a
	}
	a.Present = true

	entries, err := s.root.ReadDir(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.denied = append(s.denied, path)
		}
		return a
	}
	max := s.cfg.Budget.MaxDirEntries
	if len(entries) > max {
		n := max
		a.Entries = &n
		a.Truncated = true
		s.budget = append(s.budget, fmt.Sprintf(
			"%s holds more than %d entries; the count is capped", path, max))
		return a
	}
	n := len(entries)
	a.Entries = &n
	return a
}
