// Host keys: stat the private files, read the .pub only (SPECS.md §6.25).
//
// `ssh_host_*_key` is never opened — the private material stays on the host —
// and `ssh_host_*_key.pub` is read for its one line, which yields the type and
// the SHA-256 fingerprint. `sshd(8)` states that the daemon does not start when
// a private host key is group- or world-accessible, so `permissions_ok` is
// published; ownership is published as `owned_by_root` and not judged, because
// the man page says such files "should" be root-owned, not that the daemon
// refuses otherwise.
package ssh

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
)

const (
	hostKeyPrefix = "ssh_host_"
	hostKeySuffix = "_key"
)

// collectHostKeys walks /etc/ssh for the conventional host key names and adds
// the files HostKey directives named outside it. `declared` are the absolute
// paths the configuration names, in read order; when it is non-empty sshd
// loads exactly those, and a conventional key no directive names is dead
// weight the operator should see.
func (s *scan) collectHostKeys(declared []string, declaredAny bool) ([]hostKey, bool) {
	var keys []hostKey
	seen := map[string]bool{}

	add := func(abs, namedBy string) {
		if seen[abs] {
			return
		}
		seen[abs] = true
		keys = append(keys, s.hostKeyRow(abs, namedBy))
	}

	// The directive-named keys come first, so a key that is both named and
	// conventional keeps `named_by: "directive"` — the way §6.22 lets the
	// enabled row win over the disabled one.
	for _, abs := range declared {
		add(abs, "directive")
	}

	listed := false
	if entries, err := s.root.ReadDir(hostKeyDir); err == nil {
		s.sources = append(s.sources, sourceRow{
			Source:  "openssh",
			Path:    relPath(hostKeyDir),
			Outcome: outcomeRead,
			Detail:  "host key listing",
		})
		for _, e := range entries {
			name := e.Name()
			if !strings.HasPrefix(name, hostKeyPrefix) || !strings.HasSuffix(name, hostKeySuffix) {
				continue
			}
			// `ssh_host_ed25519_key.pub` ends in ".pub", not "_key"; the
			// suffix above already excludes it.
			listed = true
			if len(keys) >= maxKeyFiles {
				s.budgetNote(fmt.Sprintf("host key budget of %d exhausted; the rest of %s is not published",
					maxKeyFiles, relPath(hostKeyDir)))
				break
			}
			abs := hostKeyDir + "/" + name
			namedBy := "default_path"
			if declaredAny && !seen[abs] {
				// HostKey directives exist and do not name it: sshd loads
				// only what they say, and this file is not in the set.
				namedBy = "not_loaded"
			}
			add(abs, namedBy)
		}
	} else {
		s.sources = append(s.sources, sourceRow{
			Source:  "openssh",
			Path:    relPath(hostKeyDir),
			Outcome: outcomeAbsent,
			Detail:  "host key directory not present",
		})
	}

	// A HostKey directive that names a file nothing satisfies is a
	// configuration sshd would refuse to load; the row says what is on disk
	// and the consumer draws the conclusion.
	for _, abs := range declared {
		if s.root.Exists(abs) {
			continue
		}
		s.sources = append(s.sources, sourceRow{
			Source:  "openssh",
			Path:    relPath(abs),
			Outcome: outcomeAbsent,
			Detail:  "named by a HostKey directive and not present",
		})
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].Path < keys[j].Path })
	return keys, listed || len(keys) > 0
}

// hostKeyRow describes one key file: mode and ownership from a stat of the
// private file, type and fingerprint from the .pub beside it.
func (s *scan) hostKeyRow(abs, namedBy string) hostKey {
	row := hostKey{
		Path:    relPath(abs),
		Type:    hostKeyType(abs),
		NamedBy: namedBy,
		Public:  s.root.Exists(abs + ".pub"),
	}

	info, err := s.root.Stat(abs)
	if err != nil {
		// The row stays — the file was named, and an undescribable key is a
		// finding, not a reason to drop it — with the source row carrying
		// the refusal.
		s.sources = append(s.sources, sourceRow{
			Source:  "openssh",
			Path:    relPath(abs),
			Outcome: outcomeFailed,
			Detail:  firstReason(err),
		})
		return row
	}
	row.Mode = fmt.Sprintf("%04o", info.Mode().Perm())
	// sshd(8): the daemon does not start when a private host key is group- or
	// world-accessible.
	row.PermissionsOK = info.Mode().Perm()&0o077 == 0
	if uid, ok := fileUID(info); ok {
		root := uid == 0
		row.OwnedByRoot = &root
	}

	if row.Public {
		if fp, ok := s.pubFingerprint(abs + ".pub"); ok {
			row.Fingerprint = &fp
		}
	}
	return row
}

// pubFingerprint reads the .pub's first non-empty line and returns the
// SHA-256 fingerprint the way `ssh-keygen -lf` prints it, so an operator
// compares it with the host's own output without a second tool.
func (s *scan) pubFingerprint(abs string) (string, bool) {
	text, truncated, err := s.root.ReadFileLimited(abs, maxKeyFileBytes)
	if err != nil {
		s.sources = append(s.sources, sourceRow{
			Source:  "openssh",
			Path:    relPath(abs),
			Outcome: outcomeFailed,
			Detail:  firstReason(err),
		})
		return "", false
	}
	if truncated {
		s.budgetNote(fmt.Sprintf("%s exceeds the %d-byte read cap; not parsed", relPath(abs), maxKeyFileBytes))
		s.sources = append(s.sources, sourceRow{
			Source:  "openssh",
			Path:    relPath(abs),
			Outcome: outcomeFailed,
			Detail:  "exceeds the read cap; not parsed",
		})
		return "", false
	}

	s.sources = append(s.sources, sourceRow{
		Source:  "openssh",
		Path:    relPath(abs),
		Outcome: outcomeRead,
	})
	for _, line := range splitLines(string(text)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
	}
	// A .pub with no key line in it: read, and not understood.
	s.sources = append(s.sources, sourceRow{
		Source:  "openssh",
		Path:    relPath(abs),
		Outcome: outcomeUnparsable,
		Detail:  "no public key line found",
	})
	return "", false
}

// hostKeyType reads the type from the file name and is not a closed list:
// `ssh_host_mldsa44_ed25519_key` is already in sshd(8), and a name this build
// has never heard of is published verbatim rather than dropped.
func hostKeyType(abs string) string {
	base := abs
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	return strings.TrimSuffix(strings.TrimPrefix(base, hostKeyPrefix), hostKeySuffix)
}

// budgetNote records a cap that cut a read; every message is published, the
// first one carrying the status code.
func (s *scan) budgetNote(msg string) {
	for _, m := range s.budgetMsgs {
		if m == msg {
			return
		}
	}
	s.budgetMsgs = append(s.budgetMsgs, msg)
}
