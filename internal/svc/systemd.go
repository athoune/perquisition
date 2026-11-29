package svc

import (
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// UnitDirs returns the configured systemd unit directories
// (keywords.yaml systemd.unit_dirs), in configuration order: a message that
// names them keeps the auditor's own order, and the scan below sorts its own
// copy so results do not depend on it (SPECS.md §1.6).
func UnitDirs(ctx *engine.Context) []string {
	if ctx.Config == nil {
		return nil
	}
	return append([]string{}, ctx.Config.Systemd.UnitDirs...)
}

// Stats is what the unit-file fallback cost (§6.1 source 6). The tags are the
// systemd collector's published `unit_file_scan` shape; see Runlevel for why
// they live here.
type Stats struct {
	// Dirs are the configured unit directories that answered, sorted.
	Dirs []string `json:"dirs"`
	// Files counts service unit files seen in those directories.
	Files      int  `json:"files"`
	Unreadable int  `json:"unreadable"`
	Truncated  bool `json:"truncated"`
}

// UnitFileScan is what the file fallback found.
type UnitFileScan struct {
	Installed []string        // every service unit file seen, sorted
	Enabled   map[string]bool // name → found in a *.wants/ directory
	Stats     Stats
}

// ScanUnitFiles enumerates the configured unit directories: a service file at
// the top level is installed, a symlink inside a *.wants/ directory is enabled
// (§6.1.6). For a container's interior (§6.18) the same scan runs against that
// container's root, where the same configured directory names apply.
//
// File contents are deliberately not read. §6.1.6 promises installed and
// enabled state only, both are directory facts, and reading every unit file in
// a tree we do not control is a budget we would have to invent a number for.
func ScanUnitFiles(ctx *engine.Context) UnitFileScan {
	s := UnitFileScan{Installed: []string{}, Enabled: map[string]bool{}}
	seen := map[string]bool{}
	dirs := UnitDirs(ctx)
	sort.Strings(dirs)

	for _, dir := range dirs {
		if !ctx.Root.Exists(dir) {
			continue // /lib vs /usr/lib: exactly one of them is usually there
		}
		entries, err := ctx.Root.ReadDir(dir)
		if err != nil {
			// An absent directory is normal; a directory that exists and
			// refuses us is a gap we must count (SPECS.md §1.3).
			s.Stats.Unreadable++
			continue
		}
		if len(entries) > MaxDirEntries {
			entries = entries[:MaxDirEntries]
			s.Stats.Truncated = true
		}
		s.Stats.Dirs = append(s.Stats.Dirs, dir)

		for _, e := range entries {
			child := path.Join(dir, e.Name())
			switch {
			case strings.HasSuffix(e.Name(), ".wants") && ctx.Root.IsDir(child):
				s.scanWants(ctx, child)
			case strings.HasSuffix(e.Name(), ".service"):
				s.Stats.Files++
				if !seen[e.Name()] {
					seen[e.Name()] = true
					s.Installed = append(s.Installed, e.Name())
				}
			}
		}
	}
	sort.Strings(s.Installed)
	return s
}

// scanWants reads one *.wants/ directory: every service entry in it is a unit
// systemd starts when that target is active. Dangling symlinks count — an
// enabled unit whose file was deleted is a broken service, not an absent one,
// and hiding it would hide the breakage.
func (s *UnitFileScan) scanWants(ctx *engine.Context, dir string) {
	entries, err := ctx.Root.ReadDir(dir)
	if err != nil {
		s.Stats.Unreadable++
		return
	}
	if len(entries) > MaxDirEntries {
		entries = entries[:MaxDirEntries]
		s.Stats.Truncated = true
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".service") {
			s.Enabled[e.Name()] = true
		}
	}
}
