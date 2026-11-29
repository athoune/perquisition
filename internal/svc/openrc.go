package svc

import (
	"path"

	"github.com/athoune/perquisition/internal/engine"
)

// RunlevelsDir is where OpenRC keeps the should-run set (SPECS.md §6.2). It is
// also the strongest OpenRC artifact a root can carry, which is why init
// detection falls back to it and why §6.18 lists it for a container interior.
const RunlevelsDir = "/etc/runlevels"

// Runlevel is one directory under /etc/runlevels. Entries are symlinks to
// /etc/init.d/*, except that a symlink resolving to a directory is a stacked
// runlevel (default/boot -> ../boot), not a service.
//
// The JSON tags are the openrc collector's published shape (§6.2) and are kept
// here with the scan that produces them, the way internal/pkgdb carries the
// packages payload: the collector embeds the shared struct instead of copying
// it, so the two can never drift.
type Runlevel struct {
	Name     string   `json:"name"`
	Services []string `json:"services"`
	Stacked  []string `json:"stacked"`
}

// RunlevelScan is the should-run set read from RunlevelsDir.
type RunlevelScan struct {
	Levels []Runlevel
	// Enabled maps a service name to the runlevels it is enabled in. Keys are
	// only ever ranged over after sorting; values are appended in runlevel
	// order, which ReadDir already sorted.
	Enabled    map[string][]string
	Truncated  bool
	Unreadable int
}

// ScanRunlevels reads the two levels deep of RunlevelsDir. The error is about
// RunlevelsDir itself; an unreadable runlevel inside is counted, not fatal
// (SPECS.md §1.3: one permission error must not abort an audit).
//
// Includes dangling symlinks in the service list: an enabled service whose
// script was deleted is a service (a broken one), and hiding it would hide the
// breakage.
func ScanRunlevels(ctx *engine.Context) (RunlevelScan, error) {
	scan := RunlevelScan{Levels: []Runlevel{}, Enabled: map[string][]string{}}
	entries, err := ctx.Root.ReadDir(RunlevelsDir)
	if err != nil {
		return scan, err
	}
	if len(entries) > MaxDirEntries {
		entries = entries[:MaxDirEntries]
		scan.Truncated = true
	}
	for _, e := range entries {
		levelPath := path.Join(RunlevelsDir, e.Name())
		if !ctx.Root.IsDir(levelPath) {
			continue // a stray file in /etc/runlevels is not a runlevel
		}
		level := Runlevel{Name: e.Name(), Services: []string{}, Stacked: []string{}}
		svcEntries, err := ctx.Root.ReadDir(levelPath)
		if err != nil {
			scan.Unreadable++
			continue
		}
		if len(svcEntries) > MaxDirEntries {
			svcEntries = svcEntries[:MaxDirEntries]
			scan.Truncated = true
		}
		for _, se := range svcEntries {
			child := path.Join(levelPath, se.Name())
			if ctx.Root.IsDir(child) {
				level.Stacked = append(level.Stacked, se.Name())
				continue
			}
			level.Services = append(level.Services, se.Name())
			scan.Enabled[se.Name()] = append(scan.Enabled[se.Name()], e.Name())
		}
		scan.Levels = append(scan.Levels, level)
	}
	return scan, nil
}
