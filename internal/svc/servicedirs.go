package svc

import (
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
)

// S6 scans the s6 and s6-overlay ladder of SPECS.md §6.19. A declared service
// is a directory holding a `run` script (a v2 longrun, or an s6-rc `longrun`)
// or an s6-rc `type: oneshot`, which is published with `oneshot: true` because
// it runs at boot and exits; the `down` file beside a longrun is what makes
// the difference between "present" and "present, don't start it", which is
// §6.19's `expected` for this kind.
func S6(ctx *engine.Context) Scan {
	return serviceDirs(ctx, KindS6, func(cfg *config.Supervisors) []string { return cfg.S6.Dirs })
}

// Runit scans the runit ladder of §6.19: the same service-directory shape as
// s6, a different manager. Both read /etc/service when a host configures it
// there, and both rows legitimately declare the same names — the two `down`
// meanings are not the same fact (§6.19's table keeps them apart).
func Runit(ctx *engine.Context) Scan {
	return serviceDirs(ctx, KindRunit, func(cfg *config.Supervisors) []string { return cfg.Runit.Dirs })
}

// serviceDirs runs one service-directory ladder: every configured directory,
// every child that is a directory declaring itself — a `run` script, or an
// s6-rc `type: oneshot` — sorted and cut by the shared program budget.
//
// The `run` and `down` probes are answered by stat inside the directory that
// sources[] already records — one source row per service would drown the path
// list §6.19 promises. An entry whose stat refuses us is counted in a note
// instead of being published as undeclared (AGENTS.md rule 8), and a service
// whose `down` marker could not be read is not published at all: `expected` is
// exactly what that marker decides (§1.3, same rule as an unreadable
// autostart).
func serviceDirs(ctx *engine.Context, kind string, dirsOf func(*config.Supervisors) []string) Scan {
	l := newLadder(ctx, kind)
	if l.disabled {
		return l.finish()
	}
	dirs := dirsOf(&ctx.Config.Supervisors)
	in := newInstance(kind, defaultInstance)
	present := false
	uninspected := 0
	shaped := 0

	for _, dir := range dirs {
		entries, outcome, _ := l.list(dir)
		if outcome == OutcomeAbsent {
			continue
		}
		// Present: the directory is there. Denied counts as present — a
		// directory someone refused us is still a configured one, and §6.19's
		// non-root section expects the kind to stay visible with the refusal
		// in `outcome`.
		present = true
		in.addPath(dir, outcome)
		if outcome != OutcomeRead {
			continue
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			// No early stop here: cutPrograms applies the budget *after*
			// sorting, and names the cut — a silent break would be a lower
			// bound nobody reported (AGENTS.md rule 8). The entry list
			// itself is bounded by MaxDirEntries.
			child := path.Join(dir, e.Name())
			exists, answered, _ := probe(l, child)
			if !answered {
				uninspected++
				continue
			}
			if !exists {
				continue // a stray file in a service directory is not a service
			}
			// `type` is s6-rc's own signature and no other manager in this
			// ladder writes one. It outranks `run`: s6-overlay v3 images that
			// keep a v2 layout carry `run` on their oneshots too (every
			// linuxserver.io baseimage), so the script alone no longer says
			// "longrun".
			serviceType, typeExists, typeAnswered := readServiceType(l, child)
			if !typeAnswered {
				uninspected++
				continue
			}
			if typeExists && serviceType == "oneshot" {
				// A declaration that runs at boot and exits. Published — it is
				// a real service — with `oneshot: true`, so a consumer joining
				// declarations to the process table does not read its absence
				// there as a missing service.
				in.add([]Program{{
					Name:     e.Name(),
					Expected: true,
					Evidence: "type=oneshot",
					Oneshot:  true,
				}})
				continue
			}
			if typeExists && serviceType != "longrun" {
				// A bundle groups services instead of being one (`contents.d/`),
				// and a `type` this version does not know is a shape it cannot
				// read: both are counted and named, never silently dropped.
				shaped++
				continue
			}
			runExists, runAnswered, _ := probe(l, path.Join(child, "run"))
			if !runAnswered {
				uninspected++
				continue
			}
			if !runExists {
				if typeExists {
					shaped++ // `type: longrun` with no script: unreadable, not empty
				}
				continue // no type and no script: a stray directory, not a shape
			}
			downExists, downAnswered, _ := probe(l, path.Join(child, "down"))
			if !downAnswered {
				uninspected++
				continue
			}
			expected, evidence := true, "no down file"
			if downExists {
				expected, evidence = false, "down file present"
			}
			in.add([]Program{{
				Name:     e.Name(),
				Expected: expected,
				Evidence: evidence,
			}})
		}
	}

	if !present {
		return l.finish() // no row: sources[] carries every absence
	}
	if uninspected > 0 {
		l.scan.addNote("%d service director(y/ies) of kind %s could not be inspected and are missing from the declaration",
			uninspected, kind)
	}
	if shaped > 0 {
		l.scan.Incomplete = true
		l.scan.addNote("%d service director(y/ies) of kind %s are not a service this version publishes (a bundle's `contents.d/`, an unknown `type`, or a `longrun` with no `run` script): counted, never dropped (SPECS.md §6.19)",
			shaped, kind)
	}
	l.scan.Instances = append(l.scan.Instances, in.row(l))
	return l.finish()
}

// readServiceType reads s6-rc's `type` file: one word, and no `sources[]` row
// — a row per service would drown the path list §6.19 promises. answered is
// false when the file exists and refuses us, which is not an absence.
func readServiceType(l *ladder, dir string) (name string, exists, answered bool) {
	b, truncated, err := l.ctx.Root.ReadFileLimited(path.Join(dir, "type"), 32)
	switch {
	case err != nil:
		if OutcomeOf(err) == OutcomeAbsent {
			return "", false, true
		}
		return "", false, false
	case truncated:
		return "", true, true // not a word s6-rc writes: an unknown type, not an error
	}
	return strings.TrimSpace(string(b)), true, true
}

// probe answers one existence question inside an already-consulted directory.
// answered is false when the filesystem refused us: exists is then unknown and
// must never be read as "no" (AGENTS.md rule 8).
func probe(l *ladder, p string) (exists, answered bool, outcome Outcome) {
	if _, err := l.ctx.Root.Stat(p); err == nil {
		return true, true, OutcomeRead
	} else if o := OutcomeOf(err); o == OutcomeAbsent {
		return false, true, OutcomeAbsent
	} else {
		return false, false, o
	}
}
