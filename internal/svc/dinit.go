package svc

import (
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// Dinit scans the dinit ladder of SPECS.md §6.19: every entry a configured
// dinit directory declares, with the `boot` service directory beside it
// answering §6.19's question for this kind — is the service enabled in boot?
//
// The enable mechanism is dinit's own: a symlink under <dir>/boot points at
// the service it starts, so a link whose name or target matches is what makes
// `expected` true ("enabled in boot"), and its absence is what makes it false
// ("not enabled in boot") — the evidence token §6.19 asks for. When the boot
// directory itself refuses us, `expected` cannot be established for any
// service: none is published, because `expected` is a bool and has no "I
// could not look" spelling (§1.3).
func Dinit(ctx *engine.Context) Scan {
	l := newLadder(ctx, KindDinit)
	if l.disabled {
		return l.finish()
	}
	dirs := ctx.Config.Supervisors.Dinit.Dirs
	in := newInstance(KindDinit, defaultInstance)
	present := false
	uninspected := 0

	for _, dir := range dirs {
		entries, outcome, _ := l.list(dir)
		if outcome == OutcomeAbsent {
			continue
		}
		present = true
		in.addPath(dir, outcome)
		if outcome != OutcomeRead {
			continue
		}

		// The boot directory answers once per configured directory: its own
		// source row records the consultation, whatever it answers.
		enabled, bootOK := bootLinks(l, path.Join(dir, "boot"))
		if !bootOK {
			// `expected` is unknowable here; publish the consultation, not a
			// guess. The note names what is missing from the declaration.
			l.scan.addNote("the boot directory of %s refused this audit: no dinit service was declared without its enabled-in-boot answer (kind %s)",
				relPath(dir), KindDinit)
		}

		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") || e.Name() == "boot" {
				continue // `boot` holds the enable links, not a service
			}
			// The program budget is applied after sorting, in cutPrograms,
			// which names its own cut (AGENTS.md rule 8).
			exists, answered, _ := probe(l, path.Join(dir, e.Name()))
			if !answered {
				uninspected++
				continue
			}
			if !exists {
				continue // a dangling entry cannot be declared
			}
			if !bootOK {
				uninspected++ // no expected without the boot answer
				continue
			}
			expected := enabled[e.Name()]
			// A boot link may be named after its service or point at it; the
			// target's basename was recorded too (bootLinks).
			evidence := "not enabled in boot"
			if expected {
				evidence = "enabled in boot"
			}
			in.add([]Program{{
				Name:     e.Name(),
				Expected: expected,
				Evidence: evidence,
			}})
		}
	}

	if !present {
		return l.finish()
	}
	if uninspected > 0 {
		l.scan.addNote("%d dinit entr(y/ies) could not be judged and are missing from the declaration", uninspected)
	}
	l.scan.Instances = append(l.scan.Instances, in.row(l))
	return l.finish()
}

// bootLinks reads the boot service directory into the set of service names it
// enables, following each link's target basename as well as its own name. The
// boolean reports whether the answer is usable: an absent directory is a
// usable answer (nothing is enabled that way), a refusal is not.
func bootLinks(l *ladder, bootDir string) (map[string]bool, bool) {
	entries, outcome, _ := l.list(bootDir)
	switch outcome {
	case OutcomeAbsent:
		return map[string]bool{}, true // the mechanism is not configured
	case OutcomeRead:
	default:
		return nil, false // denied or failed: `expected` cannot be established
	}
	enabled := map[string]bool{}
	for _, e := range entries {
		enabled[e.Name()] = true
		if target, err := l.ctx.Root.Readlink(path.Join(bootDir, e.Name())); err == nil {
			enabled[path.Base(target)] = true
		}
	}
	return enabled, true
}
