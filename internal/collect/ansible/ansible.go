// Package ansible reports whether the audited host is managed by Ansible,
// from filesystem evidence (SPECS.md §6.12).
//
// It is a multi-signal heuristic with a confidence score, because absence of
// the marker is not proof of absence: a host can be fully managed by Ansible
// and carry no marker anywhere under /etc. The verdict is therefore never a
// boolean — it is a confidence (high|medium|low|none) derived from the signals
// found *and* from how complete the scan was: "looked everywhere, found
// nothing" (none) and "could not look everywhere" (low) are different facts.
//
// The scan is bounded (SPECS.md §1.4): only the configured roots (just /etc)
// are walked, with the depth, file-count, size and match budgets of
// keywords.yaml. /root and /home are checked by direct stat, never walked —
// walking /home on a legacy host is a full-disk scan wearing a hat.
package ansible

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "ansible",
		Summary: "Ansible management markers with a confidence score",
		// The /etc scan runs unprivileged on standard permissions; only the
		// root-owned trees degrade, and they degrade to `partial` with a
		// machine-readable code (SPECS.md §7, "no*").
		RuntimeOnly: false,
		Privileged:  false,
		Priority:    60,
	}
}

// Signal types. They are a small vocabulary Phase 2 branches on, so they do
// not change once shipped (SPECS.md §3).
const (
	signalETC    = "etc_layout"  // /etc/ansible, its ansible.cfg, its hosts
	signalFacts  = "facts"       // /etc/ansible/facts.d/*.fact
	signalMarker = "marker"      // a managed-file marker inside a text file
	signalUser   = "user_dir"    // ~/.ansible trees (/root, /home/*)
	signalConfig = "config_file" // ansible.cfg outside the /etc/ansible layout
	signalRetry  = "retry_file"  // *.retry left by a playbook run
)

// Signal weights, as defined by the table of SPECS.md §6.12. They feed the
// confidence score; nothing else uses them.
const (
	weightHigh   = "high"
	weightMedium = "medium"
)

// Confidence levels of the verdict (SPECS.md §6.12).
const (
	confidenceHigh   = "high"
	confidenceMedium = "medium"
	confidenceLow    = "low"
	confidenceNone   = "none"
)

// Budget fallbacks for a keywords.yaml that forgot to set them. The embedded
// file ships real values; these only keep the scan bounded if it ever does not
// (an unbounded scan is forbidden, §1.4).
const (
	defaultMaxFileSize = 1 << 20 // 1 MB, the limit of SPECS.md §6.12
	defaultMaxMatches  = 100     // "max 100 matches"
	maxReportedDenied  = 5       // unreadable paths quoted in a note
)

// signal is one finding. One path can carry several types (a high signal and
// a marker), never the same type twice.
type signal struct {
	Type     string `json:"type"`
	Path     string `json:"path"`
	Evidence string `json:"evidence"`
	Weight   string `json:"weight"`
}

// scanBudget is what the scan cost and whether it finished (SPECS.md §6.12,
// "scan_budget (files scanned, skipped)"). A truncated scan is an explicit
// partial: it is the difference between "no Ansible here" and "no Ansible we
// could see".
type scanBudget struct {
	FilesScanned   int  `json:"files_scanned"`   // contents actually searched
	FilesSkipped   int  `json:"files_skipped"`   // oversized, binary, unreadable or past the match cap
	EntriesPruned  int  `json:"entries_pruned"`  // walk-level: skip_dirs, max depth, symlinks
	DirsUnreadable int  `json:"dirs_unreadable"` // directories that could not be listed
	Matches        int  `json:"matches"`         // signals recorded, i.e. the match budget
	Truncated      bool `json:"truncated"`       // a budget stopped the scan
}

type data struct {
	Signals    []signal   `json:"signals"`
	Confidence string     `json:"confidence"`
	ScanBudget scanBudget `json:"scan_budget"`
}

type scanner struct {
	ctx *engine.Context
	out data

	markers    []string
	maxSize    int64
	maxMatches int

	seen    map[string]bool // "<type>\x00<path>" already recorded
	high    map[string]bool // paths already carrying a high signal
	denied  map[string]bool // paths the probe could not read
	missing []string        // configured scan roots absent from the tree
	capped  bool            // the match budget refuses further signals
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	etc := ctx.Config.Ansible
	s := &scanner{
		ctx:        ctx,
		out:        data{Signals: []signal{}, Confidence: confidenceNone},
		markers:    etc.Markers,
		maxSize:    etc.Scan.MaxFileSize,
		maxMatches: etc.Scan.MaxMatches,
		seen:       map[string]bool{},
		high:       map[string]bool{},
		denied:     map[string]bool{},
	}
	if s.maxSize <= 0 {
		s.maxSize = defaultMaxFileSize
	}
	if s.maxMatches <= 0 {
		s.maxMatches = defaultMaxMatches
	}

	// Direct checks first: they carry the high weights, and a high signal
	// suppresses the medium one the walk may later find at the same path, so
	// /etc/ansible/ansible.cfg is reported once — as the high signal it is.
	s.checkETCLayout()
	s.probeConfiguredDirs()
	s.scanETC(etc.Scan)

	return s.result()
}

// checkETCLayout records the /etc/ansible layout (SPECS.md §6.12, high).
func (s *scanner) checkETCLayout() {
	const dir = "/etc/ansible"
	if info, err := s.ctx.Root.Stat(dir); err == nil {
		if info.IsDir() {
			s.add(weightHigh, signalETC, dir, "ansible configuration directory")
		}
	} else {
		s.denyIfPermission(dir, err)
	}

	files := []struct{ path, evidence string }{
		{dir + "/ansible.cfg", "ansible configuration file"},
		{dir + "/hosts", "ansible inventory file"},
	}
	for _, f := range files {
		if _, err := s.ctx.Root.Stat(f.path); err == nil {
			s.add(weightHigh, signalETC, f.path, f.evidence)
		} else {
			s.denyIfPermission(f.path, err)
		}
	}

	// Persisted custom facts: a host that ran `ansible facts` with a local
	// output carries them here, marker or not. Bounded like every other
	// enumeration: a facts.d with a million entries must not be read whole.
	factsDir := dir + "/facts.d"
	entries, err := s.ctx.Root.ReadDir(factsDir)
	if err != nil {
		s.denyIfPermission(factsDir, err)
		return
	}
	maxFacts := s.ctx.Config.Ansible.Scan.MaxFiles
	examined := 0
	for _, de := range entries {
		if maxFacts > 0 && examined >= maxFacts {
			s.out.ScanBudget.Truncated = true
			break
		}
		examined++
		if strings.HasSuffix(de.Name(), ".fact") {
			s.add(weightHigh, signalFacts, path.Join(factsDir, de.Name()), "persisted custom fact")
		}
	}
}

// probeConfiguredDirs checks keywords.yaml ansible.dirs by direct stat, never
// by walking (SPECS.md §6.12): "/root/.ansible" itself, and "/home" one level
// deep for the per-user "/home/*/.ansible" trees. Nothing below that — not
// "/home/<user>/.ansible/cache" and not "/home" deeper, on purpose.
func (s *scanner) probeConfiguredDirs() {
	scan := s.ctx.Config.Ansible.Scan
	for _, dir := range s.ctx.Config.Ansible.Dirs {
		info, err := s.ctx.Root.Stat(dir)
		if err != nil {
			s.denyIfPermission(dir, err)
			continue
		}
		if !info.IsDir() {
			continue
		}
		if path.Base(dir) == ".ansible" {
			s.add(weightMedium, signalUser, dir, "ansible directory")
			continue
		}

		// A container entry such as /home: list it, stat each child's
		// .ansible, stop. One level, bounded by the file budget.
		entries, err := s.ctx.Root.ReadDir(dir)
		if err != nil {
			s.denyIfPermission(dir, err)
			continue
		}
		examined := 0
		for _, de := range entries {
			if scan.MaxFiles > 0 && examined >= scan.MaxFiles {
				s.out.ScanBudget.Truncated = true
				break
			}
			examined++
			child := path.Join(dir, de.Name(), ".ansible")
			info, err := s.ctx.Root.Stat(child)
			if err == nil && info.IsDir() {
				s.add(weightMedium, signalUser, child, "ansible directory")
			} else {
				s.denyIfPermission(child, err)
			}
		}
	}
}

// scanETC walks the configured roots with the configured budgets and looks for
// markers and signal file names.
func (s *scanner) scanETC(scan config.AnsibleScan) {
	opt := fsx.WalkOptions{
		MaxDepth: scan.MaxDepth,
		MaxFiles: scan.MaxFiles,
		SkipDirs: scan.SkipDirs,
	}
	for _, root := range scan.Roots {
		stats, err := fsx.Walk(s.ctx.Root, root, opt, s.visitFile)
		s.out.ScanBudget.EntriesPruned += stats.Skipped
		s.out.ScanBudget.DirsUnreadable += stats.Unreadable
		if stats.Truncated {
			s.out.ScanBudget.Truncated = true
		}
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrPermission):
			s.denied[root] = true
		default:
			// A tree without /etc (a scratch fixture, a partial image): the
			// other checks still run, and the gap is recorded as a note.
			s.missing = append(s.missing, root)
		}
	}
}

// visitFile is the walk callback. Name-based signals are recorded whatever the
// content is; the marker scan only reads text files below the size budget.
func (s *scanner) visitFile(p string, de fs.DirEntry) {
	switch name := de.Name(); {
	case name == "ansible.cfg":
		s.add(weightMedium, signalConfig, p, "ansible configuration file")
	case strings.HasSuffix(name, ".retry"):
		s.add(weightMedium, signalRetry, p, "playbook retry file")
	}

	if s.capped {
		// The match budget is exhausted: reading more buys no new signal.
		s.out.ScanBudget.FilesSkipped++
		return
	}
	if info, err := de.Info(); err == nil && info.Size() > s.maxSize {
		s.out.ScanBudget.FilesSkipped++
		return
	}
	content, truncated, err := s.ctx.Root.ReadFileLimited(p, s.maxSize)
	if err != nil {
		s.out.ScanBudget.FilesSkipped++
		s.denyIfPermission(p, err)
		return
	}
	if truncated || bytes.IndexByte(content, 0) >= 0 {
		// Only text files below the size limit are scanned (SPECS.md §6.12);
		// a NUL byte means binary, and a marker match there would be noise.
		s.out.ScanBudget.FilesSkipped++
		return
	}
	s.out.ScanBudget.FilesScanned++
	for _, marker := range s.markers {
		if bytes.Contains(content, []byte(marker)) {
			s.add(weightHigh, signalMarker, p, marker)
			break // one signal per file is enough to prove the point
		}
	}
}

// add records one signal, enforcing the match budget. A path carries at most
// one signal per type, and a medium signal is dropped when the path already
// carries a high one — the direct checks run before the walk exactly so that
// the layout signal wins over the generic file-name one. The budget is only
// charged for a signal that would really have been recorded, so a duplicate
// arriving at the cap cannot truncate the scan.
func (s *scanner) add(weight, typ, p, evidence string) {
	if weight == weightMedium && s.high[p] {
		return
	}
	key := typ + "\x00" + p
	if s.seen[key] {
		return
	}
	if s.out.ScanBudget.Matches >= s.maxMatches {
		s.out.ScanBudget.Truncated = true
		s.capped = true
		return
	}
	s.seen[key] = true
	if weight == weightHigh {
		s.high[p] = true
	}
	s.out.Signals = append(s.out.Signals, signal{
		Type:     typ,
		Path:     p,
		Evidence: evidence,
		Weight:   weight,
	})
	s.out.ScanBudget.Matches++
}

// denyIfPermission records a path the probe could not read. Permission errors
// are the non-root degradation of SPECS.md §7: they never abort the scan, but
// they make it partial — an unreadable path is a place a marker could hide.
func (s *scanner) denyIfPermission(p string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		s.denied[p] = true
	}
}

// result sorts the signals (deterministic output, SPECS.md §1.6), scores the
// confidence and builds the status.
func (s *scanner) result() *engine.Result {
	sort.SliceStable(s.out.Signals, func(i, j int) bool {
		if s.out.Signals[i].Path != s.out.Signals[j].Path {
			return s.out.Signals[i].Path < s.out.Signals[j].Path
		}
		return s.out.Signals[i].Type < s.out.Signals[j].Type
	})
	s.out.Confidence = s.confidence()

	var res *engine.Result
	switch {
	case s.out.ScanBudget.Truncated:
		// Our own budget stopped us: the negative half of the verdict is
		// worthless, and the operator must see why.
		res = engine.Partial(engine.CodeBudget,
			"scan budget exhausted: not every candidate file was scanned, so absence of markers is not proof of absence",
			s.out)
	case s.incomplete():
		res = engine.Partial(engine.CodePermission,
			"some paths are unreadable without root; root-owned Ansible evidence may be invisible to this scan",
			s.out)
	case len(s.missing) > 0:
		// /etc is where managed-file markers live. Without it, the marker
		// scan never ran: "no markers found" would read as "no Ansible", and
		// that is exactly the lie the confidence field exists to prevent.
		res = engine.Partial(engine.CodeNotFound,
			"scan root absent from the audited tree: the managed-file marker scan could not run",
			s.out)
	default:
		res = engine.OK(s.out)
	}

	// Whatever carried the code, the other reason must stay visible: an
	// unexplained partial is a silent gap (SPECS.md §1.3).
	if n := s.out.ScanBudget.DirsUnreadable; n > 0 {
		res = res.WithNote(fmt.Sprintf("directories that could not be listed: %d", n))
	}
	if n := len(s.denied); n > 0 {
		paths := s.deniedSample()
		msg := fmt.Sprintf("unreadable without root: %s", strings.Join(paths, ", "))
		if extra := n - len(paths); extra > 0 {
			msg += fmt.Sprintf(" and %d more", extra)
		}
		res = res.WithNote(msg)
	}
	for _, root := range s.missing {
		res = res.WithNotePath("scan root not present in the audited tree", root)
	}
	return res
}

// incomplete reports any part of the scan the probe could not perform.
func (s *scanner) incomplete() bool {
	return len(s.denied) > 0 || s.out.ScanBudget.DirsUnreadable > 0
}

// confidence is the worth of the verdict (SPECS.md §6.12):
//
//	high    a high-weight signal exists: the /etc/ansible layout, a facts
//	        file, or a managed-file marker.
//	medium  only medium-weight signals: ~/.ansible trees, ansible.cfg, *.retry.
//	low     no signal at all, but the scan could not look everywhere (budget
//	        exhausted, paths unreadable, scan root absent): even the absence
//	        claim is weak.
//	none    no signal and a complete scan: no evidence found — which, per the
//	        spec, is still not proof of absence. That is precisely why this is
//	        a confidence and not a boolean.
func (s *scanner) confidence() string {
	high, medium := false, false
	for _, sig := range s.out.Signals {
		switch sig.Weight {
		case weightHigh:
			high = true
		case weightMedium:
			medium = true
		}
	}
	switch {
	case high:
		return confidenceHigh
	case medium:
		return confidenceMedium
	case s.out.ScanBudget.Truncated || s.incomplete() || len(s.missing) > 0:
		return confidenceLow
	default:
		return confidenceNone
	}
}

// deniedSample returns the denied paths, sorted and capped: a note is for a
// human, and a machine-readable reason already lives in error.code.
func (s *scanner) deniedSample() []string {
	paths := make([]string, 0, len(s.denied))
	for p := range s.denied {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) > maxReportedDenied {
		paths = paths[:maxReportedDenied]
	}
	return paths
}
