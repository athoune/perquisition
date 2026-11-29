package supervisors

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/svc"
)

// The marker vocabulary of SPECS.md §6.19. The kind names the filesystem shape
// the path has, because that is what a reader can check: a socket is a socket,
// and /run/s6 is a directory. Calling a directory a pidfile would be a lie no
// consumer could undo.
const (
	markerPidfile = "pidfile"
	markerSocket  = "socket"
	markerRundir  = "rundir"
	markerSession = "session"
)

// The three values of `observed` (§6.19). `up` is weaker than "running" on
// purpose: a pidfile outlives its daemon, and the word is read next to the
// markers that produced it.
const (
	observedUp      = "up"
	observedDown    = "down"
	observedUnknown = "unknown"
)

// markerSet is one supervisor kind's presence evidence, accumulated across the
// paths configured for it. Every counter is needed by the observed() rule:
// `found` says a marker resolved, `unknown` says one refused us, and
// `configured` distinguishes "nothing here" from "nobody gave me a path".
type markerSet struct {
	markers    []marker
	resolved   map[string]bool // resolved paths already published, for /var/run vs /run
	configured int
	missing    int
	found      bool
	unknown    bool
}

// observed applies §6.19's single rule: up if a marker resolved, down only if
// every configured path answered absent, unknown otherwise. A refusal is not
// an absence (AGENTS.md rule 8), and a kind with no configured path is a fact
// about our configuration, not about the host.
func (s *markerSet) observed() string {
	switch {
	case s.found:
		return observedUp
	case s.configured == 0, s.unknown:
		return observedUnknown
	default:
		return observedDown
	}
}

// runtime is the collector's second half: what the declarations cannot say,
// read from the filesystem without inventing a verdict.
type runtime struct {
	byKind    map[string]*markerSet
	rows      []row // tmux and screen: managers that declare nothing on disk
	sources   []svc.Source
	notes     []string
	denied    bool // a refusal happened somewhere (drives permission_denied)
	truncated bool // a cap of ours cut something (drives budget_exceeded)
}

// scanRuntime consults every configured marker and enumerates the two session
// ladders. It never runs in --root mode: an image's /run belongs to the build
// machine, and a refusal there would say more about our mount than the image.
func scanRuntime(ctx *engine.Context) *runtime {
	r := &runtime{byKind: map[string]*markerSet{}}
	cfg := ctx.Config.Supervisors.Markers

	for _, m := range cfg.Paths {
		r.consultPath(ctx, m)
	}
	r.tmux(ctx, cfg.Tmux)
	r.screen(ctx, cfg.Screen)
	return r
}

// consultPath stats one configured marker and records the answer whatever it
// is: every configured path appears in sources[], because the absence of a
// marker is only publishable when the path was ours to look at.
func (r *runtime) consultPath(ctx *engine.Context, m config.MarkerPath) {
	set := r.set(m.Supervisor)
	set.configured++

	_, err := ctx.Root.Stat(m.Path)
	outcome := svc.OutcomeOf(err)
	var detail *string
	switch outcome {
	case svc.OutcomeRead:
		set.found = true
		// /var/run is a symlink to /run on modern hosts: two configured paths,
		// one socket. sources[] keeps both rows (both were consulted), and
		// markers[] publishes one, keyed by the resolved path.
		key := m.Path
		if resolved, rerr := ctx.Root.OSPath(m.Path); rerr == nil {
			key = resolved
		}
		if !set.resolved[key] {
			set.resolved[key] = true
			set.markers = append(set.markers, marker{Kind: m.Kind, Path: trimRoot(m.Path)})
		}
	case svc.OutcomeAbsent:
		set.missing++
	default:
		set.unknown = true
		if outcome == svc.OutcomeDenied {
			r.denied = true
			detail = strp("refused: this audit could not read it, so its existence is unknown")
		}
	}
	r.addSource(trimRoot(m.Path), outcome, detail)
}

// set returns the marker set of a kind, creating it on first use.
func (r *runtime) set(kind string) *markerSet {
	s := r.byKind[kind]
	if s == nil {
		s = &markerSet{resolved: map[string]bool{}}
		r.byKind[kind] = s
	}
	return s
}

// tmux enumerates /tmp/tmux-<uid>/<socket>: one row per socket, named after the
// socket, because two servers (`default` and a `-L work` one) are two rows.
// `sessions` stays null: a process tree counts panes, and `tmux ls` is an exec
// against another uid's socket (§6.19).
func (r *runtime) tmux(ctx *engine.Context, l config.SessionLadder) {
	seen := map[string]string{}
	// The shape is /tmp/tmux-<uid>: a numeric uid suffix is the whole
	// difference between tmux and any other tool whose directory starts with
	// "tmux-" (powerline's does, and publishing its cache as a tmux server
	// would be a finding about our prefix, not about the host).
	isUID := func(e fs.DirEntry) bool {
		if !e.IsDir() {
			return false
		}
		_, ok := numericSuffix(e.Name(), l.DirPrefix)
		return ok
	}
	isFile := func(e fs.DirEntry) bool { return !e.IsDir() }

	for _, dir := range l.Dirs {
		for _, e := range r.listDir(ctx, dir, l.MaxEntries, seen, isUID) {
			child := path.Join(dir, e.Name())
			sockets, outcome := r.readBounded(ctx, child, l.MaxEntries, isFile)
			if outcome != svc.OutcomeRead {
				// The directory is the evidence: the socket's own name is
				// unreadable, so the row is named after the entry — the only
				// identity it carries — and never after a socket we invented.
				r.sessionRow(KindTmux, e.Name(), nil,
					marker{Kind: markerRundir, Path: trimRoot(child)})
				continue
			}
			for _, s := range sockets {
				if strings.HasPrefix(s.Name(), ".") {
					continue
				}
				p := path.Join(child, s.Name())
				// A tmux socket is a socket. A regular file inside the
				// directory is not a server, and `observed: up` must not be
				// produced by a cache file (SPECS.md §6.19: the marker is
				// evidence, so it has to be the shape it claims).
				info, err := ctx.Root.Stat(p)
				if err != nil || info.Mode()&fs.ModeSocket == 0 {
					continue
				}
				r.sessionRow(KindTmux, s.Name(), nil,
					marker{Kind: markerSocket, Path: trimRoot(p)})
			}
		}
	}
}

// screen enumerates /run/screen/S-<user>/<pid>.<tty>: one row per user, and
// `sessions` is the count of session files we actually read, with the tty in
// the marker's detail. A refused per-user directory still names its user, so
// the row is published with a null count: the count is unknown, the supervisor
// is not (AGENTS.md rule 8).
func (r *runtime) screen(ctx *engine.Context, l config.SessionLadder) {
	seen := map[string]string{}
	isUser := func(e fs.DirEntry) bool {
		if !e.IsDir() {
			return false
		}
		return strings.HasPrefix(e.Name(), l.DirPrefix) && len(e.Name()) > len(l.DirPrefix)
	}
	isFile := func(e fs.DirEntry) bool { return !e.IsDir() }

	for _, dir := range l.Dirs {
		for _, e := range r.listDir(ctx, dir, l.MaxEntries, seen, isUser) {
			user := strings.TrimPrefix(e.Name(), l.DirPrefix)
			child := path.Join(dir, e.Name())
			files, outcome := r.readBounded(ctx, child, l.MaxEntries, isFile)
			if outcome != svc.OutcomeRead {
				r.sessionRow(KindScreen, user, nil,
					marker{Kind: markerRundir, Path: trimRoot(child)})
				continue
			}
			var (
				markers []marker
				count   int
			)
			for _, f := range files {
				tty, ok := sessionTTY(f.Name())
				if !ok {
					continue // not the <pid>.<tty>[.<host>] shape screen writes
				}
				markers = append(markers, marker{
					Kind:   markerSession,
					Path:   trimRoot(path.Join(child, f.Name())),
					Detail: strp(tty),
				})
				count++
			}
			r.sessionRow(KindScreen, user, &count, markers...)
		}
	}
}

// sessionRow creates or extends one tmux/screen row. Sessions add up across
// directories (a second directory is a second set of files) but a null count
// poisons the sum: a row that could not be counted anywhere must not publish a
// number that reads as complete.
func (r *runtime) sessionRow(kind, instance string, sessions *int, markers ...marker) {
	for i := range r.rows {
		if r.rows[i].Kind != kind || r.rows[i].Instance != instance {
			continue
		}
		r.rows[i].Markers = append(r.rows[i].Markers, markers...)
		switch {
		case r.rows[i].Sessions == nil || sessions == nil:
			r.rows[i].Sessions = nil
		default:
			sum := *r.rows[i].Sessions + *sessions
			r.rows[i].Sessions = &sum
		}
		return
	}
	r.rows = append(r.rows, row{
		Kind:        kind,
		Instance:    instance,
		ConfigPaths: []string{},
		Outcome:     string(svc.OutcomeRead), // nothing to declare, nothing refused
		Declared:    []svc.Program{},
		Markers:     markers,
		Observed:    observedUp, // the row exists because a marker was read
		Sessions:    sessions,
	})
}

// listDir reads one session directory and records the consultation. A
// directory already enumerated through another spelling (/var/run is /run)
// still gets its own sources[] row — it was consulted — but its entries are not
// walked twice, which would double every session count.
func (r *runtime) listDir(ctx *engine.Context, dir string, max int, seen map[string]string, match func(fs.DirEntry) bool) []fs.DirEntry {
	key := dir
	if resolved, err := ctx.Root.OSPath(dir); err == nil {
		key = resolved
	}
	if first, ok := seen[key]; ok {
		r.addSource(trimRoot(dir), svc.OutcomeRead,
			strp(fmt.Sprintf("same directory as %s, enumerated once", first)))
		return nil
	}
	seen[key] = trimRoot(dir)

	entries, _ := r.readBounded(ctx, dir, max, match)
	return entries
}

// readBounded is the one listing primitive of this file: it records the source
// row, keeps the entries the ladder is about, applies the entry cap and names
// the cut as ours. The returned outcome is the answer the caller turns into a
// row.
//
// match runs before the cap on purpose: max_entries bounds how many sessions we
// publish, not how many temp files sit next to them. Capping the raw listing
// first would let a busy /tmp hide the one tmux server behind the cut — and the
// note would blame a budget for a gap the filter could have avoided.
func (r *runtime) readBounded(ctx *engine.Context, dir string, max int, match func(fs.DirEntry) bool) ([]fs.DirEntry, svc.Outcome) {
	rel := trimRoot(dir)
	entries, err := ctx.Root.ReadDir(dir)
	if err != nil {
		outcome := svc.OutcomeOf(err)
		var detail *string
		switch outcome {
		case svc.OutcomeDenied:
			r.denied = true
			// The mode is the one part of a refusal we can still read, and
			// "0700, the owner's uid only" is the sentence an operator needs.
			if info, serr := ctx.Root.Stat(dir); serr == nil {
				detail = modeDetail(info)
			}
		case svc.OutcomeFailed:
			detail = strp("read failed: this audit does not know what it holds")
		}
		r.addSource(rel, outcome, detail)
		return nil, outcome
	}
	kept := make([]fs.DirEntry, 0, len(entries))
	for _, e := range entries {
		if match(e) {
			kept = append(kept, e)
		}
	}
	if len(kept) > max {
		kept = kept[:max]
		r.truncated = true
		r.note("our entry budget (%d matching entries) cut the listing of %s: the sessions under it are a lower bound",
			max, rel)
		r.addSource(rel, svc.OutcomeRead, strp(fmt.Sprintf("cut at %d matching entries (our budget)", max)))
		return kept, svc.OutcomeRead
	}
	r.addSource(rel, svc.OutcomeRead, nil)
	return kept, svc.OutcomeRead
}

// addSource records one consulted runtime path, always under SourceRuntime:
// §6.19's sources[] says which half of the answer a row belongs to.
func (r *runtime) addSource(rel string, outcome svc.Outcome, detail *string) {
	r.sources = append(r.sources, svc.Source{
		Source:  svc.SourceRuntime,
		Path:    rel,
		Outcome: outcome,
		Detail:  detail,
	})
}

func (r *runtime) note(format string, args ...any) {
	r.notes = append(r.notes, fmt.Sprintf(format, args...))
}

// kinds returns the marker kinds in sorted order: the collector iterates maps
// only through sorted keys (AGENTS.md rule 5).
func (r *runtime) kinds() []string {
	out := make([]string, 0, len(r.byKind))
	for k := range r.byKind {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sessionTTY reads the tty out of screen's own file name,
// <pid>.<tty>[.<host>]: the middle field is the terminal, which is what an
// operator recognises a session by (§6.19's example).
func sessionTTY(name string) (string, bool) {
	parts := strings.Split(name, ".")
	if len(parts) < 2 || parts[1] == "" || parts[0] == "" {
		return "", false
	}
	if !allDigits(parts[0]) {
		return "", false // screen always names a pid first
	}
	return parts[1], true
}

// numericSuffix returns the numeric tail of a name after prefix, and whether
// there is one. /tmp/tmux-<uid> is the shape §6.19's ladder names, and a
// directory that merely starts with "tmux-" is somebody else's tool.
func numericSuffix(name, prefix string) (string, bool) {
	rest := strings.TrimPrefix(name, prefix)
	if rest == "" || !allDigits(rest) {
		return "", false
	}
	return rest, true
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// modeDetail names the permissions of a directory we were refused, because a
// refusal is our fact to explain (AGENTS.md rule 8) and the mode is the one
// part of it we can still read. "the owner's uid only" is only added when the
// mode really is owner-only.
func modeDetail(info fs.FileInfo) *string {
	perm := info.Mode().Perm()
	if perm&0o077 == 0 {
		return strp(fmt.Sprintf("mode %04o, the owner's uid only", perm))
	}
	return strp(fmt.Sprintf("mode %04o", perm))
}

// trimRoot is the payload's spelling of a path inside the audited root: §6.19
// writes "run/supervisord.pid", never "/run/supervisord.pid".
func trimRoot(p string) string { return strings.TrimPrefix(p, "/") }

func strp(v string) *string { return &v }
