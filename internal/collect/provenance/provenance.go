// Package provenance answers "where does this running executable come from"
// (SPECS.md §6.17): which package owns it, which directory class it lives in,
// and which repositories this host installs from.
//
// Why this is not a field on `packages`: an inventory answers "is this package
// installed", never "is this file a package file". On dpkg the second question
// has no reverse index — it is answered by reading every
// /var/lib/dpkg/info/<pkg>.list, which is a different job, with a different
// cost and a different failure mode. Both collectors run, and the local phase
// joins them by path; a struct in the probe would only duplicate the join.
//
// Two claims this collector refuses to make:
//
//   - "unowned" is a negative claim, so it degrades the whole result whenever a
//     package database exists but could not be read (AGENTS.md rule 8). An
//     unreadable rpm database does not make a binary hand-installed.
//   - the repository a version was installed from is not recorded by dpkg,
//     apk, pacman or gentoo. The collector publishes the configured
//     repositories and the manager's own install history, and leaves the
//     matching to the local phase, where decompressing an lz4 apt index and
//     knowing which URLs are official for which distro are both possible
//     without shipping a knowledge base in a static binary (SPECS.md §12 makes
//     the same argument for the EOL table).
package provenance

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "provenance",
		Summary: "Running executables: package owner, location class, configured repositories",
		// Not RuntimeOnly: with --root the process tree is gone, but the
		// ownership half still answers "which files of this image were not
		// installed by a package manager", which is the container question.
		// The surface degrades instead of the collector disappearing.
		RuntimeOnly: false,
		// /proc/<pid>/exe is readable for the probe's own processes only, so
		// the full answer needs root and degrades to `partial` with a count
		// (SPECS.md §1.5, §7).
		Privileged: true,
		// After the cheap identity wave (10) and before the heavy inventory
		// (90): the ownership lookup opens the rpm database, and doing it in
		// the same wave as `packages` would open that file twice at once.
		Priority: 55,
	}
}

// Where the surface came from. The two are not the same evidence: `proc` is
// what is running, `walk` is what exists in the out-of-distro roots.
const (
	surfaceProc = "proc"
	surfaceWalk = "walk"
)

// Path states. Closed vocabulary — Phase 2 branches on these strings.
const (
	// stateOK is a path that resolves to a regular file.
	stateOK = "ok"
	// stateDeleted is a process whose executable was replaced on disk: the
	// running inode no longer has that path. Owner describes the file that is
	// at Path *now*, which is exactly the interesting difference.
	stateDeleted = "deleted"
	// stateMissing is a path that resolves to nothing (a package file removed
	// by hand, or a deleted executable whose replacement was removed too).
	stateMissing = "missing"
	// stateUnreadable is a path the probe was not allowed to stat.
	stateUnreadable = "unreadable"
)

type data struct {
	// Paths is the attribution, one entry per distinct executable path, plus
	// the shadowing candidates a PATH lookup would hit first. Processes are
	// deliberately absent: the process table is §6.17's, and §3.1 forbids a
	// pid without its cgroup, so this collector publishes the join key and
	// never an identity of its own.
	Paths []pathEntry `json:"paths"`
	// Repos is the configured package sources, in file order.
	Repos []repo `json:"repos"`
	// History is what the managers' own logs record about installs, including
	// the ones a package database cannot distinguish: `apt install x` from
	// `apt install ./x.deb`, and the repo id on SUSE.
	History []install `json:"history"`
	// Coverage is what was actually read. It is the difference between
	// "nothing is hand-installed" and "we could not see" (§1.3, AGENTS.md 8).
	Coverage coverage `json:"coverage"`
}

// pathEntry is one executable path, attributed.
type pathEntry struct {
	// Path is how the process references it (or how the walk found it).
	Path string `json:"path"`
	// Target is the file actually executed, after every symlink hop. `owner`
	// is the owner of Target, because a symlink has none: /usr/bin/awk is
	// managed by update-alternatives and belongs to no package, while its
	// target does. Null when the chain could not be resolved.
	Target *string `json:"target"`
	// SymlinkChain lists the hops from Path to Target, so a surprising
	// attribution is explainable instead of mysterious.
	SymlinkChain []string `json:"symlink_chain,omitempty"`
	// ManagedByAlternatives reports that the chain crosses /etc/alternatives.
	ManagedByAlternatives bool   `json:"managed_by_alternatives"`
	State                 string `json:"state"`
	// Owner is null when no *installed* package claims Target. Read it
	// together with coverage.managers: a manager that could not be read makes
	// a null ambiguous, and the result is `partial` for that reason.
	Owner *owner `json:"owner"`
	// Location is the directory class (distro, usr_local, opt, home, srv,
	// snap, flatpak, nix, container_overlay, tmp, other). Orthogonal to Owner
	// on purpose: "owned by a package" and "where it lives" are two facts and
	// averaging them loses both (the selinux precedent, §6.7).
	Location string `json:"location"`
	// Shadowed lists other PATH directories holding a file of the same name.
	// The classic finding: the app that runs is not the packaged one.
	Shadowed []string `json:"shadowed,omitempty"`
	// Go is what the binary says about itself when it is a Go program
	// (`debug/buildinfo`): main module, toolchain, VCS stamp and linked
	// modules. Null for everything else — a C binary, a shell script, a path
	// we were not allowed to read. Never set for a foreign path: a container's
	// binary is not at that name on the host.
	Go *goInfo `json:"go,omitempty"`

	// shadowOnly marks a candidate added only to be attributed; it must not
	// grow its own shadow list, or the scan would recurse over the system.
	shadowOnly bool
	// running marks a path a process actually executed, as opposed to one an
	// offline walk found on disk. The build-info pass reads only these: the
	// question §6.21 asks is about an application that *runs*, and reading a
	// whole image's /opt to answer it would turn a bounded pass into a walk of
	// the tree (§1.4).
	running bool
	// foreign marks a path named only by processes in another mount
	// namespace: the string is meaningful there, and the file at that name on
	// the host is a different one. It is published with `location:
	// container_overlay` and no owner, and it is never resolved through the
	// host's symlinks — that chain would describe the host's file.
	foreign bool
}

// owner is the package that installed Target.
type owner struct {
	Manager string  `json:"manager"`
	Name    string  `json:"name"`
	Version *string `json:"version"`
	Arch    *string `json:"arch"`
	Source  *string `json:"source"`
	// DB is the database the ownership comes from, absolute inside the
	// audited root.
	DB string `json:"db"`
}

// repo is one configured package source, as configured.
type repo struct {
	// Manager is the package manager the source feeds: apt, dnf, apk, pacman.
	Manager string `json:"manager"`
	// File and Line locate the declaration, so the operator can look at it.
	File string `json:"file"`
	Line int    `json:"line"`
	// ID is the manager's own name for the source when it has one ([epel],
	// a pacman section); null for apt, which names sources by URL.
	ID *string `json:"id"`
	// URL is the base URL as written. $repo and $arch are kept verbatim on
	// pacman: substituting them would certify an expansion we did not check.
	URL *string `json:"url"`
	// Suite and Components are apt's; null elsewhere.
	Suite      *string  `json:"suite"`
	Components []string `json:"components,omitempty"`
	// SignedBy is the key material the source is trusted with. The path is
	// published, never the key: same allowlist rule as vpn (§6.15).
	SignedBy []string `json:"signed_by,omitempty"`
	// Enabled is the manager's own answer (yum `enabled=0`, deb822
	// `Enabled: no`). null when the format has no such switch — an absent
	// switch is not "enabled by us".
	Enabled *bool `json:"enabled"`
	// GPGCheck is yum/zypper's `gpgcheck`. null when the format has none.
	GPGCheck *bool `json:"gpg_check"`
}

// install is one recorded install event.
type install struct {
	Manager string `json:"manager"`
	// At is the manager's own timestamp string, unparsed and un-timezoned: a
	// date we reformat is a date we can get wrong.
	At *string `json:"at"`
	// Command is the command line that did it. It is the signal that
	// separates a repository install from a local file:
	// `apt install ./foo.deb` is a hand-installed package that the database
	// still calls owned.
	Command *string `json:"command"`
	// Repo is the repository id when the log records it (zypper). Null
	// elsewhere, including apt, which does not.
	Repo *string `json:"repo"`
	// Packages are the manager's own package strings ("nginx:amd64 (1.22.1-9,
	// automatic)"). Unparsed: the local phase owns the interpretation.
	Packages []string `json:"packages"`
}

// coverage is the evidence behind the status.
type coverage struct {
	Surface string `json:"surface"`
	// ProcessesScanned counts /proc entries that were pids.
	ProcessesScanned int `json:"processes_scanned"`
	// ProcessesDenied counts pids whose exe could not be read (non-root: every
	// process of another user).
	ProcessesDenied int `json:"processes_denied"`
	// KernelThreads counts pids with no executable at all. Not a gap.
	KernelThreads int `json:"kernel_threads"`
	// Paths counts the entries in data.paths, and they split three ways.
	//
	// Owned: a package claims the file. ContainerOverlay: the path was named by
	// a process in another mount namespace, so the host's databases do not
	// describe it — counting it as "unowned" said "installed by hand" about
	// something the host never installed. Unowned: what is left, the
	// hand-installed surface *if and only if* every manager below was read.
	//
	// The invariant is Paths = Owned + ContainerOverlay + Unowned, and it is
	// asserted in the tests: a summary whose parts do not add up is worse than
	// no summary.
	Paths            int `json:"paths"`
	Owned            int `json:"owned"`
	ContainerOverlay int `json:"container_overlay"`
	Unowned          int `json:"unowned"`
	// Managers is one entry per database probed, in spec order.
	Managers []manager `json:"managers"`
}

// manager is one package database, and whether it answered.
type manager struct {
	Manager string  `json:"manager"`
	DB      *string `json:"db"`
	Read    bool    `json:"read"`
	// Files counts what was read for this manager: the .list files for dpkg,
	// the package directories for pacman and gentoo, 1 for a single-file
	// database.
	Files int `json:"files"`
	// Note says why Read is false, or what was skipped. Never implicit.
	Note *string `json:"note"`
}

// problem is one reason to degrade the result. The first carries the error
// code, the rest become notes (the same pattern as `packages`, §6.10).
type problem struct {
	code    engine.Code
	message string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	surf := scanProcesses(ctx)
	var problems []problem
	var notes []string

	entries := map[string]*pathEntry{}
	addEntry := func(p string) *pathEntry {
		if e, ok := entries[p]; ok {
			return e
		}
		e := &pathEntry{Path: p}
		entries[p] = e
		return e
	}

	for _, hit := range surf.hits {
		e := addEntry(hit.exe)
		if hit.deleted {
			// One replaced executable is enough to make the path's running
			// inode disappear: the state describes the process side.
			e.State = stateDeleted
		}
		e.running = true
		if hit.fromForeign {
			e.foreign = true
		}
	}

	surface := surfaceProc
	if len(entries) == 0 {
		surface = surfaceWalk
		walked, truncated := walkOutOfDistro(ctx, func(p string) { addEntry(p) })
		switch {
		case ctx.Offline:
			notes = append(notes, "offline mode: no process tree in an audited image, so the surface is a bounded walk of the out-of-distro roots")
		case surf.err != nil:
			notes = append(notes, fmt.Sprintf(
				"no process tree readable (%s); the surface is a walk of the out-of-distro roots, so 'running' is unknown",
				errText(surf.err)))
		}
		if truncated {
			problems = append(problems, problem{engine.CodeBudget, fmt.Sprintf(
				"the out-of-distro walk stopped at %d files; the surface is a prefix of the tree", walked)})
		}
	}

	resolveEntries(ctx, entries)
	// The binary's own statement comes after resolution, because it needs the
	// file that actually runs, and before attribution, which does not care.
	buildUnreadable, buildCapped := fillGoBuildInfo(ctx, entries)
	addShadows(ctx, entries)

	// Every entry that does not reach `wanted` is excluded for a reason of
	// ours — no target to resolve, or an image's own path — and the note below
	// has to keep those reasons apart, because "the databases are unreadable"
	// is not one of them.
	wanted := map[string]bool{}
	var unresolved, overlay, foreignPaths int
	for _, e := range entries {
		if e.foreign {
			// Named by a container's namespace: the host's file lists do not
			// describe that file, so asking them would manufacture an owner.
			foreignPaths++
			continue
		}
		if e.Target == nil {
			unresolved++
			continue
		}
		if containerOverlay(*e.Target) {
			overlay++
			continue
		}
		wanted[*e.Target] = true
	}

	look := lookupOwners(ctx, wanted)
	problems = append(problems, look.problems...)
	problems = append(problems, look.conflicts...)
	for _, e := range entries {
		if e.Target == nil {
			continue
		}
		if o, ok := look.owners[*e.Target]; ok {
			e.Owner = o
		}
		// A binary inside a container's merged directory belongs to the
		// image's database, not to the host's. Running the host's file lists
		// against it would attribute every containerized app to nothing and
		// call it hand-installed.
		if containerOverlay(*e.Target) {
			e.Location = locationContainer
		}
	}

	if surf.foreign > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d path(s) are named by a process in another mount namespace (a container) and are not the host's file at that name: published with location %s and no owner, because the image's database is §6.18's",
			surf.foreign, locationContainer))
	}
	if surf.shared > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d path(s) are run both by a host process and by one in another mount namespace: the row describes the host's file, and the container's is not attributable here",
			surf.shared))
	}
	if len(buildUnreadable) > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d executable(s) could not be read for Go build information: %s",
			len(buildUnreadable), shortList(buildUnreadable, 6)))
	}
	if buildCapped > 0 {
		notes = append(notes, fmt.Sprintf(
			"our own build-info budget (%d binaries, %s) stopped the pass: %d executable(s) were not inspected",
			maxBuildInfos, buildInfoBudget, buildCapped))
	}

	repos, repoProblems := readRepos(ctx)
	problems = append(problems, repoProblems...)
	hist, histProblems := readHistory(ctx)
	problems = append(problems, histProblems...)
	if n := dnfNote(ctx); n != nil {
		notes = append(notes, *n)
	}

	// Two different facts wear the same shape in the data: every path
	// unowned because *nothing could be looked up*, and every path unowned
	// because *the databases answered*. The first is a statement about our
	// surface, the second about the host — and reporting the first as
	// "no package database was readable" blames them for a filter of ours
	// (AGENTS rule 8).
	if len(entries) > 0 {
		switch {
		case len(wanted) == 0:
			causes := make([]string, 0, 2)
			if unresolved > 0 {
				causes = append(causes, fmt.Sprintf("%d with no resolvable target", unresolved))
			}
			if overlay > 0 {
				causes = append(causes, fmt.Sprintf("%d inside a container image", overlay))
			}
			if foreignPaths > 0 {
				causes = append(causes, fmt.Sprintf(
					"%d named by a process in another mount namespace", foreignPaths))
			}
			notes = append(notes, fmt.Sprintf(
				"no package database was consulted: the surface is %d path(s), %s, so nothing here says whether the databases are readable",
				len(entries), strings.Join(causes, " and ")))
		case look.found == 0:
			notes = append(notes, "no package database was readable: every path below is unowned by construction, which proves nothing")
		}
	}

	out := data{
		Paths:   flattenEntries(entries),
		Repos:   repos,
		History: hist,
		Coverage: coverage{
			Surface:          surface,
			ProcessesScanned: surf.scanned,
			ProcessesDenied:  surf.denied,
			KernelThreads:    surf.kernel,
			Paths:            len(entries),
			Managers:         look.coverage,
		},
	}
	// Empty is an array, never null: a consumer that has to special-case a
	// missing list is a consumer that will forget to (the §3 contract).
	if out.Paths == nil {
		out.Paths = []pathEntry{}
	}
	if out.Repos == nil {
		out.Repos = []repo{}
	}
	if out.History == nil {
		out.History = []install{}
	}
	for _, e := range out.Paths {
		switch {
		case e.Owner != nil:
			out.Coverage.Owned++
		case e.Location == locationContainer:
			out.Coverage.ContainerOverlay++
		}
	}
	out.Coverage.Unowned = out.Coverage.Paths - out.Coverage.Owned - out.Coverage.ContainerOverlay

	if surf.timedOut {
		problems = append(problems, problem{engine.CodeBudget, fmt.Sprintf(
			"the process scan hit its %s deadline; the surface is incomplete", procScanBudget)})
	}
	if surf.denied > 0 {
		problems = append(problems, problem{engine.CodePermission, fmt.Sprintf(
			"%d processes' executable could not be read; run as root for a complete surface", surf.denied)})
	}
	if surf.err != nil && !ctx.Offline {
		// A live host whose /proc cannot be read is a blind audit, not an
		// empty machine. In an audited image the absence of a process tree is
		// the normal case and only a note.
		problems = append(problems, problem{engine.CodeIncomplete,
			"no process tree readable: " + errText(surf.err)})
	}

	return finish(out, problems, notes)
}

// finish turns the ordered problems into a result: the first one is the error,
// the rest are notes, so Phase 2 branches on one code and still sees every
// cause (the `packages` pattern, §6.10).
func finish(out data, problems []problem, notes []string) *engine.Result {
	var res *engine.Result
	if len(problems) == 0 {
		res = engine.OK(out)
	} else {
		first := problems[0]
		res = engine.Partial(first.code, first.message, out)
		for _, p := range problems[1:] {
			res = res.WithNote(p.message)
		}
	}
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// resolveEntries fills Target, SymlinkChain, State and Location.
func resolveEntries(ctx *engine.Context, entries map[string]*pathEntry) {
	for _, e := range entries {
		resolveEntry(ctx, e)
	}
}

// resolveEntry resolves one path in place.
func resolveEntry(ctx *engine.Context, e *pathEntry) {
	if e.foreign {
		// Resolving through the host's root would answer the wrong question:
		// the chain belongs to the image's namespace, and `/bin/bash` there is
		// not `/bin/bash` here. The host's view of the *name* is still the only
		// state we can state, and it is not an attribution.
		if e.State != stateDeleted {
			switch _, err := ctx.Root.Stat(e.Path); {
			case err == nil:
				e.State = stateOK
			case errors.Is(err, fs.ErrNotExist):
				e.State = stateMissing
			default:
				e.State = stateUnreadable
			}
		}
		e.Location = locationContainer
		return
	}
	state, target, chain, alts := resolvePath(ctx, e.Path)
	if target != nil {
		// A directory symlink is a hop the file-level chain cannot see, and
		// every merged-usr host has two: /bin → usr/bin and /sbin → usr/sbin.
		// The kernel resolves them at access time, and dpkg records the
		// canonical name, so matching the spelled path published `/bin/dockerd`
		// as belonging to no package while dpkg owns `/usr/bin/dockerd` — the
		// false "installed by hand" this collector exists to avoid. `Canonical`
		// resolves every component inside the audited root (§1.2).
		if canon, err := ctx.Root.Canonical(*target); err == nil {
			target = &canon
		}
	}
	// A process whose executable was replaced on disk keeps that fact whatever
	// the path resolves to now: the running inode is still the old file.
	// Target then says what is at Path today (null: nothing).
	if e.State != stateDeleted {
		e.State = state
	}
	e.Target = target
	e.SymlinkChain = chain
	e.ManagedByAlternatives = alts
	if target != nil {
		e.Location = classify(*target)
	} else {
		e.Location = classify(e.Path)
	}
}

// flattenEntries returns the values sorted by path, which is what makes two
// runs on the same host byte-identical (§1.6).
func flattenEntries(entries map[string]*pathEntry) []pathEntry {
	out := make([]pathEntry, 0, len(entries))
	for _, e := range entries {
		if len(e.Shadowed) > 1 {
			sort.Strings(e.Shadowed)
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// errText renders an error for a sentence without leaking a nested path twice.
func errText(err error) string {
	if err == nil {
		return "unknown error"
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Sprintf("%s: %s", path.Clean(pe.Path), pe.Err)
	}
	return err.Error()
}

// trimDeleted strips the " (deleted)" suffix the kernel appends to the exe of
// a process whose executable was replaced on disk.
func trimDeleted(p string) (string, bool) {
	const suffix = " (deleted)"
	if strings.HasSuffix(p, suffix) {
		return strings.TrimSuffix(p, suffix), true
	}
	return p, false
}
