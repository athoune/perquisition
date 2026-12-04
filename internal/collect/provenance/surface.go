package provenance

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
)

const (
	// procScanBudget bounds the /proc walk. A legacy host with hundreds of
	// processes must not turn a 15 s collector budget into an unbounded walk
	// (§1.4); the count of pids visited before the deadline is published.
	procScanBudget = 3 * time.Second
	// maxSymlinkHops bounds a symlink chain. update-alternatives uses two or
	// three hops; a longer chain is a loop or a redirection we cannot certify.
	maxSymlinkHops = 12
	// maxShadowDirs bounds the PATH directories used for shadow detection.
	maxShadowDirs = 16
	// maxWalkedFiles bounds the offline surface. The walk is the fallback, not
	// the product: an image with more files than this in its out-of-distro
	// roots is reported as truncated, not scanned for minutes.
	maxWalkedFiles = 5000
	// maxWalkDepth keeps the fallback from becoming a full-disk read.
	maxWalkDepth = 4
	// alternativesDir is where update-alternatives keeps its switches. A
	// chain crossing it means the entry point belongs to no package.
	alternativesDir = "/etc/alternatives"
)

// walkRoots are the directories where a distribution is not supposed to
// install anything (FHS 3.0, ch. 4): what lives there was installed by hand.
var walkRoots = []string{
	"/usr/local/bin",
	"/usr/local/sbin",
	"/usr/local/libexec",
	"/opt",
	"/srv",
	"/home",
	"/root",
}

// walkSkipNames prunes the directories that are not an install but a cache or
// a project checkout. Skipping them is not a judgement, it is a budget.
var walkSkipNames = []string{
	"node_modules", "__pycache__", ".git", ".cache", ".venv", "venv", "site-packages",
}

// surfaceScan is what the process tree contributed: the executable paths it
// names, and the evidence of how far the scan got.
//
// No pid leaves this struct. The identity of a process belongs to §6.17, which
// publishes it with its cgroup (§3.1); here a process is only a way to learn
// which paths are worth attributing.
type surfaceScan struct {
	hits     []surfaceHit
	scanned  int
	denied   int
	kernel   int
	timedOut bool
	err      error
	// foreign counts the paths only a process in another mount namespace
	// named, and shared the paths both a host process and such a process
	// named. Both are reported in a note: the first is a path this collector
	// refuses to attribute, the second is one it attributes to the host while
	// the image runs something else at the same name.
	foreign int
	shared  int
}

// surfaceHit is one distinct executable path, and whether the running inode was
// already gone from it.
//
// fromHost and fromForeign are separate because one string can name two
// different files: `/bin/bash` in a container image and `/bin/bash` on the host
// are not the same inode, and only the second one is the host's.
type surfaceHit struct {
	exe         string
	deleted     bool
	fromHost    bool
	fromForeign bool
}

// mountNamespace returns the identity of a process's mount namespace: the
// kernel prints it as `mnt:[4026531840]`, and that inode number is the identity
// — two processes sharing a namespace print the same string.
//
// This is the inode test the executable itself cannot provide: `fsx` resolves
// `/proc/<pid>/exe` as a *path* inside the audited root (§1.2), so it always
// lands on the host's file and can never show the image's.
func mountNamespace(ctx *engine.Context, proc string) (string, bool) {
	target, err := ctx.Root.Readlink(proc + "/ns/mnt")
	if err != nil || !strings.HasPrefix(target, "mnt:[") {
		return "", false
	}
	return target, true
}

// scanProcesses reads /proc/<pid>/exe for every pid, in ascending order so two
// runs agree (§1.6).
//
// The three failure modes are kept apart because they mean different things: a
// refusal is a coverage gap (non-root), ENOENT is a kernel thread (nothing to
// attribute, not a gap), and the deadline is our own budget.
func scanProcesses(ctx *engine.Context) surfaceScan {
	var surf surfaceScan

	entries, err := ctx.Root.ReadDir("/proc")
	if err != nil {
		surf.err = fmt.Errorf("read /proc: %w", err)
		return surf
	}

	seen := make(map[string]int)
	// The host's namespace is PID 1's, not ours: the probe may run under
	// systemd hardening that gives it a private mount namespace, and comparing
	// every process to our own would then call the whole host foreign.
	hostNS, hostKnown := mountNamespace(ctx, "/proc/1")
	deadline := time.Now().Add(procScanBudget)
	for _, pid := range processIDs(entries) {
		if time.Now().After(deadline) {
			surf.timedOut = true
			break
		}
		surf.scanned++
		base := "/proc/" + strconv.Itoa(pid)

		// A namespace that cannot be read is not evidence of sharing: the
		// process is treated as the host's, which is what every audit did
		// before this test existed. Saying otherwise would turn a non-root
		// refusal into a claim about containers (AGENTS.md rule 8).
		foreign := false
		if hostKnown {
			if ns, ok := mountNamespace(ctx, base); ok {
				foreign = ns != hostNS
			}
		}

		exe, err := ctx.Root.Readlink(base + "/exe")
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				surf.denied++
			} else {
				// Kernel threads have no executable. A process that exited
				// between the listing and the read lands here too, and both
				// are "nothing to attribute" rather than "we were denied".
				surf.kernel++
			}
			continue
		}

		p, deleted := trimDeleted(exe)
		if i, seen := seen[p]; seen {
			// Two processes on one path: the published state is "deleted" if
			// either of them runs an inode that is gone from it.
			h := &surf.hits[i]
			h.deleted = h.deleted || deleted
			if foreign {
				h.fromForeign = true
			} else {
				h.fromHost = true
			}
			continue
		}
		seen[p] = len(surf.hits)
		surf.hits = append(surf.hits, surfaceHit{
			exe: p, deleted: deleted, fromHost: !foreign, fromForeign: foreign,
		})
	}
	// A path is the host's file if any host process runs it: one host process
	// is enough, however many containers run something else at that name.
	for i := range surf.hits {
		h := &surf.hits[i]
		switch {
		case h.fromHost && h.fromForeign:
			surf.shared++
			h.fromForeign = false
		case h.fromForeign:
			surf.foreign++
		}
	}
	return surf
}

// processIDs keeps the numeric directories of /proc, ascending. "self" and
// "thread-self" are symlinks, and a pid of 0 is the kernel.
func processIDs(entries []fs.DirEntry) []int {
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids
}

// walkOutOfDistro is the surface when there is no process tree: an audited
// image (--root), or a /proc the probe cannot read. It answers the offline half
// of the question — what exists outside the package manager — and reports
// truncation instead of pretending to have seen everything.
func walkOutOfDistro(ctx *engine.Context, add func(string)) (int, bool) {
	seen := 0
	truncated := false
	for _, root := range walkRoots {
		remaining := maxWalkedFiles - seen
		if remaining <= 0 {
			// A zero or negative MaxFiles means "unlimited" to fsx.Walk, so it
			// is checked here: a budget that turns into no budget is the one
			// bug every bounded-walk collector eventually has.
			truncated = true
			break
		}
		stats, _ := fsx.Walk(ctx.Root, root, fsx.WalkOptions{
			MaxDepth:  maxWalkDepth,
			MaxFiles:  remaining,
			SkipNames: walkSkipNames,
		}, func(name string, de fs.DirEntry) {
			add(name)
			seen++
		})
		truncated = truncated || stats.Truncated
	}
	return seen, truncated
}

// resolvePath follows the symlink chain of one path inside the audited root.
//
// It returns the final non-symlink file (the thing that actually runs), the
// hops taken, and whether the chain crosses /etc/alternatives. A relative
// target is resolved against its own directory; an absolute one is re-anchored
// at the root by fsx, which is what keeps an absolute link in a mounted image
// from pointing at the operator's disk (§1.2).
func resolvePath(ctx *engine.Context, p string) (state string, target *string, chain []string, alts bool) {
	cur := p
	for hop := 0; hop < maxSymlinkHops; hop++ {
		info, err := ctx.Root.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return stateMissing, nil, chain, alts
			}
			return stateUnreadable, nil, chain, alts
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			t := cur
			return stateOK, &t, chain, alts
		}
		link, err := ctx.Root.Readlink(cur)
		if err != nil {
			return stateUnreadable, nil, chain, alts
		}
		chain = append(chain, cur)
		if strings.HasPrefix(cur, alternativesDir+"/") || strings.HasPrefix(link, alternativesDir) {
			alts = true
		}
		next := link
		if !path.IsAbs(next) {
			next = path.Join(path.Dir(cur), next)
		}
		cur = path.Clean(next)
	}
	// A chain that does not terminate is not a file we can attribute. Saying
	// so is the fact; guessing a hop is not.
	return stateUnreadable, nil, chain, alts
}

// addShadows records the other PATH directories that hold a file of the same
// name as an attributed path. The entry point of the classic finding — a
// hand-installed /usr/local/bin/foo shadowing the packaged /usr/bin/foo — is
// that both are attributed, so the local phase can compare versions.
func addShadows(ctx *engine.Context, entries map[string]*pathEntry) {
	dirs := shadowDirs(ctx)
	if len(dirs) == 0 {
		return
	}
	subjects := make([]*pathEntry, 0, len(entries))
	for _, e := range entries {
		if e.shadowOnly || e.foreign || e.State == stateMissing {
			continue
		}
		subjects = append(subjects, e)
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i].Path < subjects[j].Path })

	for _, e := range subjects {
		base := path.Base(e.Path)
		if base == "" || base == "/" || base == "." {
			continue
		}
		for _, dir := range dirs {
			cand := path.Join(dir, base)
			if cand == e.Path {
				continue
			}
			if _, err := ctx.Root.Lstat(cand); err != nil {
				continue // not there: not a shadow
			}
			shadow, known := entries[cand]
			if !known {
				// The candidate is a subject of its own: it is resolved here,
				// because attribution happens after this pass and an entry
				// added later would carry no target and no owner.
				shadow = &pathEntry{Path: cand, shadowOnly: true}
				resolveEntry(ctx, shadow)
			}
			if sameFile(e, shadow) {
				// One file, two names: `/bin/docker` and `/usr/bin/docker` on a
				// merged-usr host. A shadow is a *competing* file of the same
				// name, and this is not one — publishing it invented an
				// unowned duplicate of every packaged binary on the host.
				continue
			}
			e.Shadowed = append(e.Shadowed, cand)
			if !known {
				entries[cand] = shadow
			}
		}
	}
}

// shadowDirs is the probe's configured PATH: the only list of directories the
// audit already agrees on, and never the operator's inherited one.
func shadowDirs(ctx *engine.Context) []string {
	seen := map[string]bool{}
	var out []string
	for _, dir := range ctx.Config.Exec.Path {
		if !path.IsAbs(dir) || seen[dir] {
			continue
		}
		seen[dir] = true
		out = append(out, dir)
		if len(out) == maxShadowDirs {
			break
		}
	}
	return out
}

// Location classes. Closed vocabulary: Phase 2 cross-tabulates owner against
// location, so a new class is a schema decision.
const (
	locationDistro    = "distro"
	locationUsrLocal  = "usr_local"
	locationOpt       = "opt"
	locationHome      = "home"
	locationSrv       = "srv"
	locationSnap      = "snap"
	locationFlatpak   = "flatpak"
	locationNix       = "nix"
	locationContainer = "container_overlay"
	locationTmp       = "tmp"
	locationVar       = "var"
	locationOther     = "other"
)

// classify maps a path onto its directory class. The order matters: the
// specific roots are tested before /var and before the distro prefixes.
func classify(p string) string {
	if containerOverlay(p) {
		return locationContainer
	}
	switch {
	case strings.HasPrefix(p, "/snap/"),
		strings.HasPrefix(p, "/var/lib/snapd/snap/"):
		return locationSnap
	case strings.HasPrefix(p, "/nix/store/"):
		return locationNix
	case strings.HasPrefix(p, "/var/lib/flatpak/"),
		strings.HasPrefix(p, "/app/"):
		return locationFlatpak
	case strings.HasPrefix(p, "/usr/local/"):
		return locationUsrLocal
	case strings.HasPrefix(p, "/opt/"):
		return locationOpt
	case strings.HasPrefix(p, "/home/"), strings.HasPrefix(p, "/root/"):
		return locationHome
	case strings.HasPrefix(p, "/srv/"):
		return locationSrv
	case strings.HasPrefix(p, "/tmp/"),
		strings.HasPrefix(p, "/var/tmp/"),
		strings.HasPrefix(p, "/dev/shm/"):
		return locationTmp
	case strings.HasPrefix(p, "/var/"):
		return locationVar
	case strings.HasPrefix(p, "/usr/bin/"),
		strings.HasPrefix(p, "/usr/sbin/"),
		strings.HasPrefix(p, "/usr/lib/"),
		strings.HasPrefix(p, "/usr/lib32/"),
		strings.HasPrefix(p, "/usr/lib64/"),
		strings.HasPrefix(p, "/usr/libexec/"),
		strings.HasPrefix(p, "/usr/share/"),
		strings.HasPrefix(p, "/bin/"),
		strings.HasPrefix(p, "/sbin/"),
		strings.HasPrefix(p, "/lib/"),
		strings.HasPrefix(p, "/lib32/"),
		strings.HasPrefix(p, "/lib64/"):
		return locationDistro
	}
	return locationOther
}

// containerOverlay reports whether a path belongs to a container image layer
// rather than to the host. On an overlay2 host, /proc/<pid>/exe of a
// containerized process resolves to /var/lib/docker/overlay2/<id>/merged/...,
// and under containerd to .../snapshots/<n>/fs/... — paths the *host's*
// package databases do not describe: the owner is the image's database, which
// `packages` reads through the Docker API (§6.10).
func containerOverlay(p string) bool {
	// Everything under these roots is image or sandbox content; nothing on the
	// host lives there.
	if strings.HasPrefix(p, "/var/lib/containerd/") || strings.HasPrefix(p, "/run/containerd/") {
		return true
	}
	// /var/lib/docker also holds volumes and the daemon's own state, so the
	// merged root is what identifies an image, not the prefix alone.
	if strings.HasPrefix(p, "/var/lib/docker/") || strings.HasPrefix(p, "/var/lib/kubelet/") {
		return strings.Contains(p, "/merged/")
	}
	return false
}

// sameFile reports that two entries resolved to the same file. Both targets are
// canonical by the time shadows are computed, so one string comparison is
// enough; a nil target means the path could not be resolved, and an unknown
// answer is not "the same file".
func sameFile(a, b *pathEntry) bool {
	return a.Target != nil && b.Target != nil && *a.Target == *b.Target
}
