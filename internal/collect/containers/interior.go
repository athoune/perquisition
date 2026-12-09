package containers

import (
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/svc"
)

// The interior (§6.18): reading a container's own root without entering it.
//
// /proc/<pid>/root is the container's mount-namespace root and the graph
// driver's MergedDir is the same tree on disk; both are structurally identical
// to the directory --root accepts, so the whole thing is a second Root and the
// declaration ladders of internal/svc run against it unchanged. No exec, no
// write, no nsenter.
//
// The merged directory wins when it exists, because it does not depend on the
// container running: a stopped container's root is still on disk, and asking
// /proc for it would answer `absent` about a container that simply is not up.
const (
	interiorProcRoot   = "proc_root"
	interiorMergedDir  = "merged_dir"
	interiorNone       = "none"
	interiorPasswdSize = 256 << 10
)

// interior fills the interior block, the container's own distro and the
// resolution of its declared user. Every cause of failure lands in
// interior.Outcome: "distroless and declares nothing" and "I could not look"
// are different facts (§6.13's vocabulary).
func (s *scan) interior(c *container, merged, short string) {
	dir, source, rel := s.interiorDir(c, merged)
	c.Interior.Source = source
	if dir == "" {
		c.Interior.Outcome = svc.OutcomeAbsent
		// No root to resolve a name against, but a numeric uid:gid needs no
		// root: it is written, not looked up.
		c.User.UID, c.User.GID = resolveUser(nil, deref(c.User.Raw))
		return
	}

	root, err := fsx.Open(dir)
	if err != nil {
		c.Interior.Outcome = svc.OutcomeOf(err)
		// Nothing to resolve a *name* against, but a numeric user needs no
		// root: it is written in the declaration, not looked up.
		c.User.UID, c.User.GID = resolveUser(nil, deref(c.User.Raw))
		s.addSource("file", rel, c.Interior.Outcome, strPtr("container "+short+": "+err.Error()))
		if c.Interior.Outcome == svc.OutcomeDenied {
			s.prob(engine.CodeIncomplete,
				"container %s: its root (%s) could not be read, so what it declares inside is unknown", short, rel)
		}
		return
	}
	defer func() { _ = root.Close() }()
	s.addSource("file", rel, svc.OutcomeRead, nil)

	sub := subContext(s.ctx, root)

	// PID 1 of that root: the container's init, and the strongest init-system
	// evidence there is. A merged directory has no /proc, so the artifact
	// fallback answers, which is the same ladder `init` (§5) walks.
	var comm *string
	if raw, _, err := root.ReadFileLimited("/proc/1/comm", 256); err == nil {
		name := strings.TrimSpace(string(raw))
		if name != "" {
			comm = &name
		}
	}
	var signals []string
	initSystem := svc.InitSystem(sub, comm, &signals)
	c.Interior.InitSystem = strPtr(initSystem)
	if exe, err := root.Readlink("/proc/1/exe"); err == nil {
		c.Interior.PID1Exe = &exe
	}

	declared, truncated, outcome := declaredFrom(sub)
	c.Interior.Declared = declared
	c.Interior.Truncated = truncated
	c.Interior.Outcome = outcome

	c.Distro = readDistro(root)
	uid, gid := resolveUser(root, deref(c.User.Raw))
	c.User.UID = uid
	c.User.GID = gid
}

// interiorDir picks the root to read: the graph driver's merged directory when
// the daemon reported one, /proc/<pid>/root otherwise, and nothing for a stopped
// container with no merged directory (a fact, not a gap).
func (s *scan) interiorDir(c *container, merged string) (dir, source, rel string) {
	if merged != "" {
		return filepath.Join(s.ctx.Root.Dir(), filepath.FromSlash(merged)), interiorMergedDir, strings.TrimPrefix(merged, "/")
	}
	if c.PID == nil {
		return "", interiorNone, ""
	}
	rel = "proc/" + strconv.Itoa(*c.PID) + "/root"
	return filepath.Join(s.ctx.Root.Dir(), filepath.FromSlash(rel)), interiorProcRoot, rel
}

// declaredFrom runs every declaration ladder of internal/svc against the
// container's root and reduces them to §6.18's three fields.
//
// The outcome is the ladder's answer as a whole: `read` when at least one
// manager's configuration answered, `denied` when one refused, `absent` when
// nothing is declared (a distroless image). A budget cut is `truncated`, named
// as ours, and never silently short.
func declaredFrom(sub *engine.Context) ([]declared, bool, svc.Outcome) {
	out := make([]declared, 0, 32)
	truncated := false
	denied := false
	read := false

	runlevels, err := svc.ScanRunlevels(sub)
	if err == nil {
		read = true
		for name := range runlevels.Enabled {
			out = append(out, declared{Name: name, Kind: "openrc", Expected: true})
		}
		truncated = truncated || runlevels.Truncated
	} else if errors.Is(err, fs.ErrPermission) {
		denied = true
	}

	units := svc.ScanUnitFiles(sub)
	if units.Stats.Files > 0 || len(units.Stats.Dirs) > 0 {
		read = true
	}
	truncated = truncated || units.Stats.Truncated
	if units.Stats.Unreadable > 0 {
		denied = true
	}
	for name := range units.Enabled {
		out = append(out, declared{Name: name, Kind: "systemd", Expected: true})
	}

	ladders := svc.Merge(svc.S6(sub), svc.Runit(sub), svc.Dinit(sub), svc.Supervisord(sub))
	for _, in := range ladders.Instances {
		switch in.Outcome {
		case svc.OutcomeRead:
			read = true
		case svc.OutcomeDenied:
			denied = true
		}
		for _, p := range in.Declared {
			out = append(out, declared{Name: p.Name, Kind: in.Kind, Expected: p.Expected})
		}
	}
	truncated = truncated || ladders.Truncated

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})

	switch {
	case denied:
		return out, truncated, svc.OutcomeDenied
	case read:
		return out, truncated, svc.OutcomeRead
	default:
		return out, truncated, svc.OutcomeAbsent
	}
}

// subContext is the same audit, pointed at another root. It is how one set of
// declaration ladders answers for a host and for each of its containers without
// a second implementation (§6.18, "Extraction before the third caller").
func subContext(ctx *engine.Context, root *fsx.Root) *engine.Context {
	return &engine.Context{
		Context:  ctx.Context,
		Root:     root,
		Offline:  false,
		Exec:     ctx.Exec,
		Config:   ctx.Config,
		Sample:   0,
		Log:      ctx.Log,
		Facts:    ctx.Facts,
		RawPkgDB: false,
	}
}

// osReleaseCandidates is §6.3's order, inside the container's root: /etc is
// usually a symlink, /usr/lib for merged-usr images that ship no /etc at all.
// fsx's chroot semantics re-anchor an absolute symlink at the container's root,
// which is exactly the container's own path — the host is never consulted.
var osReleaseCandidates = []string{"/etc/os-release", "/usr/lib/os-release"}

// osReleaseBytes caps the read. An os-release over that is a damaged file, not
// a distro, so it yields null rather than a half-parsed identity.
const osReleaseBytes = 64 << 10

// readDistro returns the container's own distribution identity, or nil. nil is
// a fact to report (distroless, scratch), never a gap to fill with the host's.
func readDistro(root *fsx.Root) *distro {
	for _, rel := range osReleaseCandidates {
		raw, truncated, err := root.ReadFileLimited(rel, osReleaseBytes)
		if err != nil || truncated {
			continue
		}
		id, version := parseOSRelease(raw)
		if id == "" {
			continue
		}
		d := &distro{ID: id}
		if version != "" {
			d.VersionID = &version
		}
		return d
	}
	return nil
}

// parseOSRelease extracts ID and VERSION_ID. The format is frozen (key=value,
// '#' comments, optional quotes) and only two keys are read: the distribution
// collector owns the host's fallback chain and its full vocabulary (§6.3), and
// a collector may not import another collector's package.
func parseOSRelease(raw []byte) (id, version string) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ID":
			id = unquote(strings.TrimSpace(val))
		case "VERSION_ID":
			version = unquote(strings.TrimSpace(val))
		}
	}
	return id, version
}

// unquote strips one matching pair of quotes. Escapes are not unescaped: ID and
// VERSION_ID are defined without them, and rewriting a value the image wrote
// would be inventing one.
func unquote(v string) string {
	if len(v) >= 2 {
		if q := v[0]; (q == '"' || q == '\'') && v[len(v)-1] == q {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// resolveUser turns Config.User into a uid and a gid.
//
// An empty raw is the OCI default and means uid 0: that is a fact written in
// the format's specification, so it is the one place this collector reads a
// default as an answer. Everything else is resolved against the container's own
// /etc/passwd and /etc/group; when that root cannot answer, the value is null
// and interior.outcome names the cause — never 0, never guessed.
func resolveUser(root *fsx.Root, raw string) (uid, gid *int) {
	if raw == "" {
		zero := 0
		return &zero, &zero
	}
	userPart, groupPart, hasGroup := strings.Cut(raw, ":")

	// A nil root is "there is no /proc/<pid>/root and no merged directory":
	// numbers still resolve, names do not, and null is the honest answer.
	var passwd passwdTable
	var passwdErr error
	if root != nil {
		passwd, passwdErr = readPasswd(root)
	}
	if n, err := strconv.Atoi(userPart); err == nil {
		uid = &n
		// A numeric user names no group. When passwd knows that uid, its primary
		// group is what the runtime uses; when it does not, the group is
		// genuinely unspecified and stays null.
		if entry, ok := passwd.byUID(n); ok {
			group := entry.gid
			gid = &group
		}
	} else if entry, ok := passwd.byName(userPart); ok {
		u := entry.uid
		uid = &u
		group := entry.gid
		gid = &group
	} else if passwdErr != nil {
		// The root could not answer at all: null, with interior.outcome saying
		// why. An unresolvable name on a readable file is a different fact and
		// also null.
		return nil, nil
	}

	if !hasGroup {
		return uid, gid
	}
	if n, err := strconv.Atoi(groupPart); err == nil {
		return uid, &n
	}
	if root == nil {
		return uid, gid
	}
	groups, err := readGroup(root)
	if err != nil {
		return uid, gid
	}
	if n, ok := groups[groupPart]; ok {
		return uid, &n
	}
	return uid, gid
}

type passwdEntry struct {
	uid int
	gid int
}

type passwdTable struct {
	byNameIdx map[string]passwdEntry
	byUIDIdx  map[int]passwdEntry
}

func (p passwdTable) byName(name string) (passwdEntry, bool) {
	e, ok := p.byNameIdx[name]
	return e, ok
}

func (p passwdTable) byUID(uid int) (passwdEntry, bool) {
	e, ok := p.byUIDIdx[uid]
	return e, ok
}

// readPasswd parses the container's /etc/passwd. An unreadable file is an
// error: the caller publishes null rather than a guess.
func readPasswd(root *fsx.Root) (passwdTable, error) {
	raw, _, err := root.ReadFileLimited("/etc/passwd", interiorPasswdSize)
	if err != nil {
		return passwdTable{}, err
	}
	t := passwdTable{byNameIdx: map[string]passwdEntry{}, byUIDIdx: map[int]passwdEntry{}}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		uid, err1 := strconv.Atoi(fields[2])
		gid, err2 := strconv.Atoi(fields[3])
		if err1 != nil || err2 != nil {
			continue
		}
		t.byNameIdx[fields[0]] = passwdEntry{uid: uid, gid: gid}
		if _, dup := t.byUIDIdx[uid]; !dup {
			t.byUIDIdx[uid] = passwdEntry{uid: uid, gid: gid}
		}
	}
	return t, nil
}

// readGroup parses /etc/group into name → gid.
func readGroup(root *fsx.Root) (map[string]int, error) {
	raw, _, err := root.ReadFileLimited("/etc/group", interiorPasswdSize)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.SplitN(line, ":", 4)
		if len(fields) < 3 {
			continue
		}
		gid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		out[fields[0]] = gid
	}
	return out, nil
}
