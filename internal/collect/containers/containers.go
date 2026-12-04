// Package containers publishes the container inventory of SPECS.md §6.18.
//
// It answers the middle of the service-graph cascade: `systemd` starts
// `docker.service`, docker starts the client's containers, and the ones that
// ship an init run services of their own inside. The package publishes four
// things and refuses to merge them:
//
//   - the inventory: which containers exist, under which runtime, with what
//     lifecycle promise (`restart_policy`), which host namespace they share and
//     what they were granted (`security`, `mounts`, `user`);
//   - the daemon: `GET /info`, the one posture fact no container can carry
//     (`name=userns`, `name=rootless`, the daemon's own warnings);
//   - the interior: what a container's own root declares, read through
//     `/proc/<pid>/root` or the graph driver's merged directory, never entered
//     and never executed;
//   - the gap: a runtime that is present and could not be asked is `partial`
//     with the runtime named, because "no containers here" and "I could not see
//     the containers here" are different reports (SPECS.md §1.3).
//
// What it deliberately does not publish: whether a service inside a container is
// running. That lives behind that container's init socket, the engine forces
// RuntimeOnly collectors to `skipped` in `--root`, and the two ways to get it
// are written down in §12 rather than approximated here.
package containers

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/svc"
)

// The published sources of a container row (SPECS.md §6.18). `config` is in the
// closed list and unused in v1: it belongs to the LXC/nspawn ladder §12 defers.
const (
	SourceDockerAPI = "docker_api"
	SourcePodmanAPI = "podman_api"
	SourceCgroup    = "cgroup"
)

// The runtime vocabulary. `unknown` is published when a cgroup names a
// container whose shim no configured artefact identifies; a guess there is the
// wrong positive that sends someone to a server at 3 a.m. (AGENTS rule 7).
const (
	RuntimeDocker     = "docker"
	RuntimePodman     = "podman"
	RuntimeContainerd = "containerd"
	RuntimeCrio       = "crio"
	RuntimeUnknown    = "unknown"
)

// The published container states (SPECS.md §6.18's closed list).
const (
	StateCreated    = "created"
	StateRunning    = "running"
	StatePaused     = "paused"
	StateRestarting = "restarting"
	StateExited     = "exited"
	StateDead       = "dead"
	StateUnknown    = "unknown"
)

// The published health values. `none` means the container declares no
// healthcheck — the daemon omits State.Health in exactly that case — and it is
// an answer, not a gap.
const (
	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"
	HealthStarting  = "starting"
	HealthNone      = "none"
	HealthUnknown   = "unknown"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "containers",
		Summary: "Container inventory: runtime, lifecycle, posture, and what each container declares inside",
		// An image carries no running container, so the collector answers in
		// --root mode with an empty inventory and a note (§6.18, "Offline").
		RuntimeOnly: false,
		// The inventory needs the runtime's socket or group; unprivileged it
		// degrades to permission_denied, which is the coverage matrix's own
		// case (§7).
		Privileged: true,
		Priority:   60,
	}
}

// data is §6.18's payload. Every array is non-nil: an empty inventory and an
// inventory nobody could ask are different answers, and only one of them is
// `ok`.
type data struct {
	Containers []container  `json:"containers"`
	Runtimes   []runtime    `json:"runtimes"`
	Sources    []svc.Source `json:"sources"`
}

// container is one container. Pointer fields are the ones where "the daemon
// said nothing" and "the daemon said zero" are different facts (§1.3).
type container struct {
	ID string `json:"id"`
	// Name is null when the source cannot name it: a cgroup's basename names a
	// container, never its role.
	Name *string `json:"name"`
	// Runtime and Source say who answered. A cgroup-only row is published with
	// SourceCgroup and a null name, image and created_at.
	Runtime string  `json:"runtime"`
	Source  string  `json:"source"`
	Image   *string `json:"image"`
	// Distro is the container's own os-release, read inside its root; null for
	// a distroless image — never the host's identity (§6.3, §6.10).
	Distro *distro `json:"distro"`
	// CreatedAt is creation, not uptime: an image fact, stable across runs.
	CreatedAt *string `json:"created_at"`
	State     string  `json:"state"`
	Health    string  `json:"health"`
	// ExitCode is null while running, never 0.
	ExitCode *int `json:"exit_code"`
	// OOMKilled, RestartCount and RestartMaxRetries are null for a row the
	// kernel named: a zero there would read as "this container was never
	// OOM-killed and never restarted", which nobody observed (§1.3).
	OOMKilled    *bool `json:"oom_killed"`
	RestartCount *int  `json:"restart_count"`
	// RestartPolicy is the container's UnitFileState: without it, "should run
	// and does not" is uncomputable for the client's own workload. Null when
	// the source could not be asked.
	RestartPolicy     *string `json:"restart_policy"`
	RestartMaxRetries *int    `json:"restart_max_retries"`
	// PID is the container's init as the host sees it; null for a stopped
	// container, which is a fact and not a gap.
	PID    *int    `json:"pid"`
	Cgroup *string `json:"cgroup"`
	Ports  []port  `json:"ports"`
	User   user    `json:"user"`

	Mounts     []mount           `json:"mounts"`
	Writable   writable          `json:"writable"`
	Namespaces namespaces        `json:"namespaces"`
	Security   security          `json:"security"`
	Labels     map[string]string `json:"labels"`
	Interior   interior          `json:"interior"`
}

// port is one published mapping. Only bindings the daemon actually publishes
// are listed: a container port with no host binding is not reachable from
// outside, and publishing it as port 0 would invent a number.
type port struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Proto         string `json:"proto"`
}

// user is `Config.User` verbatim and what it resolves to. `raw` empty is the
// OCI default and means uid 0 — an answer written in the format's
// specification, not a guess about the daemon's mood.
type user struct {
	// Raw is Config.User verbatim. Empty is the OCI default and means uid 0;
	// null means nobody asked (a cgroup-only row), which is a different fact.
	Raw *string `json:"raw"`
	// UID and GID are resolved against the container's own /etc/passwd and
	// /etc/group, through `interior`; null when that root was unreadable.
	UID *int `json:"uid"`
	GID *int `json:"gid"`
}

// mount is the container's reach into the host, not a list of paths: Mounts[]
// and HostConfig.Binds merged into one shape, sorted by (destination, source).
type mount struct {
	Type        string   `json:"type"`
	Source      *string  `json:"source"`
	Destination string   `json:"destination"`
	RW          bool     `json:"rw"`
	Propagation *string  `json:"propagation"`
	Driver      *string  `json:"driver"`
	Options     []string `json:"options"`
}

// namespaces is what the container shares with the host, in the runtime's own
// words. Null is the empty or absent field: "this container declares nothing".
type namespaces struct {
	Network *string `json:"network"`
	PID     *string `json:"pid"`
	IPC     *string `json:"ipc"`
	UTS     *string `json:"uts"`
	Cgroup  *string `json:"cgroup"`
	Userns  *string `json:"userns"`
}

// security is the permission set, verbatim: nothing in it is collapsed into a
// verdict, because the consumer that wants the verdict can collapse it and the
// one that wants *which* capability was granted cannot recover it.
type security struct {
	Privileged      bool     `json:"privileged"`
	CapAdd          []string `json:"cap_add"`
	CapDrop         []string `json:"cap_drop"`
	Devices         []device `json:"devices"`
	SecurityOpt     []string `json:"security_opt"`
	AppArmorProfile *string  `json:"apparmor_profile"`
	SeccompProfile  *string  `json:"seccomp_profile"`
	ReadonlyRootfs  bool     `json:"readonly_rootfs"`
}

// device is one host device granted to the container.
type device struct {
	Path        string `json:"path"`
	Permissions string `json:"permissions"`
}

// distro is the container's own distribution identity.
type distro struct {
	ID        string  `json:"id"`
	VersionID *string `json:"version_id"`
}

// The published change kinds. They are the daemon's own enum (0, 1, 2), spelled
// out because a number in an archived audit is a number every consumer has to
// look up. A value outside the enum is published as `unknown`, never dropped:
// the path is still the fact, and the kind we could not name is our gap.
const (
	ChangeModified = "modified"
	ChangeAdded    = "added"
	ChangeDeleted  = "deleted"
	ChangeUnknown  = "unknown"
)

// writable is what a container wrote outside every mount: the size of its write
// layer and the paths that layer holds. Neither half answers the question
// alone — a size ranks the containers, a path names the culprit — and the pair
// is what makes "this container is accumulating state a volume should have
// taken" a measured claim instead of a guess.
//
// A mount is not part of the write layer, so `bytes` is exactly the writes no
// volume took. That is why this is the leak metric and `GraphDriver.Data.WorkDir`
// is not: WorkDir is overlayfs' own scratch directory (copy-up staging, a few
// kilobytes), the layer is `UpperDir`, and on a containerd-snapshotter host
// `GraphDriver.Data` is null altogether — the number is not on disk to measure.
type writable struct {
	// Bytes is SizeRw, the daemon's own count. null when it was not asked (past
	// our budget, a row no API described) or answered without it; any number,
	// zero included, only when the daemon actually counted it — a real host
	// reports one block for a layer that holds nothing.
	Bytes *int64 `json:"bytes"`
	// Paths is the daemon's change list, sorted by (path, kind). Always an
	// array: `outcome` says whether it is the layer's content or an absence,
	// the way `interior.declared` does. A `deleted` entry is an overlay
	// whiteout — an image file masked, not a write — published as it is.
	Paths []change `json:"paths"`
	// Truncated is true when MaxWritablePaths cut Paths: the list is then a
	// lower bound, while the byte count (the daemon's, not ours) is not.
	Truncated bool `json:"truncated"`
	// Outcome is §6.13's vocabulary for the change list: read | absent |
	// denied | failed | unparsable | not_attempted. It describes Paths, not
	// Bytes: a layer whose size was measured and whose listing was refused is
	// `denied` with a non-null `bytes`, and saying either as the other would
	// lose one of the two facts.
	Outcome svc.Outcome `json:"outcome"`
}

// change is one path the container's write layer holds.
type change struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

// interior is what the container's own root declares. It is a declaration and
// an init-system fact; "is it running" is not published here (§6.18, §12).
type interior struct {
	// Source is proc_root | merged_dir | none.
	Source string `json:"source"`
	// Outcome is §6.13's vocabulary: read | absent | denied | unparsable |
	// not_attempted. "This container is distroless and declares nothing" and
	// "I could not look" must stay distinguishable.
	Outcome    svc.Outcome `json:"outcome"`
	InitSystem *string     `json:"init_system"`
	PID1Exe    *string     `json:"pid1_exe"`
	Declared   []declared  `json:"declared"`
	Truncated  bool        `json:"truncated"`
}

// declared is one thing the container's init says should run. It is the
// reduced shape §6.18 publishes — a container's declaration does not need the
// supervisor's `command_exe` or `user`, because its join is the container's own
// package and account tables.
type declared struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Expected bool   `json:"expected"`
}

// runtime is one runtime's presence and, when it answered, its daemon.
type runtime struct {
	Runtime  string `json:"runtime"`
	Detected bool   `json:"detected"`
	// Answered is false when the runtime exists and this version could not ask
	// it: the gap §6.18 is built around.
	Answered       bool    `json:"answered"`
	Socket         *string `json:"socket"`
	Version        *string `json:"version"`
	ContainersSeen int     `json:"containers_seen"`
	Daemon         *daemon `json:"daemon"`
}

// daemon is GET /info, published verbatim. `security_options` in the daemon's
// own order is the only source that answers "is userns remapping on" on a host
// where the flag lives in the unit's ExecStart and no daemon.json exists.
type daemon struct {
	SecurityOptions []string `json:"security_options"`
	IPv4Forwarding  *bool    `json:"ipv4_forwarding"`
	LiveRestore     *bool    `json:"live_restore"`
	LoggingDriver   *string  `json:"logging_driver"`
	Warnings        []string `json:"warnings"`
}

// problem is a reason to downgrade the result from ok to partial. The first one
// carries the error code, the rest become notes, so the local phase branches on
// one code and still sees every cause.
type problem struct {
	code    engine.Code
	message string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	cfg := ctx.Config.Containers

	if ctx.Offline {
		// An image has no socket and no running container. Saying so is the
		// answer; dialing would reach the operator's daemon (SPECS.md §4).
		out := data{
			Containers: []container{},
			Runtimes:   []runtime{},
			Sources:    []svc.Source{},
		}
		return engine.OK(out).WithNote(
			"--root audits a mounted tree: an image carries no running container, so the inventory and the runtime list are empty by construction, not by absence")
	}

	s := &scan{ctx: ctx, cfg: cfg}
	s.run()

	out := data{
		Containers: s.containers,
		Runtimes:   s.runtimes,
		Sources:    s.sources,
	}
	if out.Containers == nil {
		out.Containers = []container{}
	}
	if out.Runtimes == nil {
		out.Runtimes = []runtime{}
	}
	if out.Sources == nil {
		out.Sources = []svc.Source{}
	}
	return s.result(out)
}

// scan carries the state of one audit of this host: what was published, what
// degraded, and the notes that name our own limits.
type scan struct {
	ctx *engine.Context
	cfg config.Containers

	containers []container
	runtimes   []runtime
	sources    []svc.Source

	// answered maps a runtime id to "its API gave us an inventory".
	answered map[string]bool
	// detected maps a runtime id to "an artefact proves it is installed or
	// running". Binary presence alone never degrades the status: every Docker
	// host ships containerd, and an installed runtime holding no container is
	// not a gap (see cgroup.go).
	detected map[string]bool
	// ids are the container ids an API already published, so the cgroup tier
	// does not publish a second row for one container.
	ids map[string]bool
	// usedSockets are the resolved socket paths already dialed: /var/run and
	// /run are one socket, and a host listing both must not get two
	// inventories out of it.
	usedSockets map[string]bool
	// writableScanned counts this audit's write-layer measurements, and
	// writableCut records that the budget ran out, so the cut is named once
	// instead of once per container.
	writableScanned int
	writableCut     bool
	// unsupported are the runtimes whose socket exists and whose API this
	// version does not speak (containerd, cri-o). They are the one case where
	// "no containers" and "containers I could not see" need an argument.
	unsupported []string

	probs []problem
	notes []string
}

func (s *scan) run() {
	s.answered = map[string]bool{}
	s.detected = map[string]bool{}
	s.ids = map[string]bool{}
	s.usedSockets = map[string]bool{}

	s.scanBinaries()
	s.scanUnsupportedSockets()
	s.scanSockets()
	s.scanPerUserSockets()
	// The cgroup tier runs last: it publishes only what no API answered for,
	// and it is what turns a containerd host into anonymous containers rather
	// than into nothing.
	s.scanCgroups()
	s.publishPresence()
	s.blindRuntimes()

	sort.Slice(s.containers, func(i, j int) bool {
		if s.containers[i].Runtime != s.containers[j].Runtime {
			return s.containers[i].Runtime < s.containers[j].Runtime
		}
		return s.containers[i].ID < s.containers[j].ID
	})
	sort.Slice(s.runtimes, func(i, j int) bool { return s.runtimes[i].Runtime < s.runtimes[j].Runtime })

	// sources[] is §6.13's discipline, sorted and deduplicated: two ladders that
	// consult the same path publish one row.
	merged := svc.Merge(svc.Scan{Sources: s.sources, Notes: s.notes})
	s.sources = merged.Sources
	s.notes = merged.Notes
}

// publishPresence gives a row to every runtime an artefact proved is there and
// no API answered: runtimes[] is presence, not inventory (§6.18), and a
// container installed on this host but not answering is exactly what a reader
// needs to see before trusting an empty list.
func (s *scan) publishPresence() {
	known := map[string]bool{}
	for _, r := range s.runtimes {
		known[r.Runtime] = true
	}
	names := make([]string, 0, len(s.detected))
	for name, yes := range s.detected {
		if yes && !known[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		s.finishRuntime(runtime{Runtime: name, Detected: true, Answered: false})
	}
}

// blindRuntimes decides what an unreadable runtime API means (§6.18, the
// silent-absence rule).
//
// A timeout or a failure here would be dishonest in both directions. If the
// cgroup tier already saw the host's containers, or an API answered, then the
// inventory is complete as far as the kernel knows and the socket is transport
// evidence, not a blind spot: every Docker host runs containerd under dockerd,
// and degrading there would make `partial` the normal answer on a healthy host.
// If no API answered and no container was seen at all, then "this runtime holds
// nothing" and "this runtime holds what I cannot see" are the same output —
// and that is exactly the silently-clean audit §6.18 exists to forbid.
func (s *scan) blindRuntimes() {
	if len(s.unsupported) == 0 {
		return
	}
	runtimes := append([]string{}, s.unsupported...)
	sort.Strings(runtimes)
	named := strings.Join(runtimes, ", ")

	answered := false
	for _, v := range s.answered {
		answered = answered || v
	}
	if answered || len(s.containers) > 0 {
		s.note("runtime(s) %s: socket present, no client in this version (SPECS.md §12); their containers appear only when the kernel's cgroup tier can name them", named)
		return
	}
	for _, rt := range runtimes {
		s.prob(engine.CodeIncomplete,
			"runtime %s: socket present but not readable by this version, and no container was seen — an empty inventory here cannot be distinguished from containers we could not see",
			rt)
	}
}

// prob records a reason to be partial.
func (s *scan) prob(code engine.Code, format string, args ...any) {
	s.probs = append(s.probs, problem{code: code, message: fmt.Sprintf(format, args...)})
}

// note records context that carries no code.
func (s *scan) note(format string, args ...any) {
	s.notes = append(s.notes, fmt.Sprintf(format, args...))
}

// addSource records one consulted artefact. Paths are published the way §6.19
// spells them: relative to the audited root, without a leading slash.
func (s *scan) addSource(kind, path string, outcome svc.Outcome, detail *string) {
	s.sources = append(s.sources, svc.Source{
		Source:  kind,
		Path:    strings.TrimPrefix(path, "/"),
		Outcome: outcome,
		Detail:  detail,
	})
}

// result applies §6.18's status rule: the first problem carries the code, the
// rest are notes, and an `ok` over a gap is never produced.
func (s *scan) result(out data) *engine.Result {
	notes := append([]string{}, s.notes...)
	if len(s.probs) == 0 {
		res := engine.OK(out)
		for _, n := range notes {
			res.WithNote(n)
		}
		return res
	}
	first := s.probs[0]
	for _, p := range s.probs[1:] {
		notes = append(notes, p.message)
	}
	res := engine.Partial(first.code, first.message, out)
	for _, n := range notes {
		res.WithNote(n)
	}
	return res
}

// finishRuntime publishes the presence half of one runtime: a runtime with no
// socket is still reported when a binary proves it is installed, and its
// `daemon` is null because nobody asked.
func (s *scan) finishRuntime(row runtime) {
	s.runtimes = append(s.runtimes, row)
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
