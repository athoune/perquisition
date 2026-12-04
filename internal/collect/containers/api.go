package containers

import (
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/dockerapi"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/svc"
)

// The subset of GET /containers/json this collector reads. The list is the
// membership; everything about the container comes from the inspect call,
// because the list response is a summary and a summary is not a posture.
type apiEntry struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

// apiInspect is the subset of GET /containers/{id}/json §6.18 publishes. Every
// field here is copied, never interpreted: the interpretation belongs to
// whoever reads the audit, and this collector's job is to stop discarding what
// the daemon already sent.
type apiInspect struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	// Created is RFC3339 and an image fact: age is a clock, creation is not.
	Created string `json:"Created"`
	State   struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		Paused     bool   `json:"Paused"`
		Restarting bool   `json:"Restarting"`
		OOMKilled  bool   `json:"OOMKilled"`
		Dead       bool   `json:"Dead"`
		Pid        int    `json:"Pid"`
		ExitCode   int    `json:"ExitCode"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		User   string            `json:"User"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		RestartPolicy struct {
			Name              string `json:"Name"`
			MaximumRetryCount int    `json:"MaximumRetryCount"`
		} `json:"RestartPolicy"`
		Privileged     bool     `json:"Privileged"`
		CapAdd         []string `json:"CapAdd"`
		CapDrop        []string `json:"CapDrop"`
		SecurityOpt    []string `json:"SecurityOpt"`
		ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
		Devices        []struct {
			PathOnHost        string `json:"PathOnHost"`
			CgroupPermissions string `json:"CgroupPermissions"`
		} `json:"Devices"`
		NetworkMode    string `json:"NetworkMode"`
		PidMode        string `json:"PidMode"`
		IpcMode        string `json:"IpcMode"`
		UTSMode        string `json:"UTSMode"`
		CgroupnsMode   string `json:"CgroupnsMode"`
		UsernsMode     string `json:"UsernsMode"`
		SeccompProfile string `json:"SeccompProfile"`
		// Binds is the legacy -v syntax: the only place a bind's read/write
		// mode is spelled when the mount has no Options block.
		Binds []string `json:"Binds"`
		// Mounts is the structured --mount syntax, and the only place a
		// volume's driver options (device=/, o=bind) are published.
		Mounts []struct {
			Type   string `json:"Type"`
			Target string `json:"Target"`
			Source string `json:"Source"`
			// ReadOnly is spelled `ReadOnly` by the API, `RW` by Mounts[].
			ReadOnly      bool `json:"ReadOnly"`
			VolumeOptions *struct {
				DriverConfig *struct {
					Options map[string]string `json:"Options"`
				} `json:"DriverConfig"`
			} `json:"VolumeOptions"`
		} `json:"Mounts"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Driver      string `json:"Driver"`
		Mode        string `json:"Mode"`
		RW          bool   `json:"RW"`
		Propagation string `json:"Propagation"`
	} `json:"Mounts"`
	GraphDriver struct {
		Data map[string]string `json:"Data"`
	} `json:"GraphDriver"`
	// SizeRw is the write layer's size, which the daemon only computes when
	// the call carries ?size=1 — hence a pointer: without the switch the field
	// is absent, and "not measured" must not decode as "empty layer".
	SizeRw          *int64 `json:"SizeRw"`
	RestartCount    int    `json:"RestartCount"`
	AppArmorProfile string `json:"AppArmorProfile"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

// apiVersion is GET /version. Podman answers on the same endpoint and names
// itself in Components; Docker names "Engine". That is the only reliable way to
// tell the two apart without trusting the socket's path.
type apiVersion struct {
	Version    string `json:"Version"`
	Components []struct {
		Name string `json:"Name"`
	} `json:"Components"`
}

// apiInfo is GET /info, published verbatim.
type apiInfo struct {
	SecurityOptions    []string `json:"SecurityOptions"`
	IPv4Forwarding     *bool    `json:"IPv4Forwarding"`
	LiveRestoreEnabled *bool    `json:"LiveRestoreEnabled"`
	LoggingDriver      *string  `json:"LoggingDriver"`
	Warnings           []string `json:"Warnings"`
}

// scanSockets walks the configured socket ladder in order. A socket that exists
// and refuses is a permission problem (the coverage matrix's non-root case); a
// socket that exists with no daemon behind it is a note, because a stale file
// after an upgrade says nothing about this host's containers.
func (s *scan) scanSockets() {
	// One socket, two spellings: /var/run is a symlink to /run on every
	// systemd host, and the configured ladder carries both paths. Dialing the
	// same daemon twice published every container twice, under two identical
	// runtime rows (measured on a real host: 12 rows for 6 containers). The
	// resolved path is the identity, the way supervisors already treats its
	// /var/run markers.
	for _, rel := range s.cfg.Sockets {
		if s.ctx.Err() != nil {
			s.note("container inventory stopped: collector deadline reached")
			return
		}
		s.oneSocket(rel)
	}
}

// scanPerUserSockets enumerates /run/user/<uid>/podman/podman.sock. One account
// cannot read another's socket, and that refusal is a fact to publish with the
// uid named rather than a reason to stop looking.
func (s *scan) scanPerUserSockets() {
	if len(s.cfg.UserSocketDirs) == 0 {
		return
	}
	for _, dir := range s.cfg.UserSocketDirs {
		entries, err := s.ctx.Root.ReadDir(dir)
		if err != nil {
			s.addSource("socket", dir, svc.OutcomeOf(err), nil)
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if _, err := strconv.Atoi(e.Name()); err == nil {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, uid := range names {
			if s.ctx.Err() != nil {
				return
			}
			s.oneSocket(strings.TrimSuffix(dir, "/") + "/" + uid + "/" + s.cfg.UserSocketPath)
		}
	}
}

// oneSocket probes one configured socket and, when it answers, takes its
// inventory. Everything it learns lands in sources[] with an outcome.
func (s *scan) oneSocket(rel string) {
	addr := filepath.Join(s.ctx.Root.Dir(), filepath.FromSlash(rel))

	// A socket is stat-able even when nobody may connect to it, and "the file is
	// not there" must not be reported as "the daemon refused".
	if _, err := s.ctx.Root.Stat(rel); err != nil {
		s.addSource("socket", rel, svc.OutcomeOf(err), nil)
		return
	}

	if err := dockerapi.Probe(addr); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			// The coverage matrix's non-root case: the socket is there, this
			// process may not open it, and that is a gap rather than a
			// property of the host (§6.18, "Non-root").
			s.prob(engine.CodePermission, "container socket %s: permission denied", rel)
			s.addSource("socket", rel, svc.OutcomeDenied, strPtr(err.Error()))
			s.detected[guessRuntime(rel)] = true
			return
		}
		// A path that is not a socket, or a socket file with no daemon behind
		// it (stale after an upgrade): nothing to inventory and nothing
		// missing either — the same answer `packages` gives the same file.
		s.note("container socket %s: %s", rel, err)
		s.addSource("socket", rel, svc.OutcomeFailed, strPtr(err.Error()))
		return
	}

	// The resolved path is the identity: a second entry reaching the same socket
	// is a second spelling, not a second daemon.
	if canon, err := s.ctx.Root.Canonical(rel); err == nil {
		if s.usedSockets[canon] {
			s.addSource("socket", rel, svc.OutcomeRead,
				strPtr("same socket as an earlier entry once resolved: not dialed twice"))
			return
		}
		s.usedSockets[canon] = true
	}

	client := dockerapi.Dial(addr, dockerapi.Options{
		Timeout:     dockerapi.TimeoutFor(s.ctx, s.cfg.Budget.RequestTimeout.Std()),
		MaxResponse: s.cfg.Budget.MaxResponseBytes,
	})
	defer client.Close()

	s.inventoryFrom(rel, client)
}

// inventoryFrom asks one answering runtime for its containers, its version and
// its daemon.
func (s *scan) inventoryFrom(rel string, client *dockerapi.Client) {
	runtimeID, version := s.identify(rel, client)

	var entries []apiEntry
	if err := client.GetJSON(s.ctx, "/containers/json?all=true", &entries); err != nil {
		s.addSource("socket", rel, outcomeOfAPI(err), strPtr(err.Error()))
		s.prob(apiCode(err), "runtime %s (%s): %s", runtimeID, rel, apiFailure(err))
		s.detected[runtimeID] = true
		s.finishRuntime(runtime{Runtime: runtimeID, Detected: true, Answered: false, Socket: strPtr(rel), Version: version})
		return
	}
	s.addSource("socket", rel, svc.OutcomeRead, nil)
	s.detected[runtimeID] = true
	s.answered[runtimeID] = true

	// The daemon's order is its own business: sort before the budget so two runs
	// keep the same subset and the output is byte-stable (§1.6).
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	seen := len(entries)
	if seen > s.cfg.Budget.MaxContainers {
		s.prob(engine.CodeBudget,
			"runtime %s: %d containers, only the first %d inventoried (our cap)",
			runtimeID, seen, s.cfg.Budget.MaxContainers)
		entries = entries[:s.cfg.Budget.MaxContainers]
	}

	source := SourceDockerAPI
	if runtimeID == RuntimePodman {
		source = SourcePodmanAPI
	}
	for _, e := range entries {
		if s.ctx.Err() != nil {
			s.note("container inspection stopped: collector deadline reached (the inventory is a lower bound, and the cut is ours)")
			break
		}
		s.oneContainer(source, runtimeID, client, e)
	}

	daemon := s.daemon(rel, runtimeID, client)
	s.finishRuntime(runtime{
		Runtime:        runtimeID,
		Detected:       true,
		Answered:       true,
		Socket:         strPtr(rel),
		Version:        version,
		ContainersSeen: seen,
		Daemon:         daemon,
	})
}

// identify asks /version who is on the socket. Podman names itself in
// Components. When /version does not answer, the runtime is named after the
// socket path and a note says so: publishing "docker" silently on a podman host
// would be the wrong positive of AGENTS rule 7, and naming nothing loses the row.
func (s *scan) identify(rel string, client *dockerapi.Client) (string, *string) {
	var v apiVersion
	if err := client.GetJSON(s.ctx, "/version", &v); err != nil {
		runtimeID := guessRuntime(rel)
		s.note("runtime on %s identified by its socket path (%s): /version did not answer, so the name is not the daemon's own",
			rel, runtimeID)
		return runtimeID, nil
	}
	for _, c := range v.Components {
		if strings.EqualFold(c.Name, "Podman Engine") {
			return RuntimePodman, strPtr(v.Version)
		}
	}
	return RuntimeDocker, strPtr(v.Version)
}

// daemon asks /info. A refusal leaves `daemon: null` and degrades the result:
// an unanswered `userns` question must not read as a configured one.
func (s *scan) daemon(rel, runtimeID string, client *dockerapi.Client) *daemon {
	var info apiInfo
	if err := client.GetJSON(s.ctx, "/info", &info); err != nil {
		// The gap is published where a reader looks for consulted artefacts:
		// the inventory is intact, the daemon's posture is not.
		s.addSource("api", "GET /info", outcomeOfAPI(err),
			strPtr("runtime "+runtimeID+": "+err.Error()))
		s.prob(engine.CodeIncomplete,
			"runtime %s (%s): GET /info did not answer, so the daemon's posture (user namespaces, rootless, warnings) is unknown: %s",
			runtimeID, rel, err)
		return nil
	}
	warnings := info.Warnings
	if len(warnings) > s.cfg.Budget.MaxWarnings {
		s.note("runtime %s: %d daemon warnings, only the first %d published (our cap)",
			runtimeID, len(warnings), s.cfg.Budget.MaxWarnings)
		warnings = warnings[:s.cfg.Budget.MaxWarnings]
	}
	opts := info.SecurityOptions
	if opts == nil {
		opts = []string{}
	}
	if warnings == nil {
		warnings = []string{}
	}
	return &daemon{
		SecurityOptions: opts,
		IPv4Forwarding:  info.IPv4Forwarding,
		LiveRestore:     info.LiveRestoreEnabled,
		LoggingDriver:   info.LoggingDriver,
		Warnings:        warnings,
	}
}

// oneContainer inspects one container and publishes it. An inspect failure
// keeps the row the list already gave us, with its id and its runtime, and
// degrades the result: a container we know exists and could not describe is
// incomplete data, not an absent container.
func (s *scan) oneContainer(source, runtimeID string, client *dockerapi.Client, e apiEntry) {
	full := e.ID
	if s.ids[full] {
		// Two runtimes naming one container is possible (a shared engine);
		// one fact, one row.
		return
	}
	s.ids[full] = true
	short := shortID(full)

	row := container{
		ID:      full,
		Name:    firstNonEmpty(nameFromNames(e.Names), nil),
		Runtime: runtimeID,
		Source:  source,
		Image:   strOrNil(e.Image),
		State:   stateFromAPI(e.State),
		Health:  HealthUnknown,
		Ports:   []port{},
		Mounts:  []mount{},
		User:    user{},
		// An inspect that never answers leaves this at not_attempted: the
		// layer was not looked at, which the existing problem already names.
		Writable: writable{Paths: []change{}, Outcome: svc.OutcomeNotAttempted},
		Labels:   map[string]string{},
		Interior: interior{
			Outcome:  svc.OutcomeNotAttempted,
			Declared: []declared{},
		},
		Security: security{
			CapAdd:      []string{},
			CapDrop:     []string{},
			Devices:     []device{},
			SecurityOpt: []string{},
		},
	}

	// ?size=1 is the only switch that makes the daemon compute SizeRw, and it
	// makes it walk the container's write layer. The measurement is therefore
	// budgeted per audit, before the call, so the cut falls on a container we
	// name rather than on the whole inventory.
	measure := s.writableScan()
	path := "/containers/" + e.ID + "/json"
	if measure {
		path += "?size=1"
	}

	var insp apiInspect
	if err := client.GetJSON(s.ctx, path, &insp); err != nil {
		s.prob(apiCode(err), "container %s: inspect did not answer, so its posture is unknown: %s", short, apiFailure(err))
		s.containers = append(s.containers, row)
		return
	}

	row.Name = firstNonEmpty(strings.TrimPrefix(insp.Name, "/"), nil)
	row.Image = strOrNil(insp.Config.Image)
	row.CreatedAt = strOrNil(insp.Created)
	// Config.User verbatim, empty included: "" is the OCI default and an
	// answer, so it is published as the empty string and never as null.
	raw := insp.Config.User
	row.User.Raw = &raw
	row.State = stateFromInspect(insp)
	row.Health = healthFromInspect(insp)
	restarts := insp.RestartCount
	row.RestartCount = &restarts
	oom := insp.State.OOMKilled
	row.OOMKilled = &oom

	if insp.State.Running {
		// A running container has not exited: 0 here would read as a clean run
		// in every consumer's grouping.
		row.ExitCode = nil
	} else {
		exit := insp.State.ExitCode
		row.ExitCode = &exit
	}

	// The restart policy is the container's UnitFileState. The API spells "no
	// policy" as "" or "no"; both mean the same promise, and the daemon's own
	// word is the one published.
	policy := insp.HostConfig.RestartPolicy.Name
	if policy == "" {
		policy = "no"
	}
	row.RestartPolicy = strPtr(policy)
	retries := insp.HostConfig.RestartPolicy.MaximumRetryCount
	row.RestartMaxRetries = &retries

	if insp.State.Pid > 0 {
		pid := insp.State.Pid
		row.PID = &pid
		if cg, ok := s.cgroupOf(pid); ok {
			row.Cgroup = strPtr(cg)
		}
	}

	row.Ports = s.ports(insp, full)
	row.Labels = s.labels(insp.Config.Labels, full)
	row.Mounts = s.mounts(insp, full)
	row.Namespaces = namespacesOf(insp)
	row.Security = securityOf(insp)

	merged := insp.GraphDriver.Data["MergedDir"]
	s.interior(&row, merged, short)
	row.Writable = s.writable(measure, insp, client, full, short)

	s.containers = append(s.containers, row)
}

// writableScan takes one slot of the write-layer budget and answers whether this
// container's layer is walked. The inventory loop is sorted by id, so two runs
// measure the same subset (§1.6); the cut is named once, and as ours.
func (s *scan) writableScan() bool {
	if s.writableScanned >= s.cfg.Budget.MaxWritableScans {
		if !s.writableCut {
			s.writableCut = true
			s.note("our write-layer budget is %d containers: past it, `writable.bytes` stays null because measuring means a daemon walk of the layer per container (a cost we imposed, not a limit of the host)",
				s.cfg.Budget.MaxWritableScans)
		}
		return false
	}
	s.writableScanned++
	return true
}

// writable publishes the container's write layer: how many bytes it holds, and
// what those bytes are. Both calls are the daemon walking the same layer, so
// both are gated by the same budget slot.
//
// A failure to list the changes does not retract the size: the two are separate
// facts, and `outcome` describes the list while `bytes` stands on its own.
func (s *scan) writable(asked bool, insp apiInspect, client *dockerapi.Client, id, short string) writable {
	out := writable{Paths: []change{}, Outcome: svc.OutcomeNotAttempted}
	if !asked {
		return out
	}
	if insp.SizeRw == nil {
		// We asked for the size and the daemon answered the inspect without it.
		// That is a gap in the answer, and reading it as an empty layer would
		// be the wrong positive of AGENTS rule 7: it degrades the result and
		// names what did not arrive.
		out.Outcome = svc.OutcomeFailed
		s.prob(engine.CodeIncomplete,
			"container %s: the daemon answered inspect without SizeRw despite size=1, so what it wrote outside its mounts is unknown", short)
		return out
	}
	size := *insp.SizeRw
	out.Bytes = &size

	var raw []struct {
		Path string `json:"Path"`
		Kind int    `json:"Kind"`
	}
	if err := client.GetJSON(s.ctx, "/containers/"+id+"/changes", &raw); err != nil {
		// A size with no paths is half the answer this collector promises, so
		// the result degrades the way a denied interior does: the bytes are
		// still published, and the gap is named.
		out.Outcome = outcomeOfAPI(err)
		s.prob(engine.CodeIncomplete,
			"container %s: /changes did not answer, so its %d bytes are published without the paths that hold them: %s",
			short, size, apiFailure(err))
		return out
	}

	out.Outcome = svc.OutcomeRead
	out.Paths = make([]change, 0, len(raw))
	for _, c := range raw {
		out.Paths = append(out.Paths, change{Path: c.Path, Kind: changeKind(c.Kind)})
	}
	// The daemon's order is its own business: sort before the budget so two
	// runs keep the same subset and the output is byte-stable (§1.6).
	sort.Slice(out.Paths, func(i, j int) bool {
		if out.Paths[i].Path != out.Paths[j].Path {
			return out.Paths[i].Path < out.Paths[j].Path
		}
		return out.Paths[i].Kind < out.Paths[j].Kind
	})
	if len(out.Paths) > s.cfg.Budget.MaxWritablePaths {
		s.prob(engine.CodeBudget, "container %s: %d changed paths in its write layer, only the first %d published (our cap)",
			short, len(out.Paths), s.cfg.Budget.MaxWritablePaths)
		out.Paths = out.Paths[:s.cfg.Budget.MaxWritablePaths]
		out.Truncated = true
	}
	return out
}

// changeKind spells the daemon's enum. Docker has carried 0/1/2 since the API
// had a changes endpoint; anything else is published as `unknown` with its path
// intact, because a kind we cannot name is our gap and not a reason to drop the
// fact that the path was written.
func changeKind(k int) string {
	switch k {
	case 0:
		return ChangeModified
	case 1:
		return ChangeAdded
	case 2:
		return ChangeDeleted
	default:
		return ChangeUnknown
	}
}

// cgroupOf reads the cgroup of the container's init process: the kernel's own
// answer, which is what makes `containers[].cgroup` joinable with
// `processes[].cgroup` (§3.1). The daemon's claim is not used.
func (s *scan) cgroupOf(pid int) (string, bool) {
	raw, _, err := s.ctx.Root.ReadFileLimited("/proc/"+strconv.Itoa(pid)+"/cgroup", 8<<10)
	if err != nil {
		return "", false
	}
	// A v2 host writes "0::/path"; a v1 host writes one line per hierarchy and
	// the systemd one is the path §6.17 publishes as cgroup_v1. Either answers
	// "where is this process", which is the question.
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 || parts[2] == "" {
			continue
		}
		if parts[1] == "" || parts[1] == "name=systemd" {
			return parts[2], true
		}
	}
	return "", false
}

// ports publishes the daemon's own map, sorted and capped. Only bindings the
// daemon actually publishes are listed: a container port with no host binding
// is not reachable from outside.
func (s *scan) ports(insp apiInspect, id string) []port {
	out := make([]port, 0, len(insp.NetworkSettings.Ports))
	for spec, bindings := range insp.NetworkSettings.Ports {
		containerPort, proto, ok := parsePortSpec(spec)
		if !ok {
			continue
		}
		for _, b := range bindings {
			if b.HostPort == "" {
				continue
			}
			hostPort, err := strconv.Atoi(b.HostPort)
			if err != nil {
				s.note("container %s: published port %q is not numeric and was not published (the daemon's spelling is kept, not parsed away)",
					id, b.HostPort)
				continue
			}
			out = append(out, port{HostIP: b.HostIP, HostPort: hostPort, ContainerPort: containerPort, Proto: proto})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostPort != out[j].HostPort {
			return out[i].HostPort < out[j].HostPort
		}
		if out[i].ContainerPort != out[j].ContainerPort {
			return out[i].ContainerPort < out[j].ContainerPort
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].HostIP < out[j].HostIP
	})
	if len(out) > s.cfg.Budget.MaxPorts {
		s.prob(engine.CodeBudget, "container %s: %d published ports, only the first %d kept (our cap)",
			id, len(out), s.cfg.Budget.MaxPorts)
		out = out[:s.cfg.Budget.MaxPorts]
	}
	return out
}

// labels applies the allowlist. A key nobody listed is dropped with its value:
// container labels carry bcrypt hashes, config paths and build metadata, and an
// archived audit is not the place for them (§6.18).
func (s *scan) labels(all map[string]string, id string) map[string]string {
	out := map[string]string{}
	keys := make([]string, 0, len(all))
	for k := range all {
		if allowedLabel(s.cfg.PublishLabels, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > s.cfg.Budget.MaxLabels {
		s.prob(engine.CodeBudget, "container %s: %d published labels, only the first %d kept (our cap)",
			id, len(keys), s.cfg.Budget.MaxLabels)
		keys = keys[:s.cfg.Budget.MaxLabels]
	}
	for _, k := range keys {
		out[k] = all[k]
	}
	return out
}

// mounts merges the daemon's Mounts[] with HostConfig.Binds and
// HostConfig.Mounts. The three answer different halves of one question: what is
// mounted, with which mode, and (for a local volume carrying device=/ and
// o=bind) with which driver options. Reclassifying a volume into a bind would
// hide the daemon's own account of it.
func (s *scan) mounts(insp apiInspect, id string) []mount {
	out := make([]mount, 0, len(insp.Mounts))
	byDest := map[string]int{}

	for _, m := range insp.Mounts {
		rec := mount{
			Type:        m.Type,
			Source:      strOrNil(m.Source),
			Destination: m.Destination,
			RW:          m.RW,
			Propagation: strOrNil(m.Propagation),
			Driver:      strOrNil(m.Driver),
			Options:     []string{},
		}
		byDest[m.Destination] = len(out)
		out = append(out, rec)
	}

	// HostConfig.Mounts carries the driver options Mounts[] drops.
	for _, hm := range insp.HostConfig.Mounts {
		idx, ok := byDest[hm.Target]
		if !ok {
			rec := mount{
				Type:        hm.Type,
				Source:      strOrNil(hm.Source),
				Destination: hm.Target,
				RW:          !hm.ReadOnly,
				Options:     []string{},
			}
			byDest[hm.Target] = len(out)
			out = append(out, rec)
			idx = len(out) - 1
		}
		if hm.VolumeOptions != nil && hm.VolumeOptions.DriverConfig != nil {
			out[idx].Options = optionPairs(hm.VolumeOptions.DriverConfig.Options)
		}
	}

	// HostConfig.Binds is the legacy -v syntax: the only spelling of a bind's
	// read-only mode when the mount has no Options block.
	for _, bind := range insp.HostConfig.Binds {
		src, dst, mode, ok := splitBind(bind)
		if !ok {
			continue
		}
		if _, seen := byDest[dst]; seen {
			continue
		}
		rec := mount{
			Type:        "bind",
			Source:      strOrNil(src),
			Destination: dst,
			RW:          !hasMode(mode, "ro"),
			Options:     []string{},
		}
		byDest[dst] = len(out)
		out = append(out, rec)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Destination != out[j].Destination {
			return out[i].Destination < out[j].Destination
		}
		return deref(out[i].Source) < deref(out[j].Source)
	})
	if len(out) > s.cfg.Budget.MaxMounts {
		s.prob(engine.CodeBudget, "container %s: %d mounts, only the first %d kept (our cap)",
			id, len(out), s.cfg.Budget.MaxMounts)
		out = out[:s.cfg.Budget.MaxMounts]
	}
	return out
}

// stateFromInspect prefers the inspect state: the list's `State` is a summary
// and is missing for a container between two states.
func stateFromInspect(insp apiInspect) string {
	switch {
	case insp.State.Dead:
		return StateDead
	case insp.State.Restarting:
		return StateRestarting
	case insp.State.Paused:
		return StatePaused
	case insp.State.Running:
		return StateRunning
	case insp.State.Status == "":
		return StateUnknown
	}
	return stateFromAPI(insp.State.Status)
}

// stateFromAPI maps the daemon's words onto §6.18's closed list. `removing` and
// anything a future daemon invents are `unknown`: a state no consumer's rule
// covers must not be guessed into one that it does.
func stateFromAPI(s string) string {
	switch s {
	case StateCreated, StateRunning, StatePaused, StateRestarting, StateExited, StateDead:
		return s
	default:
		return StateUnknown
	}
}

// healthFromInspect: an absent State.Health means "no healthcheck declared",
// which is the daemon's own encoding, not a gap.
func healthFromInspect(insp apiInspect) string {
	if insp.State.Health == nil {
		return HealthNone
	}
	switch insp.State.Health.Status {
	case HealthHealthy, HealthUnhealthy, HealthStarting:
		return insp.State.Health.Status
	default:
		return HealthUnknown
	}
}

func namespacesOf(insp apiInspect) namespaces {
	return namespaces{
		Network: strOrNil(insp.HostConfig.NetworkMode),
		PID:     strOrNil(insp.HostConfig.PidMode),
		IPC:     strOrNil(insp.HostConfig.IpcMode),
		UTS:     strOrNil(insp.HostConfig.UTSMode),
		Cgroup:  strOrNil(insp.HostConfig.CgroupnsMode),
		Userns:  strOrNil(insp.HostConfig.UsernsMode),
	}
}

func securityOf(insp apiInspect) security {
	devices := make([]device, 0, len(insp.HostConfig.Devices))
	for _, d := range insp.HostConfig.Devices {
		devices = append(devices, device{Path: d.PathOnHost, Permissions: d.CgroupPermissions})
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Path < devices[j].Path })

	capAdd := append([]string{}, insp.HostConfig.CapAdd...)
	capDrop := append([]string{}, insp.HostConfig.CapDrop...)
	opts := append([]string{}, insp.HostConfig.SecurityOpt...)
	sort.Strings(capAdd)
	sort.Strings(capDrop)
	sort.Strings(opts)

	return security{
		Privileged:      insp.HostConfig.Privileged,
		CapAdd:          capAdd,
		CapDrop:         capDrop,
		Devices:         devices,
		SecurityOpt:     opts,
		AppArmorProfile: strOrNil(insp.AppArmorProfile),
		SeccompProfile:  strOrNil(insp.HostConfig.SeccompProfile),
		ReadonlyRootfs:  insp.HostConfig.ReadonlyRootfs,
	}
}

// scanBinaries stats the configured binaries: presence evidence for a runtime
// with no container right now, and the only tier that works with no socket at
// all.
func (s *scan) scanBinaries() {
	for _, b := range s.cfg.Binaries {
		found := false
		for _, p := range b.Paths {
			if _, err := s.ctx.Root.Stat(p); err != nil {
				s.addSource("binary", p, svc.OutcomeOf(err), nil)
				continue
			}
			s.addSource("binary", p, svc.OutcomeRead, nil)
			found = true
		}
		if found {
			s.detected[b.Runtime] = true
		}
	}
}

// scanUnsupportedSockets publishes the APIs this version does not speak. The
// row is `not_attempted` with the reason: a containerd socket nobody read and a
// containerd socket that is not there are different facts, and only the cgroup
// tier can say whether it holds containers.
func (s *scan) scanUnsupportedSockets() {
	for _, u := range s.cfg.UnsupportedSockets {
		for _, p := range u.Paths {
			if _, err := s.ctx.Root.Stat(p); err != nil {
				s.addSource("socket", p, svc.OutcomeOf(err), nil)
				continue
			}
			s.addSource("socket", p, svc.OutcomeNotAttempted,
				strPtr("gRPC API, no client in this version (SPECS.md §12)"))
			s.detected[u.Runtime] = true
			s.unsupported = append(s.unsupported, u.Runtime)
		}
	}
}

// apiFailure says what happened, in words that distinguish a refusal from a
// failure: the code already carries the difference, and a reader who only sees
// the message must see it too.
func apiFailure(err error) string {
	if dockerapi.IsRefusal(err) {
		return "the daemon refused the request: " + err.Error()
	}
	return err.Error()
}

// outcomeOfAPI maps an API failure onto §6.13's vocabulary.
func outcomeOfAPI(err error) svc.Outcome {
	switch {
	case dockerapi.IsRefusal(err):
		return svc.OutcomeDenied
	default:
		return svc.OutcomeFailed
	}
}

// apiCode maps an API failure onto the closed code list: a refusal is a
// permission problem, everything else is incomplete data.
func apiCode(err error) engine.Code {
	if dockerapi.IsRefusal(err) {
		return engine.CodePermission
	}
	return engine.CodeIncomplete
}

// guessRuntime names a runtime from its socket path, for the one case where the
// daemon did not answer /version.
func guessRuntime(rel string) string {
	switch {
	case strings.Contains(rel, "podman"):
		return RuntimePodman
	case strings.Contains(rel, "crio"):
		return RuntimeCrio
	case strings.Contains(rel, "containerd"):
		return RuntimeContainerd
	default:
		return RuntimeDocker
	}
}

// allowedLabel applies the allowlist: an exact key, or a prefix when the entry
// ends in "*".
func allowedLabel(allow []string, key string) bool {
	for _, a := range allow {
		if a == key {
			return true
		}
		if strings.HasSuffix(a, "*") && strings.HasPrefix(key, strings.TrimSuffix(a, "*")) {
			return true
		}
	}
	return false
}

// parsePortSpec splits "3000/tcp".
func parsePortSpec(spec string) (int, string, bool) {
	port, proto, ok := strings.Cut(spec, "/")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0, "", false
	}
	return n, proto, true
}

// splitBind parses the legacy "src:dst[:mode]" syntax. A relative source is the
// modern "name:/dst" volume form: the API's own Binds keeps it, and the source
// is then a volume name, not a host path.
func splitBind(bind string) (src, dst, mode string, ok bool) {
	parts := strings.Split(bind, ":")
	if len(parts) < 2 {
		return "", "", "", false
	}
	src, dst = parts[0], parts[1]
	if len(parts) > 2 {
		mode = strings.Join(parts[2:], ":")
	}
	return src, dst, mode, true
}

func hasMode(mode, want string) bool {
	for _, m := range strings.Split(mode, ",") {
		if strings.TrimSpace(m) == want {
			return true
		}
	}
	return false
}

// optionPairs flattens a driver options map into sorted "k=v" strings: a map in
// the payload would publish its keys in Go's order, not the daemon's, and two
// runs must be byte-identical (§1.6).
func optionPairs(opts map[string]string) []string {
	out := make([]string, 0, len(opts))
	for k, v := range opts {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func nameFromNames(names []string) string {
	for _, n := range names {
		return strings.TrimPrefix(n, "/")
	}
	return ""
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func strPtr(v string) *string { return &v }

// strOrNil returns nil for the daemon's empty string: "" is "the field is not
// there", and publishing it as a value would make an absent namespace mode look
// like a declared empty one (§6.18).
func strOrNil(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func firstNonEmpty(v string, fallback *string) *string {
	if v == "" {
		return fallback
	}
	return &v
}
