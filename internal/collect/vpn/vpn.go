// Package vpn answers which VPN technologies are configured on this host and
// which are actually up, with their exposure and their authentication mode
// (SPECS.md §6.15).
//
// It reads files only: /etc for the configuration, /proc/net/dev for the
// device list, /sys/class/net/<if>/flags for the administrative state. No
// exec, no netlink, no socket. That is what makes it complete without root and
// complete in --root mode, where the configuration is the only fact an image
// can give.
//
// Two rules carry the weight:
//
//   - publication of configuration directives is allowlisted. The audit file is
//     archived and transmitted (§3), and a leaked WireGuard private key is the
//     whole mesh. A key that is not named in keywords.yaml is dropped with its
//     value, and the redact set wins over the allowlist;
//   - every artefact consulted publishes its outcome, including the ones that
//     refused (§1.3). "There is nothing" and "I did not look" are different
//     findings, and the second one is never allowed to read as the first.
//
// What the collector deliberately does not claim: a tunnel whose configuration
// lives outside the known paths, on an interface with an arbitrary name, is
// invisible. A tunN/tapN device is not evidence of anything — too many tools
// create them — so no verdict is derived from an interface name.
package vpn

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
)

// The products of the first cut. Each is a table entry in keywords.yaml; the
// others listed in SPECS.md §12 are the same shape plus, sometimes, a small
// parser.
const (
	productWireGuard = "wireguard"
)

// The closed vocabularies of data. Phase 2 branches on these strings, so adding
// a value is a schema decision (SPECS.md §6.15).
const (
	stateUp      = "up"
	stateDown    = "down"
	stateUnknown = "unknown"

	roleServer  = "server"
	roleClient  = "client"
	rolePeer    = "peer"
	roleUnknown = "unknown"

	authPublicKey   = "public_key"
	authCertificate = "certificate"
	authPSK         = "psk"
	authPassword    = "password"
	authEAP         = "eap"
	authMixed       = "mixed"
	authUnknown     = "unknown"

	secretPrivateKey = "private_key"
	secretPSK        = "psk"
	secretPassword   = "password"
	secretNodeKey    = "node_key"

	// IFF_UP, as printed in hex by /sys/class/net/<if>/flags.
	flagUp = 0x1
)

// Budgets. The spec fixes them in keywords.yaml; these are the fallbacks a
// mis-set config cannot disable, because an unbounded read is forbidden
// regardless of what the YAML says (§1.4).
const (
	maxProcNetBytes = 1 << 20
	maxFlagsBytes   = 64
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "vpn",
		Summary: "VPN technologies configured or running on this host",
		// The configuration answers in an image; only the state needs the
		// running kernel, and the collector degrades it to "unknown" itself
		// rather than letting the engine skip the whole answer (SPECS.md
		// §6.15).
		RuntimeOnly: false,
		// The full answer needs root: /etc/wireguard is 0700 on several
		// distributions and /var/lib/tailscale is 0700 everywhere.
		Privileged: true,
		Priority:   50,
	}
}

// data is the collector's answer. Both arrays are always present: `{}` would
// read as a successful empty answer, and `null` as a collector that produced
// nothing (§3).
type data struct {
	Technologies []technology `json:"technologies"`
	Sources      []source     `json:"sources"`
}

// technology is one product. It only exists when at least one of its artefacts
// was found: a row of installed:false per absent product would age badly and
// read as an answer, so absence lives in sources[] instead.
type technology struct {
	Product        string     `json:"product"`
	Implementation *string    `json:"implementation"`
	Installed      bool       `json:"installed"`
	Configured     bool       `json:"configured"`
	Instances      []instance `json:"instances"`
}

// instance is one configured tunnel: a config file, or a device the
// configuration names.
type instance struct {
	Name string `json:"name"`
	// ConfigPaths are root-relative (§6.8): an absolute host path would vary
	// per run and leak the operator's layout (AGENTS.md rule 5).
	ConfigPaths []string `json:"config_paths"`
	Interface   *string  `json:"interface"`
	State       string   `json:"state"`
	// Evidence names what produced this instance: "config", "proc".
	Evidence     []string `json:"evidence"`
	Listen       *listen  `json:"listen"`
	Role         string   `json:"role"`
	RoleEvidence *string  `json:"role_evidence"`
	Auth         string   `json:"auth"`
	// Secrets lists the material this instance carries, by kind, never
	// content: a private key is a fact, its bytes are not (§6.15).
	Secrets []string `json:"secrets"`
	// PIDFilePresent is the daemon's own runtime statement, when the product
	// uses one and the directory was readable. null means "not examined";
	// false never means "unreadable" (see the OpenVPN ladder).
	PIDFilePresent *bool `json:"pidfile_present"`
	// LoginServer is the control-plane URL a managed product was configured
	// with; null means the vendor's own, or that the files do not say.
	LoginServer    *string `json:"login_server"`
	PeerCount      *int    `json:"peer_count"`
	PeersTruncated bool    `json:"peers_truncated"`
	Peers          []peer  `json:"peers"`
}

// listen is the socket the configuration asks the product to open, so that
// Phase 2 can join it against the `network` collector without this collector
// reading /proc/net/* a second time.
type listen struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
}

// peer is one remote end, as the configuration describes it.
type peer struct {
	Endpoint        *string  `json:"endpoint"`
	AllowedIPs      []string `json:"allowed_ips"`
	PublicKeyPrefix *string  `json:"public_key_prefix"`
	Auth            string   `json:"auth"`
}

// source is one consulted artefact. Value and Detail are always present in the
// JSON (null when unused): an omitted field reads as "not consulted", which is
// the silent gap the spec forbids.
type source struct {
	Source  string  `json:"source"`
	Path    *string `json:"path"`
	Outcome string  `json:"outcome"`
	Value   *string `json:"value"`
	Detail  *string `json:"detail"`
}

// gap is an artefact that should have answered and did not. It becomes the
// result's error code, so the reason stays machine-readable.
type gap struct {
	code engine.Code
	msg  string
}

// run is one execution of the collector: the accumulated facts, the sources
// consulted, and the gaps that will decide the status.
type run struct {
	ctx *engine.Context
	cfg *config.Vpn

	technologies []technology
	sources      []source
	gaps         []gap
	notes        []string

	dev devices
}

// devices is what /proc/net/dev answered. It is read at most once per audit,
// whatever the number of products.
type devices struct {
	// loaded is true once /proc/net/dev was read successfully.
	loaded bool
	// offline is true in --root mode, where no runtime source exists at all.
	offline bool
	present map[string]bool
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	r := &run{
		ctx:          ctx,
		cfg:          &ctx.Config.Vpn,
		technologies: []technology{},
		sources:      []source{},
		dev:          devices{present: map[string]bool{}},
	}

	r.loadDevices()
	r.collectWireGuard()
	r.collectOpenVPN()
	r.collectIPsec()
	r.collectTailscale()

	// An image has no kernel: the configuration answered, the state cannot. The
	// note says which of the two happened, so "unknown" is never read as "down"
	// (SPECS.md §6.15).
	if r.ctx.Offline && len(r.technologies) > 0 {
		r.addNote("offline mode: runtime data unavailable, the state of every tunnel is unknown")
	}

	out := data{Technologies: r.technologies, Sources: r.sources}
	sort.Slice(out.Technologies, func(i, j int) bool {
		return out.Technologies[i].Product < out.Technologies[j].Product
	})
	sort.Slice(out.Sources, func(i, j int) bool {
		a, b := out.Sources[i], out.Sources[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return deref(a.Path) < deref(b.Path)
	})
	return r.finish(out)
}

// finish turns the collected gaps into a status. A gap is an artefact that
// should have answered and did not: it is partial, never ok-with-a-hole
// (SPECS.md §1.3). When every gap is a permission denial the code says so,
// because "I am not root" and "the file is broken" are different findings.
func (r *run) finish(out data) *engine.Result {
	var res *engine.Result
	if len(r.gaps) == 0 {
		res = engine.OK(out)
	} else {
		code := engine.CodeIncomplete
		if allPermission(r.gaps) {
			code = engine.CodePermission
		}
		msg := r.gaps[0].msg
		if len(r.gaps) > 1 {
			msg += fmt.Sprintf(" (and %d more source gap(s))", len(r.gaps)-1)
		}
		res = engine.Partial(code, msg, out)
		for _, g := range r.gaps[1:] {
			res = res.WithNote(g.msg)
		}
	}
	for _, n := range r.notes {
		res = res.WithNote(n)
	}
	return res
}

func allPermission(gaps []gap) bool {
	for _, g := range gaps {
		if g.code != engine.CodePermission {
			return false
		}
	}
	return true
}

func (r *run) addGap(code engine.Code, format string, args ...any) {
	r.gaps = append(r.gaps, gap{code: code, msg: fmt.Sprintf(format, args...)})
}

func (r *run) addNote(format string, args ...any) {
	r.notes = append(r.notes, fmt.Sprintf(format, args...))
}

// addSource records one consulted artefact. A missing artefact is a source
// like any other: outcome "absent", never an omission.
func (r *run) addSource(family, path, outcome string, value, detail *string) {
	p := path
	s := source{Source: family, Path: &p, Outcome: outcome, Value: value, Detail: detail}
	r.sources = append(r.sources, s)
}

// loadDevices reads /proc/net/dev once. It is the only source that says which
// devices exist; IFF_UP is then read per device from /sys/class/net.
func (r *run) loadDevices() {
	if r.ctx.Offline {
		r.dev.offline = true
		r.addSource(srcProc, "proc/net/dev", outcomeNotAttempted, nil,
			strp("offline mode: runtime data unavailable"))
		return
	}

	b, truncated, err := r.ctx.Root.ReadFileLimited("/proc/net/dev", maxProcNetBytes)
	if err != nil {
		out := outcomeOf(err)
		r.addSource(srcProc, "proc/net/dev", out, nil, nil)
		// Our gap to report, not a property of the host: without this file the
		// state of every tunnel is unknown, and "unknown" must not be read as
		// "down" (AGENTS.md rule 8).
		r.addGap(engine.CodeIncomplete,
			"/proc/net/dev is %s: the state of every tunnel is unknown, not down", out)
		return
	}
	if truncated {
		r.addGap(engine.CodeIncomplete,
			"/proc/net/dev truncated at %d bytes (our budget): device state is a lower bound", maxProcNetBytes)
	}

	for _, line := range strings.Split(string(b), "\n") {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue // the two header lines
		}
		if name = strings.TrimSpace(name); name != "" {
			r.dev.present[name] = true
		}
	}
	r.dev.loaded = true
	r.addSource(srcProc, "proc/net/dev", outcomeRead,
		strp(strconv.Itoa(len(r.dev.present))+" interfaces"), nil)
}

// deviceState answers the two questions the ladder asks about an interface:
// does the kernel have it, and is it administratively up.
//
// state is derived from IFF_UP, never from operstate: a WireGuard device
// carries no carrier semantics and reports operstate "unknown", so operstate
// would publish a tunnel that is up as unknown. "up" here means exactly
// "administratively up", not "a peer answers" (SPECS.md §6.15).
func (r *run) deviceState(name string) (state string, present bool) {
	if name == "" || !validDeviceName(name) {
		return stateUnknown, false
	}
	if !r.dev.loaded {
		// Offline, unreadable /proc/net/dev, or a fixture without one: the
		// state is not knowable, and a guess here would be a wrong positive.
		return stateUnknown, false
	}
	if !r.dev.present[name] {
		return stateDown, false
	}

	b, _, err := r.ctx.Root.ReadFileLimited("/sys/class/net/"+name+"/flags", maxFlagsBytes)
	path := "class/net/" + name + "/flags"
	if err != nil {
		out := outcomeOf(err)
		r.addSource(srcSysfs, path, out, nil, nil)
		// A device with an unreadable flags file is present; only its
		// administrative state is unknown.
		return stateUnknown, true
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 64)
	if err != nil {
		r.addSource(srcSysfs, path, outcomeUnparsable, nil, strp("not a hex flag word"))
		return stateUnknown, true
	}
	if flags&flagUp != 0 {
		r.addSource(srcSysfs, path, outcomeRead, strp(stateUp), nil)
		return stateUp, true
	}
	r.addSource(srcSysfs, path, outcomeRead, strp(stateDown), nil)
	return stateDown, true
}

// validDeviceName rejects anything that is not a plausible kernel interface
// name, so a value read from a configuration can never turn into a path
// traversal.
func validDeviceName(name string) bool {
	if name == "." || name == ".." || len(name) > 64 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.' || c == ':':
		default:
			return false
		}
	}
	return true
}

// configFiles lists the *.conf files of a product's configuration
// directories, records the outcome of every directory consulted, and stops at
// the budget. Directories are visited in the order keywords.yaml lists them.
func (r *run) configFiles(p *config.VpnProduct) []string {
	var files []string
	for _, dir := range p.ConfigDirs {
		path := relPath(dir)
		entries, err := r.ctx.Root.ReadDir(dir)
		if err != nil {
			out := outcomeOf(err)
			r.addSource(srcConfig, path, out, nil, nil)
			switch out {
			case outcomeDenied:
				r.addGap(engine.CodePermission, "%s is not readable without root: the configuration of %s is unknown", dir, p.Name)
			case outcomeAbsent:
				// Not a gap: most hosts do not run every product.
			default:
				r.addGap(engine.CodeIncomplete, "%s is %s: the configuration of %s is unknown", dir, out, p.Name)
			}
			continue
		}
		r.addSource(srcConfig, path, outcomeRead, strp(strconv.Itoa(len(entries))+" entries"), nil)

		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			if len(files) >= r.cfg.Budget.MaxConfigFiles {
				r.addGap(engine.CodeIncomplete,
					"configuration list truncated at %d files (our budget): some instances of %s are not reported",
					r.cfg.Budget.MaxConfigFiles, p.Name)
				return files
			}
			files = append(files, dir+"/"+e.Name())
		}
	}
	sort.Strings(files)
	return files
}

// readConfig reads one configuration file within the byte budget. A truncated
// or unreadable file is a gap: it is our limit or the host's permission, but
// either way the instance it describes is not fully known.
func (r *run) readConfig(path string) ([]byte, bool) {
	b, truncated, err := r.ctx.Root.ReadFileLimited(path, r.cfg.Budget.MaxConfigBytes)
	if err != nil {
		out := outcomeOf(err)
		r.addSource(srcConfig, relPath(path), out, nil, nil)
		switch out {
		case outcomeDenied:
			r.addGap(engine.CodePermission, "%s is not readable without root", path)
		case outcomeAbsent:
			r.addGap(engine.CodeIncomplete, "%s vanished between the listing and the read", path)
		default:
			r.addGap(engine.CodeIncomplete, "%s is %s", path, out)
		}
		return nil, false
	}
	if truncated {
		r.addSource(srcConfig, relPath(path), outcomeRead, nil,
			strp(fmt.Sprintf("truncated at %d bytes (our budget)", r.cfg.Budget.MaxConfigBytes)))
		r.addGap(engine.CodeIncomplete, "%s truncated at %d bytes (our budget)", path, r.cfg.Budget.MaxConfigBytes)
		return b, true
	}
	r.addSource(srcConfig, relPath(path), outcomeRead, nil, nil)
	return b, true
}

// readOptionalConfig reads a configuration file that is expected to be absent
// on most hosts (an OpenVPN server.conf, a tailscaled flags file). A missing
// file is recorded as `absent` and is not a gap; only a file that exists and
// cannot be read is one. readConfig keeps the other half of the rule, for files
// discovered by a listing, where a disappearance really is a gap.
func (r *run) readOptionalConfig(path string) ([]byte, bool) {
	if _, err := r.ctx.Root.Stat(path); err != nil {
		r.addSource(srcConfig, relPath(path), outcomeOf(err), nil, nil)
		return nil, false
	}
	return r.readConfig(path)
}

// relPath makes a path root-relative for publication (§6.8): data must not
// carry absolute host paths (AGENTS.md rule 5).
func relPath(p string) string {
	return strings.TrimPrefix(p, "/")
}

// product returns the keywords.yaml entry for a product id.
func (r *run) product(name string) *config.VpnProduct { return r.cfg.Product(name) }

// sortPeers orders peers by endpoint, with a key-only peer first. The order is
// the audit's, not the file's: data is sorted so two runs are byte-identical,
// and file order is a detail of somebody's editor (SPECS.md §6.15).
func sortPeers(peers []peer) {
	sort.SliceStable(peers, func(i, j int) bool {
		return deref(peers[i].Endpoint) < deref(peers[j].Endpoint)
	})
}

func strp(s string) *string { return &s }

func intp(i int) *int { return &i }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
