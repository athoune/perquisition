// Package config loads keywords.yaml, the one place where tunable detection
// constants live (SPECS.md §2).
//
// The file is embedded at build time so the binary stays a single file, and its
// SHA-256 is published as probe.config_sha256. That hash is not decoration:
// editing the YAML changes audit results at a constant binary version, so an
// audit without the hash cannot be reproduced.
package config

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/athoune/perquisition/internal/dockerapi"
)

//go:embed keywords.yaml
var raw []byte

// Keywords is the typed view of keywords.yaml.
type Keywords struct {
	Version     int         `yaml:"version"`
	Exec        Exec        `yaml:"exec"`
	Collector   Collector   `yaml:"collector"`
	Walk        Walk        `yaml:"walk"`
	Systemd     Systemd     `yaml:"systemd"`
	Network     Network     `yaml:"network"`
	Sudo        Sudo        `yaml:"sudo"`
	Ansible     Ansible     `yaml:"ansible"`
	Packages    Packages    `yaml:"packages"`
	Containers  Containers  `yaml:"containers"`
	Machine     Machine     `yaml:"machine"`
	Vpn         Vpn         `yaml:"vpn"`
	Supervisors Supervisors `yaml:"supervisors"`
	Vhosts      Vhosts      `yaml:"vhosts"`
	Etcd        Etcd        `yaml:"etcd"`
	Consul      Consul      `yaml:"consul"`
	Vault       Vault       `yaml:"vault"`
	Nomad       Nomad       `yaml:"nomad"`
	// Observability is the telemetry agents' ladder (SPECS.md §6.30). One
	// Ladder per engine: the entry points it loads, the directories it also
	// reads, and the binaries that prove it is installed.
	Observability Observability `yaml:"observability"`
}

// Exec is the policy of the exec helper.
type Exec struct {
	// Path is the only PATH used to resolve helper binaries. Never inherited.
	Path []string `yaml:"path"`
	// Timeout is the default deadline for one helper command.
	Timeout Duration `yaml:"timeout"`
}

// Collector holds engine defaults.
type Collector struct {
	// Timeout is the per-collector deadline.
	Timeout Duration `yaml:"timeout"`
}

// Walk holds the shared walk defaults.
type Walk struct {
	// Skip are absolute paths no collector should descend into when walking
	// from "/". Individual collectors may prune more, never less.
	Skip []string `yaml:"skip"`
}

// Systemd holds unit-file locations and journal bounds.
type Systemd struct {
	UnitDirs       []string `yaml:"unit_dirs"`
	JournalLines   int      `yaml:"journal_lines"`
	ServiceCommand string   `yaml:"service_command"`
}

// Network holds port and process-mapping constants.
type Network struct {
	WellKnownPorts map[int]string `yaml:"well_known_ports"`
	// ProcScanTimeout bounds the fd scan used to map sockets to processes.
	ProcScanTimeout Duration `yaml:"proc_scan_timeout"`
	// ServicesFile is the fallback name database.
	ServicesFile string `yaml:"services_file"`
}

// Sudo holds the sudoers locations and the NOPASSWD vocabulary.
type Sudo struct {
	Paths []string `yaml:"paths"`
	// DefaultsKeywords are matched case-insensitively in a `Defaults` line.
	DefaultsKeywords []string `yaml:"defaults_keywords"`
}

// Ansible holds the marker heuristics.
type Ansible struct {
	Markers []string    `yaml:"markers"`
	Scan    AnsibleScan `yaml:"scan"`
	Dirs    []string    `yaml:"dirs"`
}

// AnsibleScan bounds the /etc marker scan.
type AnsibleScan struct {
	Roots       []string `yaml:"roots"`
	SkipDirs    []string `yaml:"skip_dirs"`
	MaxDepth    int      `yaml:"max_depth"`
	MaxFiles    int      `yaml:"max_files"`
	MaxFileSize int64    `yaml:"max_file_size"`
	MaxMatches  int      `yaml:"max_matches"`
}

// Packages holds package-DB constants.
type Packages struct {
	// RawDB bounds --collect-raw-pkgdb.
	RawDB RawDB `yaml:"raw_db"`
}

// RawDB bounds the raw package-DB export.
type RawDB struct {
	MaxFileBytes  int64 `yaml:"max_file_bytes"`
	MaxTotalBytes int64 `yaml:"max_total_bytes"`
}

// Containers is the `containers` collector's configuration (SPECS.md §6.18).
//
// The socket list lives here, not under `packages`, because two collectors
// dial it — `packages` to open a container's merged directory (§6.10) and
// `containers` to publish the inventory (§6.18) — and a path list copied into
// two blocks is two truths about one host.
//
// The runtime ids in this block are a closed list: an id no collector can
// publish is a configuration that silently detects nothing.
type Containers struct {
	// Sockets are tried in order. The Docker socket comes first: a host that
	// runs both answers on it, and the podman socket is a different daemon
	// with the same API.
	Sockets []string `yaml:"sockets"`
	// UserSocketDirs are the per-user runtime directories (/run/user). Each
	// child names a uid, and each of those may hold a rootless socket, which
	// is unreadable from another account — that refusal is a fact to publish,
	// not a reason to stop looking.
	UserSocketDirs []string `yaml:"user_socket_dirs"`
	// UserSocketPath is where a rootless socket sits inside one uid directory,
	// relative to it ("podman/podman.sock").
	UserSocketPath string `yaml:"user_socket_path"`
	// Binaries prove a runtime is installed with no socket and no container.
	Binaries []RuntimePaths `yaml:"binaries"`
	// UnsupportedSockets are the APIs this version deliberately does not speak
	// (containerd's gRPC, §12). They are published as `not_attempted` with the
	// reason: a socket nobody looked at and a socket that is not there are
	// different facts (§1.3).
	UnsupportedSockets []RuntimePaths `yaml:"unsupported_sockets"`
	// PublishLabels is the allowlist of label keys that may reach the audit.
	// A label outside it is dropped with its value: container labels carry
	// bcrypt hashes, config paths and build metadata, and an archived audit is
	// not the place for them. An entry ending in "*" is a prefix match.
	PublishLabels []string         `yaml:"publish_labels"`
	Budget        ContainersBudget `yaml:"budget"`
}

// RuntimePaths is one runtime's artefacts: absolute paths inside the audited
// root, never resolved against the auditor's PATH.
type RuntimePaths struct {
	Runtime string   `yaml:"runtime"`
	Paths   []string `yaml:"paths"`
}

// ContainersBudget bounds every read and every API call the collector makes.
// Every value must be positive: a zero is not "unlimited", it is a collector
// that reads nothing.
type ContainersBudget struct {
	// MaxContainers bounds the published inventory. The cut is sorted, so two
	// runs keep the same subset (SPECS.md §1.6).
	MaxContainers int `yaml:"max_containers"`
	// Per-container caps. Each cut is named as ours in a note.
	MaxLabels   int `yaml:"max_labels"`
	MaxPorts    int `yaml:"max_ports"`
	MaxMounts   int `yaml:"max_mounts"`
	MaxDeclared int `yaml:"max_declared"`
	MaxWarnings int `yaml:"max_warnings"`
	// MaxResponseBytes bounds one API response. The hard ceiling lives in
	// internal/dockerapi; this value must stay at or below it, so a tunable
	// cannot turn the client into an unbounded reader.
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// RequestTimeout bounds one API request, further capped by whatever is
	// left of the collector's deadline.
	RequestTimeout Duration `yaml:"request_timeout"`
	// MaxProcScan bounds the /proc walk of the cgroup tier: the one source
	// that names a container no API answered for.
	MaxProcScan int `yaml:"max_proc_scan"`
	// MaxWritableScans bounds the containers whose write layer we ask the
	// daemon to measure. `?size=1` makes the daemon walk that layer, so the
	// cost is proportional to the bytes a container wrote, not to the number
	// of containers: it is a per-audit slot, taken in sorted id order so two
	// runs measure the same subset.
	MaxWritableScans int `yaml:"max_writable_scans"`
	// MaxWritablePaths bounds the published change list of one container.
	MaxWritablePaths int `yaml:"max_writable_paths"`
}

// Machine holds the DMI and OUI tables of the machine-type collector
// (SPECS.md §6.13). Every table is a list, not a map: YAML would read an
// unquoted OUI such as 52:54:00 as a number, and order is how a marker with
// several required substrings stays readable.
type Machine struct {
	// HypervisorMarkers name a hypervisor when all their substrings appear in
	// the DMI identity strings.
	HypervisorMarkers []HypervisorMarker `yaml:"hypervisor_markers"`
	// PlatformMarkers name a cloud platform the same way.
	PlatformMarkers []PlatformMarker `yaml:"platform_markers"`
	// HardwareVendors are the DMI substrings that positively identify a
	// physical machine.
	HardwareVendors []string `yaml:"hardware_vendors"`
	// VirtualOUI maps a NIC MAC prefix to the hypervisor that owns it. Only
	// the prefix is ever published.
	VirtualOUI []OUIMarker `yaml:"virtual_oui"`
}

// HypervisorMarker is one DMI rule: all Match substrings, matched
// case-insensitively, must be present for Hypervisor to fire.
type HypervisorMarker struct {
	Hypervisor string   `yaml:"hypervisor"`
	Match      []string `yaml:"match"`
}

// PlatformMarker is one DMI rule naming a cloud platform.
type PlatformMarker struct {
	Platform string   `yaml:"platform"`
	Match    []string `yaml:"match"`
}

// OUIMarker is one MAC prefix rule. Prefix is three colon-separated octets,
// lowercase.
type OUIMarker struct {
	Prefix     string `yaml:"prefix"`
	Hypervisor string `yaml:"hypervisor"`
}

// Vpn holds the detection tables of the VPN collector (SPECS.md §6.15).
//
// Publish is the allowlist of configuration directives that may reach the
// audit: a key that is not listed is dropped with its value, so a directive a
// vendor invents later cannot leak. Redact is the belt-and-braces list of keys
// that are never stored even if someone adds them to Publish by mistake;
// validation refuses the overlap, because two lists that disagree about a
// secret are a bug that only shows up in an archived audit.
type Vpn struct {
	Budget   VpnBudget    `yaml:"budget"`
	Publish  []string     `yaml:"publish"`
	Redact   []string     `yaml:"redact"`
	Products []VpnProduct `yaml:"products"`
}

// VpnBudget bounds every read of the collector (SPECS.md §1.4). Every value
// must be positive: a zero is not "unlimited", it is a collector that reads
// nothing.
type VpnBudget struct {
	MaxConfigFiles int   `yaml:"max_config_files"`
	MaxConfigBytes int64 `yaml:"max_config_bytes"`
	MaxWalkDepth   int   `yaml:"max_walk_depth"`
	MaxInstances   int   `yaml:"max_instances"`
	MaxPeers       int   `yaml:"max_peers"`
	MaxIncludes    int   `yaml:"max_includes"`
}

// VpnProduct is one product's detection artefacts. Fields are added as the
// collectors that read them land: a field nobody reads is a lie about what the
// file controls.
type VpnProduct struct {
	// Name is the product id published in data.technologies[].product.
	Name string `yaml:"name"`
	// ConfigDirs are the directories whose *.conf files are the configuration.
	ConfigDirs []string `yaml:"config_dirs"`
	// ConfigPaths are the individual files that are configuration by
	// convention (/etc/openvpn/server.conf), which a directory walk would not
	// find under another name.
	ConfigPaths []string `yaml:"config_paths"`
	// PidDirs are the runtime directories whose *.pid file proves a daemon
	// started, and whose absence of a pid file proves nothing at all.
	PidDirs []string `yaml:"pid_dirs"`
	// SkipDirs are pruned from the walk, subtree included: IPsec keeps its
	// private keys in /etc/ipsec.d/private, which is never listed.
	SkipDirs []string `yaml:"skip_dirs"`
	// SecretsFile is a file whose existence is a fact and whose content is
	// never read (/etc/ipsec.secrets).
	SecretsFile string `yaml:"secrets_file"`
	// StateFile is a daemon file whose existence is the fact and whose content
	// is never read: /var/lib/tailscale/tailscaled.state holds the node's
	// private key.
	StateFile string `yaml:"state_file"`
	// Interface is the device a product creates by convention (tailscale0).
	Interface string `yaml:"interface"`
	// Binaries prove a product is installed even with no configuration. They
	// are stat'ed inside the audited root, never resolved against the
	// auditor's PATH.
	Binaries []string `yaml:"binaries"`
	// Module is the /sys/module entry that proves the kernel side is present
	// even with no configuration at all.
	Module string `yaml:"module"`
}

// Product returns the table entry for a product id, or nil.
func (v *Vpn) Product(name string) *VpnProduct {
	for i := range v.Products {
		if v.Products[i].Name == name {
			return &v.Products[i]
		}
	}
	return nil
}

// Supervisors is the declaration side of the supervisor ladders (SPECS.md
// §6.19, paid once in internal/svc and reused by a container's interior in
// §6.18), plus the runtime half: the presence markers, which belong to the
// collector that publishes them and are therefore configuration here and code
// there.
type Supervisors struct {
	Budget      SupervisorsBudget `yaml:"budget"`
	Supervisord SupervisordPaths  `yaml:"supervisord"`
	S6          ServiceDirs       `yaml:"s6"`
	Runit       ServiceDirs       `yaml:"runit"`
	Dinit       ServiceDirs       `yaml:"dinit"`
	Cron        CronPaths         `yaml:"cron"`
	Markers     Markers           `yaml:"markers"`
}

// Markers is the runtime evidence half of §6.19: the paths that say a manager
// exists on this host, and the two directory shapes that name one session per
// entry. Every one of them is a stat or a bounded listing; none is interpreted
// as a verdict (a pidfile outlives its daemon).
type Markers struct {
	// Paths are one stat each, keyed by the supervisor they are evidence for.
	Paths []MarkerPath `yaml:"paths"`
	// Tmux and Screen enumerate a directory whose entries name sessions.
	Tmux   SessionLadder `yaml:"tmux"`
	Screen SessionLadder `yaml:"screen"`
}

// MarkerPath is one presence marker: <path> existing is evidence that
// <supervisor> is there, published as a marker of <kind>.
type MarkerPath struct {
	// Supervisor is the kind of §6.19 the marker belongs to. The closed list
	// lives in config (svc carries the same words as constants) because a
	// validator cannot import its own consumer.
	Supervisor string `yaml:"supervisor"`
	// Path is absolute inside the audited root.
	Path string `yaml:"path"`
	// Kind is what the marker is: pidfile, socket, rundir or session.
	Kind string `yaml:"kind"`
}

// SessionLadder enumerates a directory whose children name one session each:
// /tmp/tmux-<uid>/<socket> and /run/screen/S-<user>/<pid>.<tty>.
type SessionLadder struct {
	// Dirs are consulted in order and deduplicated by resolved path, because
	// /var/run is a symlink to /run on every host that still spells it.
	Dirs []string `yaml:"dirs"`
	// DirPrefix selects the entries that belong to the ladder ("tmux-", "S-").
	DirPrefix string `yaml:"dir_prefix"`
	// MaxEntries bounds one listing, so a crafted /tmp cannot make the scan
	// unbounded (SPECS.md §1.4).
	MaxEntries int `yaml:"max_entries"`
}

// SupervisorsBudget bounds every read the ladders make. Like the VPN budgets,
// each field must be positive: a zero is not "unlimited", it is a collector
// that reads nothing, and validation refuses it.
type SupervisorsBudget struct {
	MaxConfigFiles int   `yaml:"max_config_files"`
	MaxConfigBytes int64 `yaml:"max_config_bytes"`
	MaxWalkDepth   int   `yaml:"max_walk_depth"`
	MaxPrograms    int   `yaml:"max_programs"`
	MaxIncludes    int   `yaml:"max_includes"`
}

// SupervisordPaths is one packaging: config_paths[i] is the main config,
// config_dirs[i] its include directory (Debian and RHEL spell them
// differently, and a host carries one of the two).
type SupervisordPaths struct {
	ConfigPaths []string `yaml:"config_paths"`
	ConfigDirs  []string `yaml:"config_dirs"`
}

// ServiceDirs is a service-directory manager (s6, runit, dinit): a directory
// whose children are the declared services.
type ServiceDirs struct {
	Dirs []string `yaml:"dirs"`
}

// CronPaths separates the files from the directories: /etc/crontab is one
// file, /etc/cron.d and the spool are walked for user crontabs.
type CronPaths struct {
	Paths []string `yaml:"paths"`
	Dirs  []string `yaml:"dirs"`
}

// Vhosts is the `vhosts` collector's configuration (SPECS.md §6.22).
//
// The budget is the platform's: every engine branch reads it through the
// shared scope, so two engines cannot disagree about what "the file budget"
// means. The per-engine sub-blocks belong to the engine that owns them: `main`
// is the entry point the engine itself loads, `disabled` is the tree it keeps
// declarations it does not load.
type Vhosts struct {
	Budget  VhostsBudget `yaml:"budget"`
	Nginx   VhostPaths   `yaml:"nginx"`
	Apache  VhostPaths   `yaml:"apache"`
	Haproxy VhostPaths   `yaml:"haproxy"`
	Caddy   CaddyPaths   `yaml:"caddy"`
	Traefik TraefikPaths `yaml:"traefik"`
}

// VhostsBudget bounds every read the collector makes. Every value must be
// positive: a zero is not "unlimited", it is a collector that reads nothing.
type VhostsBudget struct {
	MaxConfigFiles  int   `yaml:"max_config_files"`
	MaxConfigBytes  int64 `yaml:"max_config_bytes"`
	MaxIncludeDepth int   `yaml:"max_include_depth"`
	MaxDeclarations int   `yaml:"max_declarations"`
	MaxGlobMatches  int   `yaml:"max_glob_matches"`
}

// VhostPaths is one engine's ladder: entry points and the disabled tree.
type VhostPaths struct {
	Main     []string `yaml:"main"`
	Disabled []string `yaml:"disabled"`
}

// CaddyPaths separates the loaded configuration (autosave.json) from the
// declared one (Caddyfile): they are two different claims, and §6.22 publishes
// `enabled: true` only for the first.
type CaddyPaths struct {
	Autosave  []string `yaml:"autosave"`
	Caddyfile []string `yaml:"caddyfile"`
}

// TraefikPaths is the static configuration, the file that says which
// providers exist. The dynamic one lives where the provider says.
type TraefikPaths struct {
	Static []string `yaml:"static"`
}

// Etcd is the `etcd` collector's configuration (SPECS.md §6.26).
//
// The ladder is a list of packaging conventions, not a discovery mechanism: a
// declaration passed with --config-file or a flag lives in argv, which §6.1
// refuses. `evidence` is the other half — the artefacts that say etcd is
// installed when no file declares it, so a Debian host (whose etcd-server
// package ships no configuration file at all) never reads as "no etcd".
type Etcd struct {
	Config   []string     `yaml:"config"`
	Evidence EtcdEvidence `yaml:"evidence"`
	Budget   EtcdBudget   `yaml:"budget"`
}

// EtcdEvidence names the artefacts a `packaged` instance leaves behind.
// StaticPods is the Kubernetes control plane, detected here only so it is
// never reported as an absence: the `cluster` candidate (§12) owns the parse.
type EtcdEvidence struct {
	Binaries   []string `yaml:"binaries"`
	DataDirs   []string `yaml:"data_dirs"`
	StaticPods []string `yaml:"static_pods"`
}

// EtcdBudget bounds every read the collector makes. A zero is not "unlimited",
// it is a collector that reads nothing.
type EtcdBudget struct {
	MaxConfigFiles int   `yaml:"max_config_files"`
	MaxConfigBytes int64 `yaml:"max_config_bytes"`
	// MaxDirEntries bounds the member directory listing (WAL segments and
	// snapshots). A cut sets `truncated` and is named as ours.
	MaxDirEntries int `yaml:"max_dir_entries"`
}

// Consul is the `consul` collector's configuration (SPECS.md §6.27).
//
// ConfigDirs are read in lexical order *within* a directory, which is the
// merge order the agent documents; across two directories the order is argv,
// so two contributing directories force `partial`. ConfigFiles are single-file
// conventions (`/etc/consul.json`), and Extensions is the closed set of file
// suffixes the reader attempts.
type Consul struct {
	ConfigDirs  []string       `yaml:"config_dirs"`
	ConfigFiles []string       `yaml:"config_files"`
	Extensions  []string       `yaml:"extensions"`
	Evidence    ConsulEvidence `yaml:"evidence"`
	Budget      ConsulBudget   `yaml:"budget"`
}

// ConsulEvidence names the binary that proves the agent is installed.
type ConsulEvidence struct {
	Binaries []string `yaml:"binaries"`
}

// ConsulBudget bounds every read. MaxServices, MaxChecks and MaxUnmapped cap
// the published lists; each cut is named in a note.
type ConsulBudget struct {
	MaxConfigFiles int   `yaml:"max_config_files"`
	MaxConfigBytes int64 `yaml:"max_config_bytes"`
	MaxServices    int   `yaml:"max_services"`
	MaxChecks      int   `yaml:"max_checks"`
	MaxUnmapped    int   `yaml:"max_unmapped"`
}

// Vault is the `vault` collector's configuration (SPECS.md §6.29).
//
// One ladder for two daemons: `vault server` and `vault agent` share the binary,
// the grammar and the -config flag, and the file's stanza set says which one it
// configures. A directory entry loads every .hcl/.json inside it; Vault
// documents no order for that load, which is why nothing here may depend on one.
type Vault struct {
	ConfigDirs  []string      `yaml:"config_dirs"`
	ConfigFiles []string      `yaml:"config_files"`
	Extensions  []string      `yaml:"extensions"`
	Evidence    VaultEvidence `yaml:"evidence"`
	Budget      VaultBudget   `yaml:"budget"`
}

// VaultEvidence names the artefacts that prove Vault is installed when no file
// declares it. A data directory is evidence, never this instance's path: the
// raft default is not a documented fixed directory, and a guessed one is not a
// fact about the host.
type VaultEvidence struct {
	Binaries []string `yaml:"binaries"`
	DataDirs []string `yaml:"data_dirs"`
}

// VaultBudget bounds every read. MaxDirEntries caps a store listing; a cut sets
// `truncated` and is named as ours (rule 8).
type VaultBudget struct {
	MaxConfigFiles int   `yaml:"max_config_files"`
	MaxConfigBytes int64 `yaml:"max_config_bytes"`
	MaxUnmapped    int   `yaml:"max_unmapped"`
	MaxDirEntries  int   `yaml:"max_dir_entries"`
}

// Nomad is the `nomad` collector's configuration (SPECS.md §6.28).
//
// ConfigDirs holds the one directory the agent's unit passes; the order inside it
// is documented lexical, and there is no second directory because `-config-file`
// is argv. EnvFile is the unit's EnvironmentFile, read for variable *names* only.
type Nomad struct {
	ConfigDirs []string      `yaml:"config_dirs"`
	EnvFile    string        `yaml:"env_file"`
	Extensions []string      `yaml:"extensions"`
	Evidence   NomadEvidence `yaml:"evidence"`
	Budget     NomadBudget   `yaml:"budget"`
}

// NomadEvidence names what proves an agent is installed (binaries) and what
// proves one has run (data_dirs). The second is never read as the configured
// data directory: that one is the declaration's.
type NomadEvidence struct {
	Binaries []string `yaml:"binaries"`
	DataDirs []string `yaml:"data_dirs"`
}

// NomadBudget bounds every read. MaxDirEntries caps the allocation directory
// count; a cut sets `truncated` and is named as ours.
type NomadBudget struct {
	MaxConfigFiles int   `yaml:"max_config_files"`
	MaxConfigBytes int64 `yaml:"max_config_bytes"`
	MaxDirEntries  int   `yaml:"max_dir_entries"`
	MaxUnmapped    int   `yaml:"max_unmapped"`
}

// Observability is the `observability` collector's configuration (SPECS.md
// §6.30). One Ladder per engine, and the budget is the platform's: every engine
// branch reads it through the shared scope, so two engines cannot disagree about
// what "the file budget" means.
//
// The struct is typed rather than a map so that `validate` can refuse a ladder
// that would look nowhere and answer `ok` — the failure the etcd block's
// validation exists for. The cost is that a new engine needs one field here, and
// that is deliberate: it is a platform edit, made once, before the engine
// branch exists (AGENTS.md's *one collector with several grammars*).
type Observability struct {
	Budget    ObservabilityBudget `yaml:"budget"`
	FluentBit Ladder              `yaml:"fluent-bit"`
	SplunkUF  Ladder              `yaml:"splunk-uf"`
	Datadog   Ladder              `yaml:"datadog"`
	Otelcol   Ladder              `yaml:"otelcol"`
	Filebeat  Ladder              `yaml:"filebeat"`
	Vector    Ladder              `yaml:"vector"`
	Telegraf  Ladder              `yaml:"telegraf"`
}

// Ladder is one engine's packaging: the entry points the agent loads, the
// directories it also reads, and the binaries that prove it is installed when no
// declaration answered. It is a list of conventions, not a discovery mechanism:
// a declaration passed on the command line lives in argv, which §6.1 refuses —
// hence `evidence`, so an installed agent is never published as absent.
type Ladder struct {
	Main     []string `yaml:"main"`
	Dirs     []string `yaml:"dirs"`
	Evidence []string `yaml:"evidence"`
}

// ObservabilityBudget bounds every read the collector makes. MaxGlobFiles is
// separate from MaxGlobEntries on purpose: a declared pattern under a busy
// directory examines many files and matches few, and one number cannot bound
// both without lying about which limit was hit.
type ObservabilityBudget struct {
	MaxConfigFiles  int   `yaml:"max_config_files"`
	MaxConfigBytes  int64 `yaml:"max_config_bytes"`
	MaxIncludeDepth int   `yaml:"max_include_depth"`
	MaxDeclarations int   `yaml:"max_declarations"`
	MaxGlobEntries  int   `yaml:"max_glob_entries"`
	MaxGlobFiles    int   `yaml:"max_glob_files"`
	MaxGlobDepth    int   `yaml:"max_glob_depth"`
	MaxStatPaths    int   `yaml:"max_stat_paths"`
}

// Duration is a time.Duration that unmarshals from "15s".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("keywords.yaml line %d: %q is not a duration: %w", value.Line, s, err)
	}
	*d = Duration(v)
	return nil
}

// Std returns the duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Or returns d, or def when unset.
func (d Duration) Or(def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return time.Duration(d)
}

var (
	once   sync.Once
	loaded *Keywords
	err    error
)

// Raw returns the embedded file verbatim.
func Raw() []byte { return raw }

// SHA256 is the hex digest of the embedded file, reported in the envelope.
func SHA256() string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Load parses the embedded file once.
func Load() (*Keywords, error) {
	once.Do(func() {
		var k Keywords
		if e := yaml.Unmarshal(raw, &k); e != nil {
			err = fmt.Errorf("config: parse keywords.yaml: %w", e)
			return
		}
		if e := k.validate(); e != nil {
			err = e
			return
		}
		loaded = &k
	})
	return loaded, err
}

func (k *Keywords) validate() error {
	if len(k.Exec.Path) == 0 {
		return fmt.Errorf("config: exec.path is empty; the probe refuses to inherit the audited PATH")
	}
	if k.Exec.Timeout.Std() <= 0 {
		return fmt.Errorf("config: exec.timeout must be positive")
	}
	if k.Collector.Timeout.Std() <= 0 {
		return fmt.Errorf("config: collector.timeout must be positive")
	}
	if k.Ansible.Scan.MaxFiles <= 0 {
		return fmt.Errorf("config: ansible.scan.max_files must be positive (an unbounded scan is forbidden)")
	}
	if len(k.Machine.HypervisorMarkers) == 0 {
		return fmt.Errorf("config: machine.hypervisor_markers is empty; an empty table silently disables VM detection")
	}
	for i, m := range k.Machine.HypervisorMarkers {
		if m.Hypervisor == "" || len(m.Match) == 0 {
			return fmt.Errorf("config: machine.hypervisor_markers[%d] needs a hypervisor and at least one match string", i)
		}
	}
	if len(k.Machine.PlatformMarkers) == 0 {
		return fmt.Errorf("config: machine.platform_markers is empty; an empty table silently disables platform detection")
	}
	for i, m := range k.Machine.PlatformMarkers {
		if m.Platform == "" || len(m.Match) == 0 {
			return fmt.Errorf("config: machine.platform_markers[%d] needs a platform and at least one match string", i)
		}
	}
	if len(k.Machine.HardwareVendors) == 0 {
		return fmt.Errorf("config: machine.hardware_vendors is empty; bare metal could never be claimed")
	}
	if len(k.Machine.VirtualOUI) == 0 {
		return fmt.Errorf("config: machine.virtual_oui is empty; NIC evidence would be silently dropped")
	}
	for i, m := range k.Machine.VirtualOUI {
		if !validMACPrefix(m.Prefix) {
			return fmt.Errorf("config: machine.virtual_oui[%d].prefix = %q; want three lowercase colon-separated octets (52:54:00)", i, m.Prefix)
		}
		if m.Hypervisor == "" {
			return fmt.Errorf("config: machine.virtual_oui[%d] needs a hypervisor", i)
		}
	}
	if err := k.Vpn.validate(); err != nil {
		return err
	}
	if err := k.Supervisors.validate(); err != nil {
		return err
	}
	if err := k.Containers.validate(); err != nil {
		return err
	}
	if err := k.Vhosts.validate(); err != nil {
		return err
	}
	if err := k.Etcd.validate(); err != nil {
		return err
	}
	if err := k.Consul.validate(); err != nil {
		return err
	}
	if err := k.Vault.validate(); err != nil {
		return err
	}
	if err := k.Nomad.validate(); err != nil {
		return err
	}
	if err := k.Observability.validate(); err != nil {
		return err
	}
	return nil
}

// validate refuses an etcd block that would read nothing or silently forget a
// ladder: an empty ladder makes a packaging invisible while the collector still
// reports `ok` for having looked nowhere.
func (e *Etcd) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(e.Budget.MaxConfigFiles)},
		{"max_config_bytes", e.Budget.MaxConfigBytes},
		{"max_dir_entries", int64(e.Budget.MaxDirEntries)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: etcd.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if len(e.Config) == 0 {
		return fmt.Errorf("config: etcd.config is empty; the collector would look nowhere and answer ok")
	}
	if len(e.Evidence.Binaries) == 0 || len(e.Evidence.DataDirs) == 0 {
		return fmt.Errorf("config: etcd.evidence needs binaries and data_dirs; without them an installed member is published as absent")
	}
	// The static-pod list may be empty (a build without the Kubernetes
	// candidate is legitimate), but a silent removal of the detection is not:
	// the one row it costs is what keeps a control plane from reading as "no
	// etcd", so an empty list is accepted only when it is explicit in the file.
	return nil
}

// validate refuses a consul block with a zero budget or no ladder, for the same
// reason: a collector that reads nothing answers `ok` about a host it never
// looked at.
func (c *Consul) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(c.Budget.MaxConfigFiles)},
		{"max_config_bytes", c.Budget.MaxConfigBytes},
		{"max_services", int64(c.Budget.MaxServices)},
		{"max_checks", int64(c.Budget.MaxChecks)},
		{"max_unmapped", int64(c.Budget.MaxUnmapped)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: consul.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if len(c.ConfigDirs) == 0 && len(c.ConfigFiles) == 0 {
		return fmt.Errorf("config: consul.config_dirs and config_files are both empty; the collector would look nowhere")
	}
	if len(c.Extensions) == 0 {
		return fmt.Errorf("config: consul.extensions is empty; every file in a config directory would be skipped")
	}
	for _, ext := range c.Extensions {
		if !strings.HasPrefix(ext, ".") || strings.ContainsAny(ext, "/ ") {
			return fmt.Errorf("config: consul.extensions entry %q must be a suffix such as .hcl", ext)
		}
	}
	return nil
}

// validate refuses a vault block that would read nothing, or that would forget
// the half that proves an unreadable declaration is an installed server.
func (v *Vault) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(v.Budget.MaxConfigFiles)},
		{"max_config_bytes", v.Budget.MaxConfigBytes},
		{"max_unmapped", int64(v.Budget.MaxUnmapped)},
		{"max_dir_entries", int64(v.Budget.MaxDirEntries)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: vault.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if len(v.ConfigDirs) == 0 && len(v.ConfigFiles) == 0 {
		return fmt.Errorf("config: vault.config_dirs and config_files are both empty; the collector would look nowhere")
	}
	if len(v.Extensions) == 0 {
		return fmt.Errorf("config: vault.extensions is empty; every file in a config directory would be skipped")
	}
	for _, ext := range v.Extensions {
		if !strings.HasPrefix(ext, ".") || strings.ContainsAny(ext, "/ ") {
			return fmt.Errorf("config: vault.extensions entry %q must be a suffix such as .hcl", ext)
		}
	}
	if len(v.Evidence.Binaries) == 0 || len(v.Evidence.DataDirs) == 0 {
		return fmt.Errorf("config: vault.evidence needs binaries and data_dirs; without them an installed server whose -config is argv is published as absent")
	}
	return nil
}

// validate refuses a nomad block with a zero budget or no ladder, for the same
// reason: a collector that reads nothing answers `ok` about a host it never
// looked at.
func (n *Nomad) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(n.Budget.MaxConfigFiles)},
		{"max_config_bytes", n.Budget.MaxConfigBytes},
		{"max_dir_entries", int64(n.Budget.MaxDirEntries)},
		{"max_unmapped", int64(n.Budget.MaxUnmapped)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: nomad.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if len(n.ConfigDirs) == 0 {
		return fmt.Errorf("config: nomad.config_dirs is empty; the collector would look nowhere")
	}
	if len(n.Extensions) == 0 {
		return fmt.Errorf("config: nomad.extensions is empty; every file in the directory would be skipped")
	}
	for _, ext := range n.Extensions {
		if !strings.HasPrefix(ext, ".") || strings.ContainsAny(ext, "/ ") {
			return fmt.Errorf("config: nomad.extensions entry %q must be a suffix such as .hcl", ext)
		}
	}
	if len(n.Evidence.Binaries) == 0 {
		return fmt.Errorf("config: nomad.evidence.binaries is empty; an installed agent whose -config is argv would read as absent")
	}
	return nil
}

// validate refuses an observability block whose budget would read nothing, or
// whose ladder has neither an entry point nor a directory to enumerate: that
// engine would answer `ok` about a host it never looked at. `evidence` may be
// empty, because a build without a binary ladder is a smaller answer, not a
// wrong one — the engine then reads as "nothing here", which is what the ladder
// says.
func (o *Observability) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(o.Budget.MaxConfigFiles)},
		{"max_config_bytes", o.Budget.MaxConfigBytes},
		{"max_include_depth", int64(o.Budget.MaxIncludeDepth)},
		{"max_declarations", int64(o.Budget.MaxDeclarations)},
		{"max_glob_entries", int64(o.Budget.MaxGlobEntries)},
		{"max_glob_files", int64(o.Budget.MaxGlobFiles)},
		{"max_glob_depth", int64(o.Budget.MaxGlobDepth)},
		{"max_stat_paths", int64(o.Budget.MaxStatPaths)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: observability.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if o.Budget.MaxGlobFiles < o.Budget.MaxGlobEntries {
		return fmt.Errorf("config: observability.budget.max_glob_files is below max_glob_entries; the walk would stop before the published cap and every expansion would report truncated")
	}
	for _, l := range []struct {
		engine string
		ladder Ladder
	}{
		{"fluent-bit", o.FluentBit},
		{"splunk-uf", o.SplunkUF},
		{"datadog", o.Datadog},
		{"otelcol", o.Otelcol},
		{"filebeat", o.Filebeat},
		{"vector", o.Vector},
		{"telegraf", o.Telegraf},
	} {
		if len(l.ladder.Main) == 0 && len(l.ladder.Dirs) == 0 {
			return fmt.Errorf("config: observability.%s has no main file and no directory; the collector would look nowhere and answer ok", l.engine)
		}
		for _, p := range append(append([]string{}, l.ladder.Main...), l.ladder.Dirs...) {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("config: observability.%s path %q must be absolute", l.engine, p)
			}
		}
	}
	return nil
}

// validate refuses a supervisor ladder whose budgets would silently read
// nothing, for the reason vpn.budget does (a zero cap is not "unlimited").
func (s *Supervisors) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(s.Budget.MaxConfigFiles)},
		{"max_config_bytes", s.Budget.MaxConfigBytes},
		{"max_walk_depth", int64(s.Budget.MaxWalkDepth)},
		{"max_programs", int64(s.Budget.MaxPrograms)},
		{"max_includes", int64(s.Budget.MaxIncludes)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: supervisors.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	return s.Markers.validate()
}

// The two closed vocabularies of the marker block (SPECS.md §6.19). They are
// spelled again as constants in internal/svc, which cannot be imported here
// (svc imports this package for the ladder paths); the collector's test
// asserts the two copies agree, so drift fails a build instead of an audit.
var (
	markerSupervisors = map[string]bool{
		"supervisord": true, "s6": true, "runit": true, "dinit": true, "cron": true,
	}
	markerKinds = map[string]bool{
		"pidfile": true, "socket": true, "rundir": true, "session": true,
	}
)

// MarkerSupervisors returns the supervisor kinds a marker may name, sorted.
// Exported so the collector's test can prove the list matches internal/svc.
func MarkerSupervisors() []string {
	out := make([]string, 0, len(markerSupervisors))
	for k := range markerSupervisors {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MarkerKinds returns the marker vocabulary, sorted, for the same reason.
func MarkerKinds() []string {
	out := make([]string, 0, len(markerKinds))
	for k := range markerKinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// validate refuses a marker block that would publish less than it claims: a
// kind no collector answers, a vocabulary word Phase 2 cannot branch on, a
// relative path (which would read the operator's disk in --root mode), a
// deduplicated ladder (which would count one session twice) or a zero
// max_entries (a listing that publishes nothing, §1.4).
func (m *Markers) validate() error {
	if len(m.Paths) == 0 {
		return fmt.Errorf("config: supervisors.markers.paths is empty; presence could never be published")
	}
	seen := make(map[string]bool, len(m.Paths))
	for i, p := range m.Paths {
		if !markerSupervisors[p.Supervisor] {
			return fmt.Errorf("config: supervisors.markers.paths[%d].supervisor = %q; want one of %s",
				i, p.Supervisor, strings.Join(MarkerSupervisors(), ", "))
		}
		if !markerKinds[p.Kind] {
			return fmt.Errorf("config: supervisors.markers.paths[%d].kind = %q; want one of %s",
				i, p.Kind, strings.Join(MarkerKinds(), ", "))
		}
		if !strings.HasPrefix(p.Path, "/") {
			return fmt.Errorf("config: supervisors.markers.paths[%d].path = %q; want an absolute path inside the audited root",
				i, p.Path)
		}
		key := p.Supervisor + "\x00" + p.Path
		if seen[key] {
			return fmt.Errorf("config: supervisors.markers.paths[%d] repeats %s for %s", i, p.Path, p.Supervisor)
		}
		seen[key] = true
	}
	if err := m.Tmux.validate("tmux"); err != nil {
		return err
	}
	return m.Screen.validate("screen")
}

// validate refuses a session ladder that could not enumerate anything, or
// could enumerate without a bound.
func (l *SessionLadder) validate(name string) error {
	if len(l.Dirs) == 0 {
		return fmt.Errorf("config: supervisors.markers.%s.dirs is empty; that manager would never be detected", name)
	}
	if l.MaxEntries <= 0 {
		return fmt.Errorf("config: supervisors.markers.%s.max_entries must be positive (a zero cap lists nothing)", name)
	}
	if l.DirPrefix == "" || strings.Contains(l.DirPrefix, "/") {
		return fmt.Errorf("config: supervisors.markers.%s.dir_prefix = %q; want a non-empty file-name prefix", name, l.DirPrefix)
	}
	for i, d := range l.Dirs {
		if !strings.HasPrefix(d, "/") {
			return fmt.Errorf("config: supervisors.markers.%s.dirs[%d] = %q; want an absolute path inside the audited root", name, i, d)
		}
	}
	return nil
}

// containerRuntimes are the runtime ids a runtime binary or socket may name
// (SPECS.md §6.18). The published vocabulary carries three more — lxc,
// systemd-nspawn, unknown — that no configured artefact can claim, because a
// config entry is a promise this build can detect.
var containerRuntimes = []string{"docker", "podman", "containerd", "crio"}

// validate refuses a containers block that would silently detect nothing, read
// without a bound, or publish a socket nobody can reach: every one of those is
// an audit that looks clean on a host that is not (§6.18's whole point).
func (c *Containers) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_containers", int64(c.Budget.MaxContainers)},
		{"max_labels", int64(c.Budget.MaxLabels)},
		{"max_ports", int64(c.Budget.MaxPorts)},
		{"max_mounts", int64(c.Budget.MaxMounts)},
		{"max_declared", int64(c.Budget.MaxDeclared)},
		{"max_warnings", int64(c.Budget.MaxWarnings)},
		{"max_response_bytes", c.Budget.MaxResponseBytes},
		{"max_proc_scan", int64(c.Budget.MaxProcScan)},
		{"max_writable_scans", int64(c.Budget.MaxWritableScans)},
		{"max_writable_paths", int64(c.Budget.MaxWritablePaths)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: containers.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if c.Budget.RequestTimeout.Std() <= 0 {
		return fmt.Errorf("config: containers.budget.request_timeout must be positive")
	}
	// The client clamps at its own hard ceiling; a tunable above it would be a
	// value the file claims to control and does not.
	if c.Budget.MaxResponseBytes > dockerapi.MaxResponse {
		return fmt.Errorf("config: containers.budget.max_response_bytes = %d exceeds the client's hard cap of %d",
			c.Budget.MaxResponseBytes, dockerapi.MaxResponse)
	}

	if len(c.Sockets) == 0 {
		return fmt.Errorf("config: containers.sockets is empty; the inventory could never be asked")
	}
	seen := map[string]bool{}
	for i, s := range c.Sockets {
		if !strings.HasPrefix(s, "/") {
			return fmt.Errorf("config: containers.sockets[%d] = %q; want an absolute path inside the audited root", i, s)
		}
		if seen[s] {
			return fmt.Errorf("config: containers.sockets[%d] repeats %s", i, s)
		}
		seen[s] = true
	}

	if len(c.UserSocketDirs) > 0 {
		if c.UserSocketPath == "" {
			return fmt.Errorf("config: containers.user_socket_path is empty; the per-user ladder would stat nothing")
		}
		if strings.HasPrefix(c.UserSocketPath, "/") || strings.Contains(c.UserSocketPath, "..") {
			return fmt.Errorf("config: containers.user_socket_path = %q; want a path relative to one uid directory", c.UserSocketPath)
		}
		for i, d := range c.UserSocketDirs {
			if !strings.HasPrefix(d, "/") {
				return fmt.Errorf("config: containers.user_socket_dirs[%d] = %q; want an absolute path inside the audited root", i, d)
			}
		}
	} else if c.UserSocketPath != "" {
		return fmt.Errorf("config: containers.user_socket_path is set but user_socket_dirs is empty; nothing would be enumerated")
	}

	if err := validateRuntimePaths("binaries", c.Binaries); err != nil {
		return err
	}
	if err := validateRuntimePaths("unsupported_sockets", c.UnsupportedSockets); err != nil {
		return err
	}

	if len(c.PublishLabels) == 0 {
		return fmt.Errorf("config: containers.publish_labels is empty; every label would be dropped silently")
	}
	for i, k := range c.PublishLabels {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("config: containers.publish_labels[%d] is empty", i)
		}
		if strings.ContainsAny(k, " \t") {
			return fmt.Errorf("config: containers.publish_labels[%d] = %q; a label key carries no whitespace", i, k)
		}
	}
	return nil
}

// validateRuntimePaths refuses a runtime table that could not detect anything,
// or that names a runtime the collector cannot publish.
func validateRuntimePaths(field string, table []RuntimePaths) error {
	for i, r := range table {
		if !containsString(containerRuntimes, r.Runtime) {
			return fmt.Errorf("config: containers.%s[%d].runtime = %q; want one of %s",
				field, i, r.Runtime, strings.Join(containerRuntimes, ", "))
		}
		if len(r.Paths) == 0 {
			return fmt.Errorf("config: containers.%s[%d] (%s) has no path", field, i, r.Runtime)
		}
		for j, p := range r.Paths {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("config: containers.%s[%d].paths[%d] = %q; want an absolute path inside the audited root",
					field, i, j, p)
			}
		}
	}
	return nil
}

func containsString(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

// validate refuses a vhosts block that would read nothing or silently drop an
// engine. A zero budget is not "unlimited" (§1.4), and an empty ladder makes
// one engine invisible while every other one still answers.
func (v *Vhosts) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(v.Budget.MaxConfigFiles)},
		{"max_config_bytes", v.Budget.MaxConfigBytes},
		{"max_include_depth", int64(v.Budget.MaxIncludeDepth)},
		{"max_declarations", int64(v.Budget.MaxDeclarations)},
		{"max_glob_matches", int64(v.Budget.MaxGlobMatches)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: vhosts.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}

	engines := map[string][]string{
		"nginx":   append(append([]string{}, v.Nginx.Main...), v.Nginx.Disabled...),
		"apache":  append(append([]string{}, v.Apache.Main...), v.Apache.Disabled...),
		"haproxy": append(append([]string{}, v.Haproxy.Main...), v.Haproxy.Disabled...),
		"caddy":   append(append([]string{}, v.Caddy.Autosave...), v.Caddy.Caddyfile...),
		"traefik": append([]string{}, v.Traefik.Static...),
	}
	entries := map[string][]string{
		"nginx":   v.Nginx.Main,
		"apache":  v.Apache.Main,
		"haproxy": v.Haproxy.Main,
		"caddy":   append(append([]string{}, v.Caddy.Autosave...), v.Caddy.Caddyfile...),
		"traefik": v.Traefik.Static,
	}
	for _, engine := range []string{"nginx", "apache", "haproxy", "caddy", "traefik"} {
		if len(entries[engine]) == 0 {
			return fmt.Errorf("config: vhosts.%s has no entry point; that engine would be silently invisible", engine)
		}
		for _, p := range engines[engine] {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("config: vhosts.%s path %q must be absolute inside the audited root", engine, p)
			}
		}
	}
	return nil
}

// validate refuses a VPN table that would silently disable detection, or that
// allows a secret to be published.
func (v *Vpn) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_config_files", int64(v.Budget.MaxConfigFiles)},
		{"max_config_bytes", v.Budget.MaxConfigBytes},
		{"max_walk_depth", int64(v.Budget.MaxWalkDepth)},
		{"max_instances", int64(v.Budget.MaxInstances)},
		{"max_peers", int64(v.Budget.MaxPeers)},
		{"max_includes", int64(v.Budget.MaxIncludes)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: vpn.budget.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	if len(v.Publish) == 0 {
		return fmt.Errorf("config: vpn.publish is empty; no directive would ever be published")
	}
	published := make(map[string]bool, len(v.Publish))
	for _, k := range v.Publish {
		published[strings.ToLower(strings.TrimSpace(k))] = true
	}
	for _, k := range v.Redact {
		if published[strings.ToLower(strings.TrimSpace(k))] {
			return fmt.Errorf("config: vpn.redact lists %q, which vpn.publish also allows; a redacted key must never be publishable", k)
		}
	}
	if len(v.Products) == 0 {
		return fmt.Errorf("config: vpn.products is empty; the collector would detect nothing")
	}
	names := make(map[string]bool, len(v.Products))
	for i, p := range v.Products {
		if p.Name == "" {
			return fmt.Errorf("config: vpn.products[%d] needs a name", i)
		}
		if names[p.Name] {
			return fmt.Errorf("config: vpn.products[%d] repeats %q", i, p.Name)
		}
		names[p.Name] = true
		if len(p.ConfigDirs) == 0 && len(p.ConfigPaths) == 0 && p.Module == "" &&
			p.SecretsFile == "" && p.StateFile == "" && len(p.Binaries) == 0 {
			return fmt.Errorf("config: vpn.products[%d] (%s) has no artefact to detect it by", i, p.Name)
		}
	}
	return nil
}

// validMACPrefix reports whether p is three colon-separated lowercase hex
// octets. The collector compares it against the kernel's lowercase format, so
// an uppercase prefix would never match.
func validMACPrefix(p string) bool {
	if len(p) != 8 {
		return false
	}
	for i := 0; i < len(p); i++ {
		switch i {
		case 2, 5:
			if p[i] != ':' {
				return false
			}
		default:
			if !isLowerHex(p[i]) {
				return false
			}
		}
	}
	return true
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}
