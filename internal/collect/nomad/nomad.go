// Package nomad reports the Nomad agent this host declares (SPECS.md §6.28):
// region, datacenter, node name and class, server or client mode, join targets,
// addresses, ports, TLS material, the ACL switch, the Vault and Consul
// integrations, the Enterprise audit sinks, the plugin switches that decide what
// may run here, and the host volumes that hand host paths to tasks.
//
// The grammar is shared (internal/hclconf); what is Nomad's own is the *merge*,
// and it is the reason this collector carries a type for every key it models.
// The agent loads `.hcl` and `.json` from `-config` in lexical order and lets
// "non-empty values from the latest config file… append or replace" — but
// "empty" is decided by each field's type. `log_json` is a plain bool, so a later
// `false` is discarded; `disable_update_check` is a pointer, so a later `false`
// wins; `bootstrap_expect` is an int, so `0` is discarded. A collector that
// published "the last file wins" would be wrong for two of those three, so
// `ignored[]` publishes what the daemon dropped and `conflicts[]` only what both
// declarations actually set.
//
// Lists split the same way, read from the daemon's own Merge methods rather than
// from prose: `client.servers` and `client.host_networks` are appended (published
// as the union), while `server_join.retry_join` and `start_join` are replaced by
// the next non-empty list (published as the effective one, the loser named in
// `ignored[]`).
//
// Named blocks — `plugin "docker"`, `host_volume "certs"`, `audit { sink "x" }`,
// `consul`, `vault` — are published one row per declaration, each with the file
// that wrote it. The daemon merges them per block type (`plugin` replaces a
// non-empty `config` map whole, Consul and Vault blocks merge by `name`), and a
// probe that reimplemented those merges would be a second configuration engine.
//
// Everything published is a declaration. Jobs are not files — they live in the
// replicated log — so there is no `jobs[]`; §1.2 refuses the API and §6.22
// refused the raft store by name.
package nomad

import (
	"sort"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/outcomes"
)

// The published outcome vocabulary, reused from §6.22, §6.25, §6.26 and §6.27.
const (
	outcomeRead       = outcomes.Read
	outcomeAbsent     = outcomes.Absent
	outcomeDenied     = outcomes.Denied
	outcomeUnparsable = outcomes.Unparsable
	outcomePresent    = "present"
)

// The role vocabulary. Nomad has two independent switches, so a host can be
// both; `none` means the files enable neither, which is a configuration the
// agent refuses to start with, not a verdict on the running process.
const (
	roleServer  = "server"
	roleClient  = "client"
	roleBoth    = "both"
	roleNone    = "none"
	roleUnknown = "unknown"
)

// The two reasons a declaration can be discarded by the daemon's merge.
const (
	reasonEmpty    = "empty"
	reasonReplaced = "replaced"
)

const sourceNomad = "nomad"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "nomad",
		Summary: "Nomad agent declaration: region, datacenter, server/client role, join targets, " +
			"TLS, ACL switch, Vault/Consul integration, audit sinks, plugin switches and host volumes",
		// File reads only: an image answers it completely.
		RuntimeOnly: false,
		// A configuration carrying the gossip key or a token is 0600 in practice;
		// the refusal is a `partial` naming the path.
		Privileged: true,
		Priority:   50,
	}
}

// data is the collector's answer. Every list is non-nil and sorted, except
// `agent.config_paths`, which is in read order because that order is the fact.
type data struct {
	Agent     *agent        `json:"agent"`
	Conflicts []conflict    `json:"conflicts"`
	Ignored   []ignoredRow  `json:"ignored"`
	Sources   []sourceRow   `json:"sources"`
	Evidence  []evidenceRow `json:"evidence"`
}

// agent is the merged declaration of one host's agent.
type agent struct {
	ConfigPaths []string    `json:"config_paths"` // READ ORDER, not sorted
	Outcome     string      `json:"outcome"`
	Role        string      `json:"role"`
	Declared    *declared   `json:"declared"` // null when no file could be read
	Unmapped    []string    `json:"unmapped"`
	Secrets     []string    `json:"secrets"`
	Environment environment `json:"environment"`
	DataDir     *dataDir    `json:"data_dir,omitempty"`
}

// environment is the packaged unit's EnvironmentFile, reduced to variable names.
// The agent decodes no settings from it; an operator puts AWS_* and friends here,
// so its values are never published.
type environment struct {
	Path    string   `json:"path"`
	Outcome string   `json:"outcome"`
	Names   []string `json:"names"`
}

// declared is the allowlist of agent settings this build models. A scalar is a
// pointer because "the files never said" and "the files said false" are
// different facts; a list is always an array.
type declared struct {
	Region             *string      `json:"region"`
	Datacenter         *string      `json:"datacenter"`
	Name               *string      `json:"name"`
	DataDir            *string      `json:"data_dir"`
	PluginDir          *string      `json:"plugin_dir"`
	BindAddr           *string      `json:"bind_addr"`
	Addresses          endpoints    `json:"addresses"`
	Advertise          endpoints    `json:"advertise"`
	Ports              portsDecl    `json:"ports"`
	LogLevel           *string      `json:"log_level"`
	LogJSON            *bool        `json:"log_json"`
	LogFile            *string      `json:"log_file"`
	EnableDebug        *bool        `json:"enable_debug"`
	EnableSyslog       *bool        `json:"enable_syslog"`
	DisableUpdateCheck *bool        `json:"disable_update_check"` // a pointer in the daemon
	LeaveOnInterrupt   *bool        `json:"leave_on_interrupt"`
	LeaveOnTerminate   *bool        `json:"leave_on_terminate"`
	Server             serverDecl   `json:"server"`
	Client             clientDecl   `json:"client"`
	ACL                aclDecl      `json:"acl"`
	TLS                tlsDecl      `json:"tls"`
	Vault              []vaultDecl  `json:"vault"`
	Consul             []consulDecl `json:"consul"`
	UI                 uiDecl       `json:"ui"`
	Audit              auditDecl    `json:"audit"`
	Plugins            []pluginDecl `json:"plugins"`
}

// endpoints is the addresses/advertise shape: three strings the agent may also
// write as a go-sockaddr template, kept verbatim and never expanded.
type endpoints struct {
	HTTP *string `json:"http"`
	RPC  *string `json:"rpc"`
	Serf *string `json:"serf"`
}

// portsDecl is the closed port list: http 4646, rpc 4647, serf 4648.
type portsDecl struct {
	HTTP *int64 `json:"http"`
	RPC  *int64 `json:"rpc"`
	Serf *int64 `json:"serf"`
}

// serverDecl is the server block. `encrypt` is in `secrets[]`, by name.
type serverDecl struct {
	Enabled             *bool          `json:"enabled"`
	BootstrapExpect     *int64         `json:"bootstrap_expect"`
	AuthoritativeRegion *string        `json:"authoritative_region"`
	NonVotingServer     *bool          `json:"non_voting_server"`
	RaftProtocol        *int64         `json:"raft_protocol"`
	RaftLogstoreBackend *string        `json:"raft_logstore_backend"` // boltdb|wal as declared
	DataDir             *string        `json:"data_dir"`              // a default under data_dir
	LicensePath         *string        `json:"license_path"`
	LicensePresent      *bool          `json:"license_present"` // a Stat; the licence is never read
	ServerJoin          serverJoinDecl `json:"server_join"`
}

// serverJoinDecl is the server half of server_join: start_join is server-only.
type serverJoinDecl struct {
	RetryJoin     []string `json:"retry_join"`
	RetryMax      *int64   `json:"retry_max"`
	RetryInterval *string  `json:"retry_interval"`
	StartJoin     []string `json:"start_join"`
}

// clientJoinDecl is the client half: no start_join, because the daemon does not
// read one there and a field the file cannot use would be a published guess.
type clientJoinDecl struct {
	RetryJoin     []string `json:"retry_join"`
	RetryMax      *int64   `json:"retry_max"`
	RetryInterval *string  `json:"retry_interval"`
}

// clientDecl is the client block.
type clientDecl struct {
	Enabled           *bool          `json:"enabled"`
	Servers           []string       `json:"servers"` // union across files: the daemon appends
	ServerJoin        clientJoinDecl `json:"server_join"`
	NodeClass         *string        `json:"node_class"`
	NodePool          *string        `json:"node_pool"`
	MetaKeys          []string       `json:"meta_keys"`    // names: a value can hold anything
	OptionsKeys       []string       `json:"options_keys"` // names
	DriverAllowlist   []string       `json:"driver_allowlist"`
	DriverDenylist    []string       `json:"driver_denylist"`
	DisableRemoteExec *bool          `json:"disable_remote_exec"`
	ChrootEnvKeys     []string       `json:"chroot_env_keys"`
	Reserved          reservedDecl   `json:"reserved"`
	StateDir          *string        `json:"state_dir"`
	AllocDir          *string        `json:"alloc_dir"`
	HostNetworks      []string       `json:"host_networks"`
	HostVolumes       []hostVolume   `json:"host_volumes"`
}

// reservedDecl is the client's reservation: the four numbers a client keeps from
// receiving tasks, plus the port ranges it keeps free.
type reservedDecl struct {
	CPU           *int64  `json:"cpu"`
	Memory        *int64  `json:"memory"`
	Disk          *int64  `json:"disk"`
	ReservedPorts *string `json:"reserved_ports"`
}

// hostVolume is one `host_volume "name"` declaration: a host path a task may
// mount. The path is published; nothing under it is read.
type hostVolume struct {
	Name       string  `json:"name"`
	Path       *string `json:"path"`
	ReadOnly   *bool   `json:"read_only"`
	SourcePath string  `json:"source_path"`
}

// aclDecl publishes the switch and the cache TTLs. `replication_token` is a
// secret, published by name in `secrets[]`.
type aclDecl struct {
	Enabled               *bool   `json:"enabled"`
	TokenTTL              *string `json:"token_ttl"`
	PolicyTTL             *string `json:"policy_ttl"`
	RoleTTL               *string `json:"role_ttl"`
	TokenMinExpirationTTL *string `json:"token_min_expiration_ttl"`
	TokenMaxExpirationTTL *string `json:"token_max_expiration_ttl"`
}

// tlsDecl is Nomad's TLS block: one flat block, two listener switches and one
// set of material. `key_present` is a Stat; the key is never read.
type tlsDecl struct {
	HTTP                 *bool   `json:"http"`
	RPC                  *bool   `json:"rpc"`
	CAFile               *string `json:"ca_file"`
	CertFile             *string `json:"cert_file"`
	KeyFile              *string `json:"key_file"`
	KeyPresent           *bool   `json:"key_present"`
	VerifyServerHostname *bool   `json:"verify_server_hostname"`
	VerifyHTTPSClient    *bool   `json:"verify_https_client"`
	TLSMinVersion        *string `json:"tls_min_version"`
	RPCUpgradeMode       *bool   `json:"rpc_upgrade_mode"`
}

// vaultDecl is one `vault` block (Enterprise may declare several, by name).
type vaultDecl struct {
	Name               *string      `json:"name"`
	Enabled            *bool        `json:"enabled"` // a pointer in the daemon
	Address            *string      `json:"address"`
	Namespace          *string      `json:"namespace"`
	CreateFromRole     *string      `json:"create_from_role"`
	JWTAuthBackendPath *string      `json:"jwt_auth_backend_path"`
	CAFile             *string      `json:"ca_file"`
	CAPath             *string      `json:"ca_path"`
	CertFile           *string      `json:"cert_file"`
	KeyFile            *string      `json:"key_file"`
	KeyPresent         *bool        `json:"key_present"`
	TLSServerName      *string      `json:"tls_server_name"`
	TLSSkipVerify      *bool        `json:"tls_skip_verify"`
	DefaultIdentity    identityDecl `json:"default_identity"`
	SourcePath         string       `json:"source_path"`
}

// identityDecl is the server's default workload identity for Vault.
type identityDecl struct {
	Aud            []string `json:"aud"`
	TTL            *string  `json:"ttl"`
	Env            *bool    `json:"env"`
	File           *bool    `json:"file"`
	Filepath       *string  `json:"filepath"`
	ExtraClaimKeys []string `json:"extra_claim_keys"`
}

// consulDecl is one `consul` block. It has no `enabled`: the daemon has no such
// key and merges a default block into every configuration, so an empty
// `consul[]` means "this host wrote nothing", not "the integration is off".
type consulDecl struct {
	Name               *string `json:"name"`
	Address            *string `json:"address"`
	Namespace          *string `json:"namespace"`
	AutoAdvertise      *bool   `json:"auto_advertise"`
	ServerAutoJoin     *bool   `json:"server_auto_join"`
	ClientAutoJoin     *bool   `json:"client_auto_join"`
	ChecksUseAdvertise *bool   `json:"checks_use_advertise"`
	ServerServiceName  *string `json:"server_service_name"`
	ClientServiceName  *string `json:"client_service_name"`
	SSL                *bool   `json:"ssl"`
	VerifySSL          *bool   `json:"verify_ssl"`
	CAFile             *string `json:"ca_file"`
	CertFile           *string `json:"cert_file"`
	KeyFile            *string `json:"key_file"`
	KeyPresent         *bool   `json:"key_present"`
	GRPCAddress        *string `json:"grpc_address"`
	SourcePath         string  `json:"source_path"`
}

// uiDecl is the web UI block. Nomad merges a default `ui` block too, so
// `enabled: null` says the files never wrote it, not that the UI is off.
type uiDecl struct {
	Enabled      *bool   `json:"enabled"`
	ShowCLIHints *bool   `json:"show_cli_hints"`
	ConsulUIURL  *string `json:"consul_ui_url"`
	VaultUIURL   *string `json:"vault_ui_url"`
	LabelText    *string `json:"label_text"`
}

// auditDecl is the Enterprise audit block. A sink's path is published; the log
// is never read.
type auditDecl struct {
	Enabled *bool        `json:"enabled"`
	Sinks   []sinkDecl   `json:"sinks"`
	Filters []filterDecl `json:"filters"`
}

// sinkDecl is one `sink "name"` block.
type sinkDecl struct {
	Name              string  `json:"name"`
	Type              *string `json:"type"`
	DeliveryGuarantee *string `json:"delivery_guarantee"`
	Format            *string `json:"format"`
	Mode              *string `json:"mode"`
	Path              *string `json:"path"`
	RotateBytes       *int64  `json:"rotate_bytes"`
	RotateDuration    *string `json:"rotate_duration"`
	RotateMaxFiles    *int64  `json:"rotate_max_files"`
	SourcePath        string  `json:"source_path"`
}

// filterDecl is one `filter "name"` block: the events kept out of the audit log.
type filterDecl struct {
	Name       string   `json:"name"`
	Type       *string  `json:"type"`
	Endpoints  []string `json:"endpoints"`
	Stages     []string `json:"stages"`
	Operations []string `json:"operations"`
	SourcePath string   `json:"source_path"`
}

// pluginDecl publishes the two switch values whose meaning is documented and the
// config keys, never the config: a driver's config map is free-form and the
// Docker driver's `auth.config` is a credentials file.
type pluginDecl struct {
	Name            string   `json:"name"`
	Enabled         *bool    `json:"enabled"`
	AllowPrivileged *bool    `json:"allow_privileged"`
	ArgsCount       int      `json:"args_count"` // the count, never the argv
	ConfigKeys      []string `json:"config_keys"`
	SourcePath      string   `json:"source_path"`
}

// dataDir is the shape of the agent's state: Stats, one bounded listing, and the
// three paths the daemon documents as defaults under the top-level data_dir.
type dataDir struct {
	Path     string      `json:"path"`
	Present  bool        `json:"present"`
	Server   serverState `json:"server"`
	Client   pathState   `json:"client"`
	Alloc    allocState  `json:"alloc"`
	Keystore pathState   `json:"keystore"`
}

// serverState is the replicated log and the gossip identity.
type serverState struct {
	Path           string `json:"path"`
	Present        bool   `json:"present"`
	RaftDirPresent bool   `json:"raft_dir_present"`
	RaftDBPresent  bool   `json:"raft_db_present"`
	RaftDBBytes    *int64 `json:"raft_db_bytes"`
	SerfDirPresent bool   `json:"serf_dir_present"`
}

// pathState is a directory the collector only Stats.
type pathState struct {
	Path    string `json:"path"`
	Present bool   `json:"present"`
}

// allocState is the client's allocation directory: a count and a cut flag, never
// a listing of allocation ids. `entries` is null when the directory exists and
// refused its listing — a rejected listing is our limit, not an empty client.
type allocState struct {
	Path      string `json:"path"`
	Present   bool   `json:"present"`
	Entries   *int   `json:"entries"`
	Truncated bool   `json:"truncated"`
}

// conflict is one modelled scalar both declarations actually set, and they
// disagree. `winner_path` is a string here: the ladder is one directory, whose
// order is lexical (SPECS.md §6.28).
type conflict struct {
	Key        string          `json:"key"`
	Values     []conflictValue `json:"values"`
	WinnerPath string          `json:"winner_path"`
}

// conflictValue is one file's declaration. `value` is null for a key in
// `secrets[]`: a conflict is still a fact, the value is not ours to publish.
type conflictValue struct {
	Path  string  `json:"path"`
	Value *string `json:"value"`
}

// ignoredRow is a declaration the daemon discarded: a later empty value, or an
// earlier list the next non-empty one replaced. `value` is null when the
// declaration is not a scalar (a replaced list) or is in `secrets[]`.
type ignoredRow struct {
	Path   string  `json:"path"`
	Key    string  `json:"key"`
	Value  *string `json:"value"`
	Reason string  `json:"reason"`
}

// sourceRow is one ladder entry: the directory or a file read from it.
type sourceRow struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// evidenceRow is what proves the agent is installed, and what proves one ran.
type evidenceRow struct {
	Kind    string `json:"kind"` // binary|data_dir
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
}

// Config is the collector's slice of keywords.yaml.
type Config = config.Nomad

// scan carries one collection.
type scan struct {
	ctx  *engine.Context
	root *fsx.Root
	cfg  Config

	files    []string
	sources  []sourceRow
	evidence []evidenceRow

	scalars map[string][]occurrence
	lists   map[string][]listOccurrence
	complex []string

	extracted extracted

	environment environment

	conflicts []conflict
	ignored   []ignoredRow
	unmapped  []string
	secrets   []string

	denied           []string
	budget           []string
	unparsable       []string
	unparsableReason []string

	agent *agent
}

// occurrence is one file's declaration of one scalar path, in read order.
type occurrence struct {
	path  string
	value string
}

// listOccurrence is one file's declaration of one list key, in read order.
type listOccurrence struct {
	path   string
	values []string
}

// sortAll makes two runs of the same tree agree. `agent.config_paths` is left
// alone: its order is the merge order, which is the fact.
func (s *scan) sortAll() {
	sort.Slice(s.sources, func(i, j int) bool {
		if s.sources[i].Source != s.sources[j].Source {
			return s.sources[i].Source < s.sources[j].Source
		}
		return s.sources[i].Path < s.sources[j].Path
	})
	sort.Slice(s.evidence, func(i, j int) bool {
		if s.evidence[i].Kind != s.evidence[j].Kind {
			return s.evidence[i].Kind < s.evidence[j].Kind
		}
		return s.evidence[i].Path < s.evidence[j].Path
	})
	sort.Slice(s.conflicts, func(i, j int) bool { return s.conflicts[i].Key < s.conflicts[j].Key })
	sort.Slice(s.ignored, func(i, j int) bool {
		if s.ignored[i].Path != s.ignored[j].Path {
			return s.ignored[i].Path < s.ignored[j].Path
		}
		return s.ignored[i].Key < s.ignored[j].Key
	})
	sort.Strings(s.unmapped)
	sort.Strings(s.secrets)
	s.sortDeclared()
}

// sortDeclared orders the named-block rows, which are published one per
// declaration: (name, source_path), so a host with two files is stable whatever
// the directory listing did. The lists inside a row are sorted too, since a set
// written in another order is the same declaration.
func (s *scan) sortDeclared() {
	if s.agent == nil || s.agent.Declared == nil {
		return
	}
	d := s.agent.Declared
	sort.Slice(d.Plugins, func(i, j int) bool {
		if d.Plugins[i].Name != d.Plugins[j].Name {
			return d.Plugins[i].Name < d.Plugins[j].Name
		}
		return d.Plugins[i].SourcePath < d.Plugins[j].SourcePath
	})
	sort.Slice(d.Client.HostVolumes, func(i, j int) bool {
		if d.Client.HostVolumes[i].Name != d.Client.HostVolumes[j].Name {
			return d.Client.HostVolumes[i].Name < d.Client.HostVolumes[j].Name
		}
		return d.Client.HostVolumes[i].SourcePath < d.Client.HostVolumes[j].SourcePath
	})
	sort.Slice(d.Vault, func(i, j int) bool {
		if order := cmpString(d.Vault[i].Name, d.Vault[j].Name); order != 0 {
			return order < 0
		}
		return d.Vault[i].SourcePath < d.Vault[j].SourcePath
	})
	for i := range d.Vault {
		sort.Strings(d.Vault[i].DefaultIdentity.Aud)
	}
	sort.Slice(d.Consul, func(i, j int) bool {
		if order := cmpString(d.Consul[i].Name, d.Consul[j].Name); order != 0 {
			return order < 0
		}
		return d.Consul[i].SourcePath < d.Consul[j].SourcePath
	})
	sort.Slice(d.Audit.Sinks, func(i, j int) bool {
		if d.Audit.Sinks[i].Name != d.Audit.Sinks[j].Name {
			return d.Audit.Sinks[i].Name < d.Audit.Sinks[j].Name
		}
		return d.Audit.Sinks[i].SourcePath < d.Audit.Sinks[j].SourcePath
	})
	sort.Slice(d.Audit.Filters, func(i, j int) bool {
		if d.Audit.Filters[i].Name != d.Audit.Filters[j].Name {
			return d.Audit.Filters[i].Name < d.Audit.Filters[j].Name
		}
		return d.Audit.Filters[i].SourcePath < d.Audit.Filters[j].SourcePath
	})
	for i := range d.Audit.Filters {
		sort.Strings(d.Audit.Filters[i].Endpoints)
		sort.Strings(d.Audit.Filters[i].Stages)
		sort.Strings(d.Audit.Filters[i].Operations)
	}
}

// cmpString orders two optional strings with the absent value first, so a block
// that never wrote a `name` sorts before one that did.
func cmpString(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case *a < *b:
		return -1
	case *a > *b:
		return 1
	}
	return 0
}
