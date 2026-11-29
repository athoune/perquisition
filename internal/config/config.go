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
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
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
	Machine     Machine     `yaml:"machine"`
	Vpn         Vpn         `yaml:"vpn"`
	Supervisors Supervisors `yaml:"supervisors"`
	Vhosts      Vhosts      `yaml:"vhosts"`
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

// Packages holds package-DB and container constants.
type Packages struct {
	// DockerSockets are tried in order.
	DockerSockets []string `yaml:"docker_sockets"`
	// RawDB bounds --collect-raw-pkgdb.
	RawDB RawDB `yaml:"raw_db"`
}

// RawDB bounds the raw package-DB export.
type RawDB struct {
	MaxFileBytes  int64 `yaml:"max_file_bytes"`
	MaxTotalBytes int64 `yaml:"max_total_bytes"`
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
// §6.18). Presence markers are absent on purpose: they are runtime evidence
// and are configured with the collectors that publish them.
type Supervisors struct {
	Budget      SupervisorsBudget `yaml:"budget"`
	Supervisord SupervisordPaths  `yaml:"supervisord"`
	S6          ServiceDirs       `yaml:"s6"`
	Runit       ServiceDirs       `yaml:"runit"`
	Dinit       ServiceDirs       `yaml:"dinit"`
	Cron        CronPaths         `yaml:"cron"`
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

// Vhosts holds the ladders of the vhosts collector (SPECS.md §6.22).
//
// The budgets sit directly under `vhosts:` and belong to the platform: every
// engine reads through them, so two engines can never publish two different
// meanings of "the file budget". The five engine blocks are one shape each,
// because the spec writes one YAML block per engine and a parser package owns
// exactly one of them (AGENTS.md).
type Vhosts struct {
	// MaxFilesPerInstance bounds the files one engine may read for this host.
	MaxFilesPerInstance int `yaml:"max_files_per_instance"`
	// MaxBytesPerFile bounds one configuration file. A truncated read is
	// published as ours, never handed to a parser.
	MaxBytesPerFile int64 `yaml:"max_bytes_per_file"`
	// MaxIncludeDepth bounds an Include chain, on top of the realpath cycle
	// check: a cycle is detected by name, not by running out of depth.
	MaxIncludeDepth int `yaml:"max_include_depth"`
	// MaxDeclarations bounds the virtual hosts published per engine.
	MaxDeclarations int `yaml:"max_declarations"`
	// MaxGlobMatches bounds one include pattern's expansion.
	MaxGlobMatches int `yaml:"max_glob_matches"`

	Nginx   VhostPaths `yaml:"nginx"`
	Apache  VhostPaths `yaml:"apache"`
	Haproxy VhostPaths `yaml:"haproxy"`
	Caddy   VhostPaths `yaml:"caddy"`
	Traefik VhostPaths `yaml:"traefik"`
}

// VhostPaths is one engine's ladder: the files (or directories) the engine
// loads, plus the disabled tree its packaging keeps declarations in.
//
// One type for five engines on purpose. The fields are the four shapes the
// spec names — `main`, `disabled`, `autosave`, `caddyfile`, `static` — and a
// parser that needs none of them simply does not read one. A per-engine type
// would put five agents on one shared file, which is the conflict the layout
// exists to avoid.
type VhostPaths struct {
	Main      []string `yaml:"main"`
	Disabled  []string `yaml:"disabled"`
	Autosave  []string `yaml:"autosave"`
	Caddyfile []string `yaml:"caddyfile"`
	Static    []string `yaml:"static"`
}

// Loaded is every path this engine's ladder names, in a stable order: the
// loaded files first, the disabled tree last, because the two answer different
// questions and a caller must not mix them (SPECS.md §6.22).
func (v VhostPaths) Loaded() []string {
	out := make([]string, 0, len(v.Main)+len(v.Autosave)+len(v.Caddyfile)+len(v.Static))
	out = append(out, v.Main...)
	out = append(out, v.Autosave...)
	out = append(out, v.Caddyfile...)
	out = append(out, v.Static...)
	return out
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
	if err := k.Vhosts.validate(); err != nil {
		return err
	}
	return nil
}

// validate refuses a vhosts block that would silently read nothing (§1.4), and
// an engine with no ladder at all: an engine that names no path can never be
// found, and "not found" would then be a claim about the host rather than about
// the configuration.
func (v *Vhosts) validate() error {
	budgets := []struct {
		name string
		val  int64
	}{
		{"max_files_per_instance", int64(v.MaxFilesPerInstance)},
		{"max_bytes_per_file", v.MaxBytesPerFile},
		{"max_include_depth", int64(v.MaxIncludeDepth)},
		{"max_declarations", int64(v.MaxDeclarations)},
		{"max_glob_matches", int64(v.MaxGlobMatches)},
	}
	for _, b := range budgets {
		if b.val <= 0 {
			return fmt.Errorf("config: vhosts.%s must be positive (a zero budget reads nothing)", b.name)
		}
	}
	engines := []struct {
		name string
		val  VhostPaths
	}{
		{"nginx", v.Nginx},
		{"apache", v.Apache},
		{"haproxy", v.Haproxy},
		{"caddy", v.Caddy},
		{"traefik", v.Traefik},
	}
	for _, e := range engines {
		if len(e.val.Loaded()) == 0 {
			return fmt.Errorf("config: vhosts.%s names no loaded path; that engine could never be found", e.name)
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
