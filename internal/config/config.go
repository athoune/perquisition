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
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

//go:embed keywords.yaml
var raw []byte

// Keywords is the typed view of keywords.yaml.
type Keywords struct {
	Version   int       `yaml:"version"`
	Exec      Exec      `yaml:"exec"`
	Collector Collector `yaml:"collector"`
	Walk      Walk      `yaml:"walk"`
	Systemd   Systemd   `yaml:"systemd"`
	Network   Network   `yaml:"network"`
	Sudo      Sudo      `yaml:"sudo"`
	Ansible   Ansible   `yaml:"ansible"`
	Packages  Packages  `yaml:"packages"`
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
	return nil
}
