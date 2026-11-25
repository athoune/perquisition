package engine

// SchemaVersion is the semver of the envelope shape. Major bumps mean a
// breaking field change, minor bumps an addition (SPECS.md §3). Phase 2 reads
// this before it reads anything else.
const SchemaVersion = "1.0.0"

// Envelope is the single JSON object the probe prints on STDOUT.
type Envelope struct {
	SchemaVersion string             `json:"schema_version"`
	Probe         Probe              `json:"probe"`
	Audit         Audit              `json:"audit"`
	Results       map[string]*Result `json:"results"`
}

// Probe identifies the binary and the configuration that produced the audit.
// Without ConfigSHA256, two audits from the same version are not comparable.
type Probe struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	BuiltAt      string `json:"built_at"`
	ConfigSHA256 string `json:"config_sha256"`
}

// Mode says whether the audit describes the running machine or a mounted tree.
type Mode string

const (
	// ModeLive audits the host the probe runs on.
	ModeLive Mode = "live"
	// ModeOffline audits a filesystem image: config-level only.
	ModeOffline Mode = "offline"
)

// Audit is the context of the run: when, where, as whom, and what was asked for.
type Audit struct {
	// ID correlates this audit across copies. Generated per run, not derived
	// from the host, so two audits of the same machine are distinguishable.
	ID         string `json:"id"`
	Mode       Mode   `json:"mode"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
	DurationMS int64  `json:"duration_ms"`

	Hostname  string  `json:"hostname"`
	MachineID *string `json:"machine_id"`
	BootID    *string `json:"boot_id"`
	Kernel    string  `json:"kernel"`
	Arch      string  `json:"arch"`

	// Container and InitSystem are the init collector's verdict, hoisted here
	// because every consumer needs them before it looks at results.
	Container  *bool   `json:"container"`
	InitSystem *string `json:"init_system"`

	Privileges Privileges `json:"privileges"`
	// SampleWindowMS is the measurement window actually used (0 when --sample 0).
	SampleWindowMS int64 `json:"sample_window_ms"`
	// PeakRSSBytes is the probe's own peak RSS (VmHWM). Published so the memory
	// budget is measured at every release, not asserted (SPECS.md §4).
	PeakRSSBytes *int64 `json:"peak_rss_bytes"`

	// Root is the audited directory in offline mode; null when live.
	Root *string `json:"root"`

	// Requested, Implicit and Excluded make the selection auditable: a missing
	// collector must never be confused with a collector that was not asked for.
	Requested []string `json:"requested"`
	Implicit  []string `json:"implicit"`
	Excluded  []string `json:"excluded"`
}

// Privileges is who the probe was when it looked. `is_root` is uid-based and
// therefore misleading in a container; CapEff is the authoritative answer for
// what the probe could actually do.
type Privileges struct {
	UID    int   `json:"uid"`
	EUID   int   `json:"euid"`
	GID    int   `json:"gid"`
	EGID   int   `json:"egid"`
	Groups []int `json:"groups"`
	IsRoot bool  `json:"is_root"`
	// CapEff is the effective capability mask as hex, from /proc/self/status.
	// Null when /proc is unreadable (offline mode).
	CapEff *string `json:"cap_eff"`
	// CapEffNames is CapEff decoded, so a human does not have to.
	CapEffNames []string `json:"cap_eff_names,omitempty"`
}
