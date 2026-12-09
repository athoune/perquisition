// Package ssh reports the SSH policy a host declares (SPECS.md §6.25): which
// server implements it, which files are in force, which of their lines are
// dead, and whether the host keys would let the daemon start.
//
// Three of §6.25's refusals shape the code:
//
//   - Nothing runs and nothing listens. `Port`/`ListenAddress` are settings; a
//     socket that answers is `network`'s (§6.9) and a service that is up is
//     `supervisors`'s (§6.19). §3.1 forbids the join inside the probe, and
//     "declared and not listening" is exactly the finding the split makes
//     visible.
//   - No default is invented. A keyword the host never sets is absent from
//     `settings[]`; which value a given OpenSSH release would fall back to is
//     a property of the release, and it belongs to the local phase with the
//     packaged version (§12), not to a table that is wrong on every host older
//     than the probe.
//   - dropbear is detected and never parsed. It has no configuration file —
//     its policy is an argv grammar in /etc/conf.d/dropbear — so it is
//     published as a `servers[]` row with `outcome: "not_parsed"` that forces
//     `partial`, never as an empty list and never as a silent absence.
//
// Paths are constants rather than a keywords.yaml block because they are
// properties of OpenSSH's build (sysconfdir /etc/ssh, sbindir /usr/sbin), not
// detection tunables — the §6.20/§6.23 precedent, not the §6.22 one.
package ssh

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/outcomes"
)

// The detection ladder (SPECS.md §6.25). Every entry is consulted on every
// host: "nothing here" and "I did not look" stay two different findings.
const (
	mainConfig     = "/etc/ssh/sshd_config"
	configDropDir  = "/etc/ssh/sshd_config.d"
	hostKeyDir     = "/etc/ssh"
	confdSshd      = "/etc/conf.d/sshd"
	sshdBinary     = "/usr/sbin/sshd"
	dropbearBinary = "/usr/sbin/dropbear"
	dropbearDir    = "/etc/dropbear"
	confdDropbear  = "/etc/conf.d/dropbear"
)

// Budgets (SPECS.md §6.25). The row caps exist so a crafted tree cannot make
// the probe unbounded, and every cut names itself in a note (AGENTS.md rule 8).
// A file cut by a cap is not parsed: half a policy file can invent a grant the
// host never made, the §6.11 rule for a truncated sudoers.
const (
	maxConfigFiles  = 64
	maxConfigBytes  = 1 << 20
	maxIncludeDepth = 16
	maxKeyFiles     = 64
	maxKeyFileBytes = 64 << 10
	maxSettings     = 2048
	// maxMatches bounds `matches[]`. The spec's budget list does not name it,
	// and the settings cap cannot: a Match block adds a row here without
	// adding one there. Named in its note when it fires, like every other.
	maxMatches = 256
)

// The published outcome vocabulary of §6.25, reusing §6.22's words.
const (
	outcomeRead         = outcomes.Read
	outcomeAbsent       = outcomes.Absent
	outcomeDenied       = outcomes.Denied
	outcomeUnparsable   = outcomes.Unparsable
	outcomeFailed       = outcomes.Failed
	outcomeNotAttempted = outcomes.NotAttempted
	outcomeNotParsed    = "not_parsed"
)

// The settings resolution vocabulary of §6.25.
const (
	statusEffective   = "effective"
	statusShadowed    = "shadowed"
	statusAccumulated = "accumulated"
	statusAmbiguous   = "ambiguous"
	statusUnmodelled  = "unmodelled"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:    "ssh",
		Summary: "SSH server policy: declared configuration, dead lines, host keys; dropbear detected, not parsed",
		// The whole answer is file reads, so a mounted image answers it
		// completely — one of the few questions this tool can ask of an image
		// that never booted (§6.25).
		RuntimeOnly: false,
		// `sshd_config` is world-readable on a default Debian or Alpine
		// install, but some hardened packagings ship it readable by root only,
		// and that refusal is a `partial` naming the path, never a skip.
		Privileged: true,
		// The default wave: no Facts dependency, no exec, no database.
		Priority: 50,
	}
}

// data is the collector's answer. Every list is non-nil and sorted, with the
// one exception the spec states: `config_paths` is in read order, because
// which occurrence wins is decided by that order (§6.25's exception to
// AGENTS.md rule 5, the `sudo.files` precedent).
type data struct {
	Servers   []server    `json:"servers"`
	Settings  []setting   `json:"settings"`
	Matches   []matchRow  `json:"matches"`
	Overrides []override  `json:"overrides"`
	Sources   []sourceRow `json:"sources"`
}

// server is one SSH daemon this host declares. `instance` is "system" for
// both engines in this cut: one daemon per host, and a chrooted second sshd
// is a §12 candidate, not a guess this collector will publish.
type server struct {
	ID          string   `json:"id"`
	Engine      string   `json:"engine"`
	Instance    string   `json:"instance"`
	Binary      *string  `json:"binary"`
	ConfigPaths []string `json:"config_paths"`
	// Outcome describes the *configuration read*, not the server's presence:
	// `detected_by` is what proves the server is there. `not_parsed` is the
	// dropbear row.
	Outcome    string   `json:"outcome"`
	DetectedBy []string `json:"detected_by"`
	// HostKeys is published for the parsed engine only. A dropbear row omits
	// it rather than publishing `[]` — an empty list says "there is none",
	// and which files dropbear would load is an argv question this build
	// refuses to answer (§3, the null-plus-note rule applied to a list).
	HostKeys []hostKey `json:"host_keys,omitempty"`
}

// hostKey is one host key file. The private file is stat'ed and never opened
// (§6.25); only the `.pub` is read, for the type and the fingerprint.
type hostKey struct {
	Path string `json:"path"`
	// Type is read from the file name and is not a closed list:
	// `ssh_host_mldsa44_ed25519_key` is already in sshd(8), and a name this
	// build has never heard of is published verbatim rather than dropped.
	Type string `json:"type"`
	// NamedBy says how sshd comes to load it: `directive` when a HostKey line
	// names the file; `default_path` when nothing does and the conventional
	// location is what sshd loads; `not_loaded` when HostKey directives exist
	// and do not name it — in that case sshd loads only what the directives
	// say, and a key sitting in /etc/ssh uninvited is dead weight the
	// operator should see. The spec documents the first two values; the
	// third is the honest completion of "a HostKey directive is authoritative
	// over the conventional name", and it is flagged in the PR description.
	NamedBy       string  `json:"named_by"`
	Public        bool    `json:"public"`
	Fingerprint   *string `json:"fingerprint"`
	Mode          string  `json:"mode"`
	OwnedByRoot   *bool   `json:"owned_by_root"`
	PermissionsOK bool    `json:"permissions_ok"`
}

// setting is one keyword line, anchored where it was read.
type setting struct {
	Keyword string `json:"keyword"`
	// Verbatim is the line as read, trimmed: the anchor a human diffs
	// against the host's own file.
	Verbatim string `json:"verbatim"`
	// Args is tokenised with quotes stripped; a double-quoted argument
	// carries spaces, and truncating one silently in a security policy is
	// the wrong kind of cheap.
	Args []string `json:"args"`
	// Scope is "global" or "match:<id>" — the block the line applies in.
	Scope string `json:"scope"`
	// Status says what sshd would do with this occurrence, and no more:
	//   effective   first obtained where its scope applies and nothing
	//               earlier applies to any overlapping scope
	//   shadowed    provably dead — an earlier occurrence in the global
	//               scope or in the same Match block was obtained first
	//   accumulated the keyword accumulates; every occurrence is in force
	//   ambiguous   the fate depends on which Match block a connection
	//               matches, and no file can decide that
	//   unmodelled  published verbatim; this build does not claim which
	//               occurrence sshd uses for it
	Status     string  `json:"status"`
	ShadowedBy *origin `json:"shadowed_by"`
	Origin     origin  `json:"origin"`
}

// origin is where a line was read: the path it was read through, the
// canonical in-root path that deduplicates two spellings of one file, and the
// line number.
type origin struct {
	Path     string `json:"path"`
	Realpath string `json:"realpath"`
	Line     int    `json:"line"`
}

// matchRow is one `Match` block opener, in read order: the id is the index
// settings reference in their scope.
type matchRow struct {
	ID       int      `json:"id"`
	Criteria string   `json:"criteria"`
	Args     []string `json:"args"`
	Origin   origin   `json:"origin"`
}

// override is a declaration found in /etc/conf.d/sshd that can move the
// configuration: `cfgfile=` points the daemon at another file and
// `command_args=` adds `-o` overrides. The file is shell, and §6.1 already
// refuses `ExecStart` for the same reason, so the declaration is published
// and never evaluated — `in_force` is always null in this build, and a
// declared override forces `partial` because the file we read may not be the
// file in force.
type override struct {
	Path     string   `json:"path"`
	Line     int      `json:"line"`
	Kind     string   `json:"kind"` // cfgfile|args|binary
	Variable string   `json:"variable"`
	Args     []string `json:"args"`
	InForce  *bool    `json:"in_force"` // always null in this build
}

// sourceRow is one file opened or refused (§6.25: a path the collector only
// stat'ed lives in `servers[].binary`, `host_keys[]` or `detected_by` — one
// fact in two places is how a reader learns to distrust both).
type sourceRow struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// scan carries one collection. Every degrade is recorded with its reason and
// the first one in spec order carries the status code; the rest become notes,
// so a partial always says everything that is missing, not just the first
// thing (§1.3).
type scan struct {
	ctx     *engine.Context
	root    *fsx.Root
	servers []server
	sources []sourceRow

	// The parsed half, filled by the resolver.
	res resolverResult

	openSSHBinary  string
	dropbearBinary string
	deniedPaths    []string
	budgetMsgs     []string
	overrideRows   []override
	hasOverride    bool
	hasDropbear    bool
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	s := &scan{ctx: ctx, root: ctx.Root}
	s.run()

	if len(s.servers) == 0 {
		return engine.Skippedf(engine.CodeNotFound,
			"no SSH server on this host (checked %s)",
			strings.Join([]string{
				mainConfig, sshdBinary, hostKeyDir, dropbearBinary, dropbearDir,
			}, ", "))
	}
	return s.result()
}

// run walks the ladders in a fixed order: detection first (it decides whether
// there is anything to parse), then the configuration, then the host keys
// (which need the HostKey directives the parse produced).
func (s *scan) run() {
	s.scanOpenSSH()
	s.scanDropbear()

	sort.Slice(s.servers, func(i, j int) bool {
		if s.servers[i].Engine != s.servers[j].Engine {
			return s.servers[i].Engine < s.servers[j].Engine
		}
		return s.servers[i].Instance < s.servers[j].Instance
	})
	sort.Slice(s.sources, func(i, j int) bool {
		if s.sources[i].Source != s.sources[j].Source {
			return s.sources[i].Source < s.sources[j].Source
		}
		return s.sources[i].Path < s.sources[j].Path
	})
	sort.Slice(s.overrideRows, func(i, j int) bool {
		if s.overrideRows[i].Path != s.overrideRows[j].Path {
			return s.overrideRows[i].Path < s.overrideRows[j].Path
		}
		return s.overrideRows[i].Line < s.overrideRows[j].Line
	})
}

// result assembles the status: ok only when every consulted path answered and
// every detected server was parsed, the first degrade in the spec's order
// carrying the code and every other reason attached as a note.
func (s *scan) result() *engine.Result {
	out := data{
		Servers:   s.servers,
		Settings:  s.res.settings,
		Matches:   s.res.matches,
		Overrides: s.overrideRows,
		Sources:   s.sources,
	}
	if len(out.Settings) == 0 {
		out.Settings = []setting{}
	}
	if len(out.Matches) == 0 {
		out.Matches = []matchRow{}
	}
	if len(out.Overrides) == 0 {
		out.Overrides = []override{}
	}
	if len(out.Sources) == 0 {
		out.Sources = []sourceRow{}
	}

	var res *engine.Result
	switch {
	case len(s.deniedPaths) > 0:
		res = engine.Partialf(engine.CodePermission, out,
			"%d sshd path(s) refused; those declarations are missing (see sources[])",
			len(s.deniedPaths))
	case len(s.budgetMsgs) > 0:
		res = engine.Partial(engine.CodeBudget, s.budgetMsgs[0], out)
	case s.hasOverride:
		res = engine.Partial(engine.CodeIncomplete,
			"a /etc/conf.d/sshd declaration can move the configuration: the file in force is not decidable from the files alone (see overrides[])", out)
	case s.hasDropbear:
		res = engine.Partialf(engine.CodeNotImplemented, out,
			"dropbear is installed and this build does not parse it: its policy is not published (see servers[])")
	default:
		return engine.OK(out)
	}

	if len(s.budgetMsgs) > 1 {
		for _, msg := range s.budgetMsgs[1:] {
			res = res.WithNote(msg)
		}
	}
	if s.hasOverride {
		for _, o := range s.overrideRows {
			res = res.WithNote(fmt.Sprintf("/etc/conf.d/sshd declares %s at line %d; not evaluated",
				o.Variable, o.Line))
		}
	}
	for _, p := range s.deniedPaths {
		res = res.WithNotePath("could not be read", p)
	}
	if s.hasDropbear {
		res = res.WithNote("dropbear's policy lives in /etc/conf.d/dropbear flags, a grammar this build does not parse")
	}
	return res
}

// scanOpenSSH walks the OpenSSH ladder: binary, main configuration with its
// includes, the conventional drop-in directory, /etc/conf.d/sshd and the host
// key directory.
func (s *scan) scanOpenSSH() {
	detected := []string{}

	if binary, ok := s.statBinary(sshdBinary); ok {
		detected = append(detected, "binary")
		s.openSSHBinary = binary
	}
	s.hasOverride, s.overrideRows = s.readConfd()
	if s.hasOverride {
		detected = append(detected, "confd")
	}

	// The main configuration is read even when nothing else proves the
	// server: the refusal itself is the finding (§1.3), and a host with no
	// binary and no keys but a configuration is still a host someone
	// configured.
	s.res = s.resolveConfig()

	// A refused or failed main configuration still proves the server:
	// something is there, and "we could not read it" is not "no SSH here"
	// (§1.3 — the case the §7 matrix's non-root column exists for).
	if s.res.mainOutcome != "" && s.res.mainOutcome != outcomeAbsent {
		detected = append(detected, "config")
	}
	if s.root.IsDir(configDropDir) {
		detected = append(detected, "config_dir")
	}

	keys, keysSeen := s.collectHostKeys(s.res.hostKeyPaths, s.res.hostKeyDeclared)
	if keysSeen {
		detected = append(detected, "host_keys")
	}

	if len(detected) == 0 {
		// Nothing names OpenSSH: the ladder's absent rows stay in sources[]
		// (we did look), but no server row is published.
		return
	}

	outcome := outcomeRead
	switch {
	case len(s.deniedPaths) > 0:
		outcome = outcomeDenied
	case len(s.res.filesRead) == 0:
		outcome = outcomeAbsent
	}

	srv := server{
		ID:          "openssh:system",
		Engine:      "openssh",
		Instance:    "system",
		ConfigPaths: s.res.filesRead,
		Outcome:     outcome,
		DetectedBy:  sortedCopy(detected),
		HostKeys:    keys,
	}
	if s.openSSHBinary != "" {
		rel := strings.TrimPrefix(sshdBinary, "/")
		srv.Binary = &rel
	}
	if srv.ConfigPaths == nil {
		srv.ConfigPaths = []string{}
	}
	if srv.HostKeys == nil {
		// A list is an array, never null (§3): no keys found is `[]`.
		srv.HostKeys = []hostKey{}
	}
	s.servers = append(s.servers, srv)
}

// scanDropbear detects the other SSH server and refuses to parse it: the
// detection is the fact, and half a flag table would publish OpenSSH's
// semantics under dropbear's name (§6.25).
func (s *scan) scanDropbear() {
	detected := []string{}
	if binary, ok := s.statBinary(dropbearBinary); ok {
		detected = append(detected, "binary")
		s.dropbearBinary = binary
	}
	if s.root.IsDir(dropbearDir) {
		detected = append(detected, "config_dir")
	}
	if s.root.Exists(confdDropbear) {
		detected = append(detected, "confd")
	}
	if len(detected) == 0 {
		return
	}
	s.hasDropbear = true

	srv := server{
		ID:          "dropbear:system",
		Engine:      "dropbear",
		Instance:    "system",
		ConfigPaths: []string{},
		Outcome:     outcomeNotParsed,
		DetectedBy:  sortedCopy(detected),
	}
	if s.dropbearBinary != "" {
		srv.Binary = &s.dropbearBinary
	}
	s.servers = append(s.servers, srv)
}

// statBinary answers whether the daemon's binary exists inside the audited
// root. A stat, never an exec, never a PATH lookup.
func (s *scan) statBinary(path string) (string, bool) {
	if !s.root.Exists(path) {
		return "", false
	}
	return strings.TrimPrefix(path, "/"), true
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}
