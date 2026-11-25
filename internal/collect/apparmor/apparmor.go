// Package apparmor answers "is AppArmor on, what does it confine, and what is
// this probe itself confined by" (SPECS.md §6.6).
//
// File-first by design: /sys and /proc answer every question that matters, and
// helper binaries (systemctl, aa-status) only fill the gaps. Two rules shape
// the code:
//
//   - a field that could not be read is never an implied "disabled": null plus
//     a note is the only way to report "I could not ask" (SPECS.md §1.3);
//   - in --root mode nothing runtime is read at all. An image tree carries no
//     /sys and no /proc, and their absence there means "not looked at", never
//     "off" (SPECS.md §4).
package apparmor

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
	"github.com/athoune/perquisition/internal/fsx"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "apparmor",
		Summary:     "AppArmor status, profiles and our own confinement",
		RuntimeOnly: false,
		Privileged:  false,
		Priority:    50,
	}
}

// maxProfilesBytes bounds the securityfs listing: a host with tens of
// thousands of profiles fits, a runaway or hostile file does not (SPECS.md §1.4).
const maxProfilesBytes = 4 << 20

// maxInstalledFiles bounds the /etc/apparmor.d listing. Real distributions
// carry a few hundred profile files directly in that directory.
const maxInstalledFiles = 1024

// maxCurrentBytes bounds /proc/self/attr/current, which is one context, not a
// document.
const maxCurrentBytes = 4096

type data struct {
	// Enabled is /sys/module/apparmor/parameters/enabled: the kernel's own
	// Y/N. Null means the question could not be asked, never "disabled".
	Enabled *bool `json:"enabled"`
	// Profiles is the loaded set from /sys/kernel/security/apparmor/profiles.
	// Root-only on most hosts: null plus a note when unreadable, status ok.
	Profiles *profiles `json:"profiles"`
	// Current is our own confinement from /proc/self/attr/current.
	Current *string `json:"current"`
	// Installed counts the profile files directly in /etc/apparmor.d.
	Installed *installed `json:"installed"`
	// Service is the systemctl fallback (is-active/is-enabled apparmor). Null
	// offline, without systemd facts, or when systemctl is absent.
	Service *service `json:"service"`
	// AAStatus is the aa-status fallback, used only when the profiles file
	// itself was unreadable. It is a fallback, not a second source of truth.
	AAStatus *aaStatus `json:"aa_status"`
}

// profiles is the loaded set the kernel reports.
type profiles struct {
	Total    int `json:"total"`
	Enforce  int `json:"enforce"`
	Complain int `json:"complain"`
	// List is sorted by name so two runs on the same host compare clean.
	List []profile `json:"list"`
}

type profile struct {
	Name string `json:"name"`
	Mode string `json:"mode"` // "enforce" or "complain"
}

// installed counts what is on disk, which is not what is loaded: a profile
// file whose service never started sits here and not in Profiles.
type installed struct {
	Files     int  `json:"files"`
	Truncated bool `json:"truncated"`
}

type service struct {
	// Active/Enabled are the raw first words systemctl printed ("active",
	// "inactive", "disabled", "static", …), not a normalized verdict: this
	// collector reports what the host said.
	Active  *string `json:"active"`
	Enabled *string `json:"enabled"`
}

// aaStatus is the corroboration aa-status gives when the securityfs listing
// was out of reach.
type aaStatus struct {
	Loaded   *int `json:"loaded"`
	Enforce  *int `json:"enforce"`
	Complain *int `json:"complain"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	out := data{}
	var notes []string
	budget := false

	add := func(ns ...string) {
		for _, n := range ns {
			if n != "" {
				notes = append(notes, n)
			}
		}
	}
	withNotes := func(res *engine.Result) *engine.Result {
		for _, n := range notes {
			res = res.WithNote(n)
		}
		return res
	}

	var n []string
	var trunc bool

	if ctx.Offline {
		notes = append(notes,
			"offline mode: runtime data unavailable (/sys and /proc were not read, no binary executed)")
	} else {
		out.Enabled, n = readEnabled(ctx)
		add(n...)

		out.Profiles, n, trunc = readProfiles(ctx)
		add(n...)
		budget = budget || trunc

		out.Current, n = readCurrent(ctx)
		add(n...)

		// aa-status only where the file-based listing failed, and never when
		// we already know the module is off: asking a tool about a subsystem
		// the kernel just told us is unloaded is noise.
		if out.Profiles == nil && (out.Enabled == nil || *out.Enabled) {
			out.AAStatus, n = execAAStatus(ctx)
			add(n...)
		}

		out.Service, n = execService(ctx)
		add(n...)
	}

	out.Installed, n, trunc = readInstalled(ctx)
	add(n...)
	budget = budget || trunc

	switch {
	case !answered(out):
		if ctx.Offline {
			return withNotes(engine.Skipped(engine.CodeOffline,
				"offline mode: runtime data unavailable"))
		}
		return withNotes(engine.Skipped(engine.CodeNotFound,
			"no AppArmor artifact is present or readable on this host"))
	case budget:
		return withNotes(engine.Partial(engine.CodeBudget,
			"an explicit budget stopped a listing before it finished", out))
	default:
		return withNotes(engine.OK(out))
	}
}

// answered reports whether at least one source produced data. "We read
// nothing" is not an answer, and reporting it as ok would hide the gap.
func answered(d data) bool {
	return d.Enabled != nil || d.Profiles != nil || d.Current != nil ||
		d.Installed != nil || d.Service != nil || d.AAStatus != nil
}

// readEnabled maps /sys/module/apparmor/parameters/enabled to the kernel's
// Y/N answer.
func readEnabled(ctx *engine.Context) (*bool, []string) {
	// Without /sys/module the state is unknowable, not "off": this is the
	// non-Linux or unmounted-sysfs case, and guessing would send someone to a
	// server at 3 a.m. for nothing.
	if !ctx.Root.Exists("/sys/module") {
		return nil, []string{"/sys/module is absent: AppArmor kernel state is unknown"}
	}
	// A loaded (or built-in) module always publishes its directory in
	// /sys/module, so absence here is a real answer.
	if !ctx.Root.Exists("/sys/module/apparmor") {
		return ptr(false), []string{"apparmor kernel module is not loaded on this host"}
	}
	b, _, err := ctx.Root.ReadFileLimited("/sys/module/apparmor/parameters/enabled", 64)
	if err != nil {
		return nil, []string{err.Error()}
	}
	switch v := strings.TrimSpace(string(b)); v {
	case "Y":
		return ptr(true), nil
	case "N":
		// Present, loaded, and told us N: an audit finding in itself, so it
		// is data, not a gap.
		return ptr(false), nil
	default:
		return nil, []string{fmt.Sprintf(
			"unrecognized value %q in /sys/module/apparmor/parameters/enabled", v)}
	}
}

// readProfiles parses the securityfs listing into a sorted list. The file is
// root-only on most hosts, which is a note, never a degraded status
// (SPECS.md §6.6).
func readProfiles(ctx *engine.Context) (*profiles, []string, bool) {
	b, truncated, err := ctx.Root.ReadFileLimited(
		"/sys/kernel/security/apparmor/profiles", maxProfilesBytes)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, []string{"profile list is root-only on this host: " + err.Error()}, false
		}
		return nil, []string{
			"profile list unavailable (securityfs not mounted or AppArmor not loaded): " +
				err.Error()}, false
	}

	p, unparsed := parseProfiles(b)
	var notes []string
	if truncated {
		notes = append(notes, fmt.Sprintf(
			"profile list truncated at %d bytes: counts are a lower bound", maxProfilesBytes))
	}
	if unparsed > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d line(s) in the profile list did not match \"name (enforce|complain)\" and were skipped",
			unparsed))
	}
	return p, notes, truncated
}

// parseProfiles reads lines shaped " - <name> (enforce)" or "(complain)".
// Anything else is counted and reported rather than guessed at: a line this
// collector does not understand is a line the local phase must see.
func parseProfiles(b []byte) (*profiles, int) {
	out := &profiles{List: []profile{}}
	unparsed := 0

	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// securityfs prefixes each entry with "- ", but a parser that also
		// accepts the bare form costs nothing and survives a kernel change.
		line = strings.TrimPrefix(line, "- ")
		name, mode, ok := cutMode(line)
		if !ok {
			unparsed++
			continue
		}
		out.List = append(out.List, profile{Name: name, Mode: mode})
	}

	sort.Slice(out.List, func(i, j int) bool {
		if out.List[i].Name != out.List[j].Name {
			return out.List[i].Name < out.List[j].Name
		}
		return out.List[i].Mode < out.List[j].Mode
	})
	for _, p := range out.List {
		switch p.Mode {
		case "enforce":
			out.Enforce++
		case "complain":
			out.Complain++
		}
	}
	out.Total = len(out.List)
	return out, unparsed
}

// cutMode splits "name (mode)" at the last parenthetical and accepts only the
// two modes a loaded profile can be in.
func cutMode(line string) (name, mode string, ok bool) {
	open := strings.LastIndex(line, " (")
	if open < 0 || !strings.HasSuffix(line, ")") {
		return "", "", false
	}
	mode = line[open+2 : len(line)-1]
	switch mode {
	case "enforce", "complain":
	default:
		return "", "", false
	}
	name = strings.TrimSpace(line[:open])
	if name == "" {
		return "", "", false
	}
	return name, mode, true
}

// readCurrent is our own confinement. Null with a note when unreadable or
// empty, because "the probe is unconfined" and "the probe could not read its
// context" are different findings.
func readCurrent(ctx *engine.Context) (*string, []string) {
	b, _, err := ctx.Root.ReadFileLimited("/proc/self/attr/current", maxCurrentBytes)
	if err != nil {
		return nil, []string{"our own confinement context unavailable: " + err.Error()}
	}
	// attr files can end in NUL as well as newline depending on the LSM.
	v := strings.Trim(string(b), "\x00 \t\n\r")
	if v == "" {
		return nil, []string{"/proc/self/attr/current is empty: no LSM context for this process"}
	}
	return &v, nil
}

// readInstalled counts the files directly in /etc/apparmor.d: one file is one
// installed profile for every practical purpose. Subdirectories (abstractions,
// tunables, cache, disable) are not profiles, so the walk stops at depth 1.
func readInstalled(ctx *engine.Context) (*installed, []string, bool) {
	st, err := fsx.Walk(ctx.Root, "/etc/apparmor.d", fsx.WalkOptions{
		MaxDepth: 1,
		MaxFiles: maxInstalledFiles,
	}, func(string, fs.DirEntry) {})
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, []string{"no /etc/apparmor.d: no profiles are installed on this host"}, false
		}
		return nil, []string{"/etc/apparmor.d: " + err.Error()}, false
	}
	var notes []string
	if st.Truncated {
		notes = append(notes, fmt.Sprintf(
			"/etc/apparmor.d listing stopped at the %d-file budget: the profile count is a lower bound",
			maxInstalledFiles))
	}
	return &installed{Files: st.Files, Truncated: st.Truncated}, notes, st.Truncated
}

// execService runs the systemctl fallback for the apparmor unit.
//
// It is gated on the init facts: invoking a systemd tool on an OpenRC host is
// noise, and a collector test runs without an init wave, which keeps the unit
// tests from executing a binary from the host at all.
func execService(ctx *engine.Context) (*service, []string) {
	if ctx.Offline || ctx.Exec == nil {
		return nil, nil
	}
	init := ""
	if ctx.Facts != nil {
		init = ctx.Facts.InitSystem()
	}
	if init != "systemd" {
		// "unknown" and "" are the same fact: the init wave could not answer.
		if init == "" || init == "unknown" {
			return nil, []string{"service state not queried: init system unknown, systemctl fallback needs the init facts"}
		}
		return nil, []string{fmt.Sprintf(
			"service state not queried: init system is %q, not systemd", init)}
	}
	if _, err := ctx.Exec.LookPath("systemctl"); err != nil {
		// Absent helper: no service half to report, silently (SPECS.md §6.6).
		return nil, nil
	}

	out := &service{}
	var notes []string
	var one []string
	out.Active, one = systemctlAnswer(ctx, "is-active")
	notes = append(notes, one...)
	out.Enabled, one = systemctlAnswer(ctx, "is-enabled")
	notes = append(notes, one...)
	if out.Active == nil && out.Enabled == nil {
		return nil, notes
	}
	return out, notes
}

// systemctlAnswer runs one query. is-active exits 3 for "inactive" and
// is-enabled exits 1 for "disabled"/"static": those exits *are* the answer, so
// they are allowed instead of being read as failures.
func systemctlAnswer(ctx *engine.Context, verb string) (*string, []string) {
	res, err := ctx.Exec.RunOpts(ctx, "systemctl", []string{verb, "apparmor"},
		execx.Opts{AllowExit: []int{0, 1, 3, 4}})
	if err != nil {
		return nil, []string{"systemctl " + verb + " apparmor failed: " + err.Error()}
	}
	fields := strings.Fields(string(res.Stdout))
	if len(fields) == 0 {
		return nil, []string{"systemctl " + verb + " apparmor printed nothing on stdout"}
	}
	// First word only: systemctl grows suffixes ("enabled-runtime") we would
	// rather report verbatim than mis-normalize.
	return ptr(fields[0]), nil
}

// execAAStatus is the fallback for an unreadable profile list. Absence of the
// binary is silent by spec; a present binary that fails is not, because the
// operator can fix that (usually by running the probe as root).
func execAAStatus(ctx *engine.Context) (*aaStatus, []string) {
	if ctx.Offline || ctx.Exec == nil {
		return nil, nil
	}
	if _, err := ctx.Exec.LookPath("aa-status"); err != nil {
		return nil, nil
	}
	res, err := ctx.Exec.Run(ctx, "aa-status")
	if err != nil {
		return nil, []string{"aa-status failed: " + err.Error()}
	}
	st, ok := parseAAStatus(string(res.Stdout))
	if !ok {
		return nil, []string{"aa-status ran but its output carried no profile counts"}
	}
	return st, nil
}

// parseAAStatus extracts the three counts aa-status prints under LC_ALL=C:
//
//	145 profiles are loaded.
//	145 profiles are in enforce mode.
//	0 profiles are in complain mode.
//
// The process listing below them is deliberately not collected: it carries PIDs
// and absolute paths that vary per run (SPECS.md §1.6).
func parseAAStatus(out string) (*aaStatus, bool) {
	st := &aaStatus{}
	found := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		num, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		count, err := strconv.Atoi(num)
		if err != nil {
			continue
		}
		switch rest {
		case "profiles are loaded.":
			st.Loaded = &count
			found = true
		case "profiles are in enforce mode.":
			st.Enforce = &count
			found = true
		case "profiles are in complain mode.":
			st.Complain = &count
			found = true
		}
	}
	if !found {
		return nil, false
	}
	return st, true
}

// ptr is a tiny helper: the fields are pointers because absent must never be
// confused with a value (SPECS.md §1.3).
func ptr[T any](v T) *T { return &v }
