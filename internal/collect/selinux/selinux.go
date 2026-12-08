// Package selinux reports the SELinux state of the audited host: mode, policy,
// boot parameters and our own context.
//
// Everything here is a file read (SPECS.md §6.7) — no semanage, no getsebool,
// no `getenforce`: the target's command set is unknown by construction, and
// selinuxfs is world-readable, so an unprivileged probe answers completely.
//
// The distinction this package insists on: "disabled" (the host says so in
// /etc/selinux/config) is a fact, "not booted" (SELinux is configured but
// selinuxfs is not mounted) is a different fact, and neither is "unknown"
// (offline image with no visible runtime). Conflating them sends an operator
// to the wrong machine at 3 a.m., which is exactly what a wrong positive means
// for an audit tool (AGENTS.md, rule 7).
package selinux

import (
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "selinux",
		Summary:     "SELinux mode, policy and boot parameters",
		RuntimeOnly: false,
		Privileged:  false,
		Priority:    50,
	}
}

// The audited artifacts. All reads go through ctx.Root (SPECS.md §4).
const (
	selinuxfsPath  = "/sys/fs/selinux" // mountpoint of selinuxfs
	enforcePath    = "/sys/fs/selinux/enforce"
	policyversPath = "/sys/fs/selinux/policyvers"
	configPath     = "/etc/selinux/config"
	cmdlinePath    = "/proc/cmdline"
	selfAttrPath   = "/proc/self/attr/current"
)

// The closed set of state values. "unknown" is a valid answer, never a guess.
const (
	stateEnforcing  = "enforcing"
	statePermissive = "permissive"
	stateDisabled   = "disabled"   // SELINUX=disabled in /etc/selinux/config
	stateNotBooted  = "not_booted" // configured, but selinuxfs is not mounted
	stateUnknown    = "unknown"    // runtime not visible (offline image)
)

type data struct {
	// State is the overall verdict: enforcing, permissive, disabled,
	// not_booted or unknown. It is what Phase 2 branches on.
	State string `json:"state"`

	// Active is selinuxfs mounted. Null in offline mode, where the image
	// carries no mount table to consult — an absent /sys is not evidence
	// that the kernel booted without SELinux.
	Active *bool `json:"active"`
	// Mode is enforcing|permissive straight from /sys/fs/selinux/enforce.
	// Null when SELinux is not active or the file was unreadable.
	Mode *string `json:"mode"`

	// Config is /etc/selinux/config, the host's intent — which may disagree
	// with the running kernel. The disagreement is reported, not smoothed.
	Config *selinuxConfig `json:"config"`
	// Cmdline is the SELinux-relevant part of /proc/cmdline (selinux=0|1,
	// security=selinux). Null when the kernel line carries neither.
	Cmdline *cmdline `json:"cmdline"`

	// PolicyVersion is /sys/fs/selinux/policyvers, the running policy's
	// version number. Null without an active selinuxfs.
	PolicyVersion *int `json:"policy_version"`
	// SelfContext is our own process context from /proc/self/attr/current.
	// Null when empty: an empty file means no context was assigned, not "".
	SelfContext *string `json:"self_context"`
}

// selinuxConfig holds the two keys SPECS.md §6.7 asks for. Any other key in
// the file is deliberately ignored: the audit reports facts it can interpret.
type selinuxConfig struct {
	Selinux     *string `json:"selinux"`
	SelinuxType *string `json:"selinux_type"`
}

// cmdline holds the SELinux-relevant boot parameters, verbatim.
type cmdline struct {
	Selinux  *string `json:"selinux"`
	Security *string `json:"security"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	out := data{State: stateUnknown}
	var notes []string
	var problems []string
	problemCode := engine.CodeIncomplete
	problem := func(code engine.Code, msg string) {
		if len(problems) == 0 {
			problemCode = code
		}
		problems = append(problems, msg)
	}
	// evidence is what proves this host has anything to do with SELinux at
	// all. Zero evidence means "nothing to collect", not "disabled".
	evidence := 0

	// 1. selinuxfs: the authoritative runtime signal.
	switch {
	case ctx.Root.IsDir(selinuxfsPath):
		evidence++
		out.Active = ptr(true)
		mode, err := readTrimmed(ctx, enforcePath, 64)
		switch {
		case err != nil:
			problem(engine.CodeIncomplete,
				"selinuxfs is mounted but "+enforcePath+" is unreadable: "+err.Error())
		case mode == "1":
			out.Mode = ptr(stateEnforcing)
		case mode == "0":
			out.Mode = ptr(statePermissive)
		default:
			problem(engine.CodeParseFailed,
				"unexpected "+enforcePath+" value "+strconv.Quote(mode))
		}
		if v, err := readTrimmed(ctx, policyversPath, 64); err == nil {
			if n, err := strconv.Atoi(v); err == nil {
				out.PolicyVersion = ptr(n)
			} else {
				notes = append(notes, "unparsable policyvers: "+strconv.Quote(v))
			}
		}
	default:
		// In live mode the mount is simply absent; offline we cannot see
		// mounts at all, so Active stays null rather than false.
		if !ctx.Offline {
			out.Active = ptr(false)
		}
	}

	// 2. /etc/selinux/config: the host's intent (SELINUX=, SELINUXTYPE=).
	if ctx.Root.Exists(configPath) {
		evidence++
		b, _, err := ctx.Root.ReadFileLimited(configPath, 64<<10)
		if err != nil {
			problem(engine.CodePermission,
				configPath+" exists but is unreadable: "+err.Error())
		} else {
			cfg := parseConfig(string(b))
			out.Config = &cfg
		}
	}

	// 3 and 4 are runtime facts: they describe the kernel that is running now,
	// not a tree on disk. In --root mode reading them would report whatever the
	// image happens to carry under /proc — the build machine's boot line, or a
	// /proc/self belonging to nobody — as this host's. AppArmor's runtime half
	// is skipped the same way (SPECS.md §4).
	if ctx.Offline {
		notes = append(notes,
			"offline mode: "+cmdlinePath+" and "+selfAttrPath+" describe a running kernel and were not read")
	} else {
		// 3. /proc/cmdline: selinux=0|1 and security= flags.
		if b, _, err := ctx.Root.ReadFileLimited(cmdlinePath, 16<<10); err == nil {
			if cl := parseCmdline(string(b)); selinuxRelevant(cl) {
				evidence++
				out.Cmdline = cl
			}
		}

		// 4. Our own context. Present on any LSM host (AppArmor writes it
		// too), so it is data but never evidence that SELinux is installed.
		if v, err := readTrimmed(ctx, selfAttrPath, 4096); err == nil && v != "" {
			out.SelfContext = ptr(v)
		}
	}

	if evidence == 0 {
		return engine.Skipped(engine.CodeNotFound,
			"no SELinux on this host: no selinuxfs, no "+configPath+", no selinux kernel parameter")
	}

	// intent is what /etc/selinux/config asks for: "" when the file is absent
	// or carried no SELINUX= key.
	intent := ""
	if out.Config != nil && out.Config.Selinux != nil {
		intent = *out.Config.Selinux
	}

	// State, most authoritative first. Note the offline case sits between
	// "active" and "not booted": a mounted image shows no selinuxfs, and
	// calling that "not booted" would be a guess about a kernel we cannot see.
	switch {
	case out.Mode != nil:
		out.State = *out.Mode
		notes = append(notes, configVsRuntimeNotes(&out)...)
		if out.Cmdline != nil && out.Cmdline.Selinux != nil && *out.Cmdline.Selinux == "0" {
			notes = append(notes, "kernel booted with selinux=0 yet selinuxfs is mounted and "+*out.Mode)
		}

	case out.Active != nil && *out.Active:
		// Mounted but unusable: the problems were already recorded.
		out.State = stateUnknown

	case ctx.Offline:
		if intent == stateDisabled {
			out.State = stateDisabled
			notes = append(notes, "state comes from "+configPath+
				" alone: "+selinuxfsPath+" is not visible in the image")
		} else {
			out.State = stateUnknown
			notes = append(notes, "offline mode: "+selinuxfsPath+
				" is not visible in the image, runtime state unknown")
		}

	case intent == stateDisabled:
		out.State = stateDisabled

	default:
		out.State = stateNotBooted
		msg := "SELinux is not active: selinuxfs is not mounted"
		if out.Cmdline != nil && out.Cmdline.Selinux != nil {
			msg += " (kernel parameter selinux=" + *out.Cmdline.Selinux + ")"
		}
		notes = append(notes, msg)
		if intent != "" {
			notes = append(notes, configPath+" requests SELINUX="+intent+
				" but the kernel did not load SELinux")
		}
	}

	var res *engine.Result
	if len(problems) > 0 {
		res = engine.Partial(problemCode, strings.Join(problems, "; "), out)
	} else {
		res = engine.OK(out)
	}
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// configVsRuntimeNotes cross-checks /etc/selinux/config against the running
// kernel. A disagreement is worth an operator's attention; it is a note, never
// a changed status: the kernel is the truth, the config is the intent.
func configVsRuntimeNotes(out *data) []string {
	if out.Config == nil || out.Config.Selinux == nil || out.Mode == nil {
		return nil
	}
	intent, running := *out.Config.Selinux, *out.Mode
	if intent == running {
		return nil
	}
	if intent == stateDisabled {
		return []string{configPath + " says SELINUX=disabled but selinuxfs is mounted and " + running}
	}
	return []string{configPath + " requests SELINUX=" + intent + " but the kernel is " + running}
}

// parseConfig extracts SELINUX= and SELINUXTYPE=. Comments and unknown keys
// are ignored on purpose: the probe reports what it can interpret.
func parseConfig(s string) selinuxConfig {
	var out selinuxConfig
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "SELINUX":
			out.Selinux = ptr(value)
		case "SELINUXTYPE":
			out.SelinuxType = ptr(value)
		}
	}
	return out
}

// parseCmdline extracts selinux= and security= parameters verbatim.
func parseCmdline(s string) *cmdline {
	var out *cmdline
	for _, field := range strings.Fields(s) {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "selinux":
			if out == nil {
				out = &cmdline{}
			}
			out.Selinux = ptr(value)
		case "security":
			if out == nil {
				out = &cmdline{}
			}
			out.Security = ptr(value)
		}
	}
	return out
}

// selinuxRelevant reports whether the kernel line proves SELinux was offered to
// this boot. A plain AppArmor boot line is not evidence in either direction.
func selinuxRelevant(cl *cmdline) bool {
	if cl == nil {
		return false
	}
	if cl.Selinux != nil {
		return true
	}
	return cl.Security != nil && *cl.Security == "selinux"
}

func readTrimmed(ctx *engine.Context, path string, max int64) (string, error) {
	b, _, err := ctx.Root.ReadFileLimited(path, max)
	if err != nil {
		return "", err
	}
	// selinuxfs answers with a newline, and /proc/self/attr/current is
	// NUL-terminated: a NUL is not whitespace, so TrimSpace alone published it
	// ("...c0.c1023\x00" on a real Rocky 10 host, which no fixture had shown).
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00")), nil
}

func ptr[T any](v T) *T { return &v }
