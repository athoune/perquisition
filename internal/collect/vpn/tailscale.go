package vpn

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// productTailscale is the product id of this ladder.
const productTailscale = "tailscale"

// collectTailscale answers the Tailscale question from files and the device.
//
// The tailnet's name and its peer list live in the control plane and need
// `tailscale status --json` on the daemon socket — exec, and root or operator
// mode (SPECS.md §12). What a file audit can still say is whether the node is
// enrolled, which control plane it talks to, and whether its interface is up,
// and that is what is published.
func (r *run) collectTailscale() {
	p := r.product(productTailscale)
	if p == nil {
		return
	}
	found := false

	// Binaries are stat'ed inside the audited root. execx.LookPathIn would walk
	// the auditor's PATH, which in --root mode reports the operator's
	// tailscaled on someone else's image.
	for _, bin := range p.Binaries {
		info, err := r.ctx.Root.Stat(bin)
		if err != nil {
			r.addSource(srcConfig, relPath(bin), outcomeOf(err), nil, nil)
			continue
		}
		found = true
		r.addSource(srcConfig, relPath(bin), outcomeRead,
			strp(fmt.Sprintf("%d bytes", info.Size())), nil)
		break // one binary is enough to say "installed"
	}

	allow, redact := setOf(r.cfg.Publish), setOf(r.cfg.Redact)
	inst := instance{
		Name:     productTailscale,
		Evidence: []string{"config"},
		State:    stateUnknown,
		Role:     rolePeer,
		Auth:     authPublicKey,
		Secrets:  []string{},
		Peers:    []peer{},
	}

	// Configuration: the daemon's flags. A --login-server that is not Tailscale
	// own names a self-hosted control plane, which is a different finding from
	// joining the SaaS.
	for _, cfgPath := range p.ConfigPaths {
		b, ok := r.readOptionalConfig(cfgPath)
		if !ok {
			continue
		}
		found = true
		doc := parseDocument(b, allow, redact)
		inst.ConfigPaths = append(inst.ConfigPaths, relPath(cfgPath))
		if flags, ok := doc.effective("flags"); ok {
			if server := loginServer(flags); server != "" {
				inst.LoginServer = strp(server)
			}
		}
	}
	sort.Strings(inst.ConfigPaths)

	// The state file: existence and mode, never the content — it holds the
	// node's private key.
	stateFileAbsent := false
	if p.StateFile != "" {
		info, err := r.ctx.Root.Stat(p.StateFile)
		if err != nil {
			out := outcomeOf(err)
			r.addSource(srcConfig, relPath(p.StateFile), out, nil, nil)
			stateFileAbsent = out == outcomeAbsent
			if out == outcomeDenied {
				// /var/lib/tailscale is 0700: without root we cannot say whether
				// this node is enrolled, and "not enrolled" would be a wrong
				// negative (SPECS.md §7).
				r.addGap(engine.CodePermission,
					"%s is not readable without root: whether this node is enrolled is unknown",
					p.StateFile)
			}
		} else {
			found = true
			inst.Secrets = append(inst.Secrets, secretNodeKey)
			r.addSource(srcConfig, relPath(p.StateFile), outcomeRead, strp("present"),
				strp(fmt.Sprintf("mode %04o, content never read", info.Mode().Perm())))
		}
	}

	// The interface: the kernel side. Presence is evidence the node is up;
	// absence is a down tunnel, not an absence of Tailscale.
	if p.Interface != "" {
		state, present := r.deviceState(p.Interface)
		inst.Interface = strp(p.Interface)
		inst.State = state
		if present {
			found = true
			inst.Evidence = append(inst.Evidence, srcProc)
			inst.RoleEvidence = strp(p.Interface + " is present")
		}
	}

	inst.Secrets = sortedUnique(inst.Secrets)
	inst.Evidence = sortedUnique(inst.Evidence)

	if !found {
		// No binary, no flags file, no state, no interface: the product is
		// absent, and sources[] already says where we looked.
		return
	}

	// A daemon binary and a flags file are `installed`; `configured` for a mesh
	// node means *enrolled*, and that has exactly two pieces of evidence: a node
	// key on disk, or a control plane named in the flags. Counted from the flags
	// file alone, `configured` said true while the same result carried
	// "enrolment unknown" — the audit contradicting itself two fields apart
	// (SPECS.md §6.15).
	tech := technology{
		Product:    productTailscale,
		Installed:  true,
		Configured: inst.LoginServer != nil || hasSecret(inst.Secrets, secretNodeKey),
		Instances:  []instance{inst},
	}
	// A self-hosted control plane is the implementation, not a detail: joining
	// someone's Headscale is a different trust decision from joining Tailscale.
	if inst.LoginServer != nil {
		tech.Implementation = strp("headscale")
	}

	// Not enrolled and not denied: the state file is simply not there. There
	// are two reasons, and the note names both rather than picking one — a
	// non-default --statedir is our blind spot, not a property of the host.
	if stateFileAbsent {
		r.addNote("%s does not exist: this node is not enrolled, or it runs with a non-default --statedir, which this collector does not read",
			p.StateFile)
	}

	// The peer list is the one fact this ladder cannot reach without exec, and
	// null is the honest answer: 0 would read as "no peers" (SPECS.md §6.15).
	r.addNote("tailscale: the tailnet name and its peers live in the control plane and need `tailscale status --json` (exec, §12); peer_count is null rather than 0")

	r.technologies = append(r.technologies, tech)
}

// hasSecret reports whether the instance carries a kind of material.
func hasSecret(secrets []string, kind string) bool {
	for _, s := range secrets {
		if s == kind {
			return true
		}
	}
	return false
}

// loginServer extracts --login-server from a FLAGS= line, in either the
// `--flag=value` or the `--flag value` form. The value is a URL, not a secret.
func loginServer(flags string) string {
	fields := strings.Fields(strings.Trim(strings.TrimSpace(flags), `"'`))
	for i, f := range fields {
		f = strings.Trim(f, `"'`)
		if v, ok := strings.CutPrefix(f, "--login-server="); ok {
			return strings.Trim(v, `"'`)
		}
		if f == "--login-server" && i+1 < len(fields) {
			return strings.Trim(fields[i+1], `"'`)
		}
	}
	return ""
}
