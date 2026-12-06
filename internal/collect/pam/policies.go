package pam

import (
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// The module policy files of §6.23. Their paths are fixed by Linux-PAM rather
// than by the distribution, and they are the collector's whole secret boundary:
// nothing outside this list is opened. `/etc/raddb/server` (a RADIUS shared
// secret) and `/etc/security/opasswd` (old password hashes) are module
// configuration the audit does not need.
const (
	nologinPath   = "/etc/nologin"
	securettyPath = "/etc/securetty"
	accessPath    = "/etc/security/access.conf"
	timePath      = "/etc/security/time.conf"
	faillockPath  = "/etc/security/faillock.conf"
	pwqualityPath = "/etc/security/pwquality.conf"
)

// policies is the host-wide half of the answer: the files the modules read, in
// the order the spec publishes them. Each block is always present, so a consumer
// never special-cases a missing one; `absent` is an outcome, not an omission.
type policies struct {
	NoLogin   presencePolicy `json:"nologin"`
	SecureTTY listPolicy     `json:"securetty"`
	Access    accessPolicy   `json:"access"`
	Time      timePolicy     `json:"time"`
	Faillock  keyValuePolicy `json:"faillock"`
	PWQuality keyValuePolicy `json:"pwquality"`
}

// presencePolicy is a file whose existence is the whole fact. /etc/nologin is a
// message shown to users, not a policy: it is stat'ed, never read.
type presencePolicy struct {
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
}

// listPolicy is one entry per line, comments with `#`.
type listPolicy struct {
	Path      string   `json:"path"`
	Outcome   string   `json:"outcome"`
	Entries   []string `json:"entries"`
	Truncated bool     `json:"truncated"`
}

// accessPolicy is /etc/security/access.conf, published as its three fields. The
// origins field is matched by pam_access against `(group)`, `@netgroup`, CIDR
// and tty patterns, and that matching is a judgment the probe refuses.
type accessPolicy struct {
	Path    string  `json:"path"`
	Outcome string  `json:"outcome"`
	Rules   []rule3 `json:"rules"`
}

// rule3 is one access.conf rule, fields verbatim.
type rule3 struct {
	Line       int    `json:"line"`
	Permission string `json:"permission"`
	Users      string `json:"users"`
	Origins    string `json:"origins"`
}

// timePolicy is /etc/security/time.conf: service, tty, users, times.
type timePolicy struct {
	Path    string  `json:"path"`
	Outcome string  `json:"outcome"`
	Rules   []rule4 `json:"rules"`
}

// rule4 is one time.conf rule, fields verbatim.
type rule4 struct {
	Line    int    `json:"line"`
	Service string `json:"service"`
	TTY     string `json:"tty"`
	Users   string `json:"users"`
	Times   string `json:"times"`
}

// keyValuePolicy is the `key = value` grammar faillock.conf and pwquality.conf
// share, plus the bare-flag form faillock.conf's own example uses (`silent`,
// `audit`, `even_deny_root`): a flag is published with an empty value, because
// the key's presence is the fact and writing "1" would be a value the file never
// wrote. Publishing "pam_faillock is in the stack" while `deny = 0` disables it
// would be a lockout rule reporting clean, so the settings are published whole.
type keyValuePolicy struct {
	Path     string            `json:"path"`
	Outcome  string            `json:"outcome"`
	Settings map[string]string `json:"settings"`
	Unparsed []string          `json:"unparsed"`
}

func (r *run) readPolicies() {
	r.policies.NoLogin = r.presence(nologinPath)
	r.policies.SecureTTY = r.readList(securettyPath, maxSecureTTY)
	r.policies.Access = r.readAccess()
	r.policies.Time = r.readTime()
	r.policies.Faillock = r.readKeyValue(faillockPath)
	r.policies.PWQuality = r.readKeyValue(pwqualityPath)
}

// presence stats a file whose existence is the fact. A refusal degrades: "there
// is no /etc/nologin" is a claim we only make after looking.
func (r *run) presence(p string) presencePolicy {
	out := presencePolicy{Path: rel(p), Outcome: outcomePresent}
	if _, err := r.ctx.Root.Stat(p); err != nil {
		out.Outcome = outcomeOf(err)
		if out.Outcome != outcomeAbsent {
			r.gapf(gapCode(out.Outcome), "%s could not be stat'ed: whether it exists is unknown", out.Path)
		}
	}
	return out
}

// readList reads the one-entry-per-line files. Entries are sorted before the
// cap, so two runs cut the same subset (SPECS.md §1.6).
func (r *run) readList(p string, limit int) listPolicy {
	out := listPolicy{Path: rel(p), Entries: []string{}}

	b, cut, err := r.ctx.Root.ReadFileLimited(p, maxPolicyBytes)
	if err != nil {
		out.Outcome = outcomeOf(err)
		if out.Outcome != outcomeAbsent {
			r.gapf(gapCode(out.Outcome), "%s could not be read: its entries were not inventoried", out.Path)
		}
		return out
	}
	out.Outcome = outcomeRead
	out.Truncated = cut
	r.policyReadCut(out.Path, cut)

	for _, line := range splitLines(string(b), cut) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = strings.TrimSpace(line[:i]) // a trailing comment after the entry
		}
		if line != "" {
			out.Entries = append(out.Entries, line)
		}
	}
	sort.Strings(out.Entries)
	if len(out.Entries) > limit {
		out.Truncated = true
		r.gapf(engine.CodeBudget,
			"%s declares more than %d entries: only the first %d, sorted, were inventoried — our cap, not the host's",
			out.Path, limit, limit)
		out.Entries = out.Entries[:limit]
	}
	return out
}

// readAccess parses /etc/security/access.conf: `permission : users : origins`.
// A rule that is not three fields degrades the result, because pam_access fails
// closed on a line it cannot read and the restriction we would have published is
// gone.
func (r *run) readAccess() accessPolicy {
	out := accessPolicy{Path: rel(accessPath), Rules: []rule3{}}

	b, cut, err := r.ctx.Root.ReadFileLimited(accessPath, maxPolicyBytes)
	if err != nil {
		out.Outcome = outcomeOf(err)
		if out.Outcome != outcomeAbsent {
			r.gapf(gapCode(out.Outcome), "%s could not be read: its rules were not inventoried", out.Path)
		}
		return out
	}
	out.Outcome = outcomeRead
	r.policyReadCut(out.Path, cut)

	var bad, firstBad int
	for i, line := range splitLines(string(b), cut) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 3 {
			bad++
			if firstBad == 0 {
				firstBad = i + 1
			}
			continue
		}
		out.Rules = append(out.Rules, rule3{
			Line:       i + 1,
			Permission: strings.TrimSpace(f[0]),
			Users:      strings.TrimSpace(f[1]),
			Origins:    strings.TrimSpace(f[2]),
		})
	}
	if bad > 0 {
		r.gapf(engine.CodeParseFailed,
			"%s: %d line(s) are not `permission : users : origins` (first at line %d); the restrictions they declare were not inventoried",
			out.Path, bad, firstBad)
	}
	if len(out.Rules) > maxEntries {
		r.gapf(engine.CodeBudget,
			"%s declares more than %d rules: only the first %d, in file order, were inventoried — our cap, not the host's",
			out.Path, maxEntries, maxEntries)
		out.Rules = out.Rules[:maxEntries]
	}
	return out
}

// readTime parses /etc/security/time.conf: `service : tty : users : times`.
func (r *run) readTime() timePolicy {
	out := timePolicy{Path: rel(timePath), Rules: []rule4{}}

	b, cut, err := r.ctx.Root.ReadFileLimited(timePath, maxPolicyBytes)
	if err != nil {
		out.Outcome = outcomeOf(err)
		if out.Outcome != outcomeAbsent {
			r.gapf(gapCode(out.Outcome), "%s could not be read: its rules were not inventoried", out.Path)
		}
		return out
	}
	out.Outcome = outcomeRead
	r.policyReadCut(out.Path, cut)

	var bad, firstBad int
	for i, line := range splitLines(string(b), cut) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 4 {
			bad++
			if firstBad == 0 {
				firstBad = i + 1
			}
			continue
		}
		out.Rules = append(out.Rules, rule4{
			Line:    i + 1,
			Service: strings.TrimSpace(f[0]),
			TTY:     strings.TrimSpace(f[1]),
			Users:   strings.TrimSpace(f[2]),
			Times:   strings.TrimSpace(f[3]),
		})
	}
	if bad > 0 {
		r.gapf(engine.CodeParseFailed,
			"%s: %d line(s) are not `service : tty : users : times` (first at line %d); the restrictions they declare were not inventoried",
			out.Path, bad, firstBad)
	}
	if len(out.Rules) > maxEntries {
		r.gapf(engine.CodeBudget,
			"%s declares more than %d rules: only the first %d, in file order, were inventoried — our cap, not the host's",
			out.Path, maxEntries, maxEntries)
		out.Rules = out.Rules[:maxEntries]
	}
	return out
}

// readKeyValue parses the `key = value` files. A bare single word is a flag —
// faillock.conf's own example writes `silent` that way — and lands in settings
// with an empty value. A line that is neither is published in unparsed[] *and*
// degrades the result: a setting we could not read is a lockout or password
// policy the local phase would otherwise assume absent, and the gap cannot fire
// on legitimate content once flags are understood.
func (r *run) readKeyValue(p string) keyValuePolicy {
	out := keyValuePolicy{
		Path:     rel(p),
		Settings: map[string]string{},
		Unparsed: []string{},
	}

	b, cut, err := r.ctx.Root.ReadFileLimited(p, maxPolicyBytes)
	if err != nil {
		out.Outcome = outcomeOf(err)
		if out.Outcome != outcomeAbsent {
			r.gapf(gapCode(out.Outcome), "%s could not be read: its settings were not inventoried", out.Path)
		}
		return out
	}
	out.Outcome = outcomeRead
	r.policyReadCut(out.Path, cut)

	for i, line := range splitLines(string(b), cut) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch {
		case !ok && k != "" && !strings.ContainsAny(k, " \t"):
			out.Settings[k] = "" // a flag: set, with no value written
		case !ok || k == "":
			if len(out.Unparsed) < maxUnparsed {
				out.Unparsed = append(out.Unparsed, strconv.Itoa(i+1)+": "+truncate(line))
			}
		default:
			out.Settings[k] = v
		}
	}
	if len(out.Unparsed) > 0 {
		r.gapf(engine.CodeParseFailed,
			"%s: %d line(s) are neither `key = value` nor a flag and were published as unparsed; the settings they declare are unknown",
			out.Path, len(out.Unparsed))
	}
	return out
}

// policyReadCut records a byte budget we hit: our limit, named as ours.
func (r *run) policyReadCut(path string, cut bool) {
	if !cut {
		return
	}
	r.gapf(engine.CodeBudget,
		"%s is larger than our %d-byte read budget: the lines beyond it were not inventoried",
		path, maxPolicyBytes)
}

func truncate(text string) string {
	if len(text) > maxUnparsedText {
		return text[:maxUnparsedText] + "..."
	}
	return text
}
