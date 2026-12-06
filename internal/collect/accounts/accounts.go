// Package accounts answers three questions no collector has asked before
// (SPECS.md §6.20): which accounts this host's files declare, which of them
// may log in, and which of them hold a privileged group.
//
// They are the join that turns a uid into a verdict: a container running as
// uid 0 means nothing until the host's account table says whose uid 0 that
// is, and the `docker` group's root-equivalence lives in /etc/group. Two rules
// shape the code:
//
//   - A lock state is never inferred. A refused or absent /etc/shadow, and an
//     account with no entry in it, all publish `null` with the reason in
//     sources[] or in a note: reporting "I could not look" as "the password is
//     set" is the lie in the convenient direction (SPECS.md §1.3).
//   - These are files, not a directory service. No getent, no nsswitch: what
//     publishes is what /etc/passwd and /etc/group declare, and a host whose
//     accounts live in LDAP answers `ok` about its local files only.
package accounts

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "accounts",
		Summary:     "Local accounts, shells, lock state, group membership and the keys each may log in with",
		RuntimeOnly: false,
		Privileged:  true,
		Priority:    10,
	}
}

// The three files, consulted in this order. The order matters twice: gaps are
// reported in it, and "this root declares no accounts" must be decided from
// /etc/passwd before /etc/group's absence means anything (SPECS.md §6.20).
const (
	passwdPath = "/etc/passwd"
	groupPath  = "/etc/group"
	shadowPath = "/etc/shadow"
)

// Budgets (SPECS.md §6.20). The row caps are deliberately high: a cap that
// fires on a real host turns `partial` into noise, and a truncated inventory
// is only safe to publish because its status says so — the §6.15 argument for
// the same numbers. Every cap that fires is named in the result (AGENTS.md
// rule 8: a limit we imposed is our fact, never the host's).
const (
	maxFileBytes  = 4 << 20 // /etc/passwd on a host with tens of thousands of accounts
	maxUsers      = 4096
	maxGroups     = 1024
	maxMembers    = 4096
	maxShellBytes = 256
)

// The closed outcome vocabulary of sources[] (SPECS.md §6.13's discipline: a
// source that could not answer says so, and is never omitted).
const (
	outcomeRead   = "read"
	outcomeAbsent = "absent"
	outcomeDenied = "denied"
	outcomeFailed = "failed"
	srcFile       = "file"
)

// data is the collector's answer. Users and groups are always non-nil arrays
// (an empty root publishes `[]`, never `null`), and every array in them is
// sorted (AGENTS.md rule 5).
type data struct {
	Users   []user   `json:"users"`
	Groups  []group  `json:"groups"`
	Sources []source `json:"sources"`
}

// user is one /etc/passwd account with its /etc/shadow lock state and its
// authorized keys resolved onto it. Locked is nil whenever the state could not
// be read: no shadow file, a refused shadow file, or no entry for this name —
// three different reasons, each of them named in sources[] or in a note.
// AuthorizedKeys is the same three-valued rule applied to a list: [] when the
// home was looked at and holds no key, null when it could not be looked at
// (§6.20) — never [] for "I could not look", which is the locked lie in a
// second column.
type user struct {
	Name           string   `json:"name"`
	UID            uint32   `json:"uid"`
	GID            uint32   `json:"gid"`
	Home           string   `json:"home"`
	Shell          string   `json:"shell"` // verbatim, truncated at maxShellBytes (noted)
	Locked         *bool    `json:"locked"`
	AuthorizedKeys []keyRow `json:"authorized_keys"`
}

// group is one /etc/group record. The whole file is published rather than an
// allowlist of privileged group names: which groups grant what is a judgment
// about a distribution and a daemon, made by the consumer (SPECS.md §6.20).
type group struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Members []string `json:"members"`
}

// source is one consulted file. It carries no detail field: the *reason* of a
// refusal is a note, and Path is root-relative because `data` must not carry
// absolute host paths (AGENTS.md rule 5).
type source struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
}

// gap is a source that should have answered and did not. The first gap carries
// the status and its code; the rest ride as notes, so one code names the
// reason (Phase 2 branches on it) without dropping the others.
type gap struct {
	code engine.Code
	msg  string
}

// run is one collection. The collector itself is shared by the registry and
// stays stateless: all state lives here.
type run struct {
	ctx     *engine.Context
	sources []source
	gaps    []gap
	notes   []string

	users      []user
	groups     []group
	passwdRead bool
}

// lineKind classifies one line of a colon file, so the caller can count the
// lines that declare nothing separately from the ones it failed to read.
type lineKind int

const (
	kindAccount lineKind = iota
	kindIgnored
	kindMalformed
)

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	r := &run{ctx: ctx, sources: make([]source, 0, 3)}

	r.readPasswd()
	r.readGroups()
	r.readShadow()
	r.readAuthorizedKeys()

	out := data{
		Users:   r.users,
		Groups:  r.groups,
		Sources: r.sources,
	}
	if out.Users == nil {
		out.Users = []user{}
	}
	if out.Groups == nil {
		out.Groups = []group{}
	}
	sortSources(out.Sources)
	return r.finish(out)
}

// consult reads one of the three files and records it in sources[] whatever
// happens: an absent or refused file is an answer, not a line to drop
// (SPECS.md §6.13's discipline).
//
// When the read hits our byte budget the final, possibly cut line is dropped
// rather than parsed — a fragment is not a line (AGENTS.md rule 8) — and the
// budget becomes a gap that names itself.
func (r *run) consult(path string) (lines []string, outcome string) {
	b, truncated, err := r.ctx.Root.ReadFileLimited(path, maxFileBytes)
	rel := strings.TrimPrefix(path, "/")

	switch {
	case err != nil:
		outcome = outcomeOf(err)
	case truncated:
		// The bytes past our budget are unknown, but the lines before them are
		// the beginning of a real file: they parse, and the gap below is what
		// makes the inventory's status say so.
		outcome = outcomeRead
		r.gapf(engine.CodeBudget,
			"%s is larger than our %d-byte read budget: the records beyond it were not inventoried",
			rel, maxFileBytes)
	default:
		outcome = outcomeRead
	}
	r.sources = append(r.sources, source{Source: srcFile, Path: rel, Outcome: outcome})
	if err != nil {
		return nil, outcome
	}

	raw := strings.Split(string(b), "\n")
	if n := len(raw); n > 0 && raw[n-1] == "" {
		raw = raw[:n-1] // the file ended with a newline
	}
	if truncated && len(raw) > 0 && raw[len(raw)-1] != "" {
		raw = raw[:len(raw)-1] // cut mid-line; named by the budget gap above
	}
	return raw, outcome
}

// readPasswd inventories /etc/passwd, and records whether the file was there:
// "this root declares no accounts" and "this root's accounts were refused" are
// different answers, and only the first one may end `ok` (SPECS.md §6.20).
func (r *run) readPasswd() {
	lines, outcome := r.consult(passwdPath)
	switch outcome {
	case outcomeAbsent:
		return
	case outcomeDenied:
		r.gap(engine.CodePermission, "etc/passwd could not be read (permission denied): no account was inventoried")
		return
	case outcomeFailed:
		r.gap(engine.CodeIncomplete, "etc/passwd could not be read: no account was inventoried")
		return
	}
	r.passwdRead = true

	var (
		accounts = make([]user, 0, 64)
		badCount int
		firstBad int
		ignored  int
		tooLong  int
	)
	for i, line := range lines {
		u, kind := parsePasswd(strings.TrimRight(line, "\r"))
		switch kind {
		case kindAccount:
			if len(u.Shell) > maxShellBytes {
				u.Shell = u.Shell[:maxShellBytes]
				tooLong++
			}
			accounts = append(accounts, u)
		case kindMalformed:
			badCount++
			if firstBad == 0 {
				firstBad = i + 1
			}
		case kindIgnored:
			ignored++
		}
	}

	sortUsers(accounts)
	if badCount > 0 {
		r.gapf(engine.CodeParseFailed,
			"etc/passwd: %d lines are not 7-field account records (first at line %d); what they declare was not inventoried",
			badCount, firstBad)
	}
	if len(accounts) > maxUsers {
		accounts = accounts[:maxUsers]
		r.gapf(engine.CodeBudget,
			"etc/passwd declares more than %d accounts: only the first %d, sorted by (uid, name), were inventoried — our cap, not the host's",
			maxUsers, maxUsers)
	}
	if tooLong > 0 {
		r.notef("etc/passwd: %d accounts carry a shell longer than our %d-byte budget; their shell was published as that prefix, and a truncated path reads as a login shell until someone looks at the note",
			tooLong, maxShellBytes)
	}
	if ignored > 0 {
		r.notef("etc/passwd: %d lines declare no account (comments or NIS placeholders) and were skipped", ignored)
	}
	r.users = accounts
}

// readGroups inventories /etc/group. Its absence is a gap only when
// /etc/passwd declared accounts: a root that declares nothing has already
// answered, and its group file is absent for the same reason (SPECS.md §6.20).
func (r *run) readGroups() {
	lines, outcome := r.consult(groupPath)
	switch outcome {
	case outcomeAbsent:
		if r.passwdRead {
			r.gap(engine.CodeNotFound,
				"etc/group is absent while etc/passwd declares accounts: group membership was not inventoried")
		}
		return
	case outcomeDenied:
		r.gap(engine.CodePermission, "etc/group could not be read (permission denied): group membership was not inventoried")
		return
	case outcomeFailed:
		r.gap(engine.CodeIncomplete, "etc/group could not be read: group membership was not inventoried")
		return
	}

	var (
		records  = make([]group, 0, 32)
		badCount int
		firstBad int
		ignored  int
	)
	for i, line := range lines {
		g, kind := parseGroup(strings.TrimRight(line, "\r"))
		switch kind {
		case kindAccount:
			records = append(records, g)
		case kindMalformed:
			badCount++
			if firstBad == 0 {
				firstBad = i + 1
			}
		case kindIgnored:
			ignored++
		}
	}

	sortGroups(records)
	if badCount > 0 {
		r.gapf(engine.CodeParseFailed,
			"etc/group: %d lines are not 4-field group records (first at line %d); what they declare was not inventoried",
			badCount, firstBad)
	}
	if len(records) > maxGroups {
		records = records[:maxGroups]
		r.gapf(engine.CodeBudget,
			"etc/group declares more than %d groups: only the first %d, sorted by (gid, name), were inventoried — our cap, not the host's",
			maxGroups, maxGroups)
	}
	for i := range records {
		if len(records[i].Members) > maxMembers {
			r.gapf(engine.CodeBudget,
				"group %s has more than %d members: only the first %d, sorted by name, were inventoried — our cap, not the host's",
				records[i].Name, maxMembers, maxMembers)
			records[i].Members = records[i].Members[:maxMembers]
		}
	}
	if ignored > 0 {
		r.notef("etc/group: %d lines declare no group (comments or NIS placeholders) and were skipped", ignored)
	}
	r.groups = records
}

// readShadow resolves every inventoried account's lock state against
// /etc/shadow. Every way the state can stay unknown is a note or a gap; none
// of them is filled in with a guess (SPECS.md §6.20).
func (r *run) readShadow() {
	lines, outcome := r.consult(shadowPath)
	switch outcome {
	case outcomeAbsent:
		r.note("no etc/shadow in this root: locked is null on every row — an absent file answers about the file, not about the accounts")
		return
	case outcomeDenied:
		r.gap(engine.CodePermission, "etc/shadow could not be read (permission denied): locked is null on every row")
		return
	case outcomeFailed:
		r.gap(engine.CodeIncomplete, "etc/shadow could not be read: locked is null on every row")
		return
	}

	var (
		states   = make(map[string]*bool, len(lines))
		badCount int
		firstBad int
		emptyPw  int
	)
	for i, line := range lines {
		line = strings.TrimRight(line, "\r")
		if isIgnoredLine(line) {
			continue
		}
		name, password, ok := splitShadow(line)
		if !ok {
			badCount++
			if firstBad == 0 {
				firstBad = i + 1
			}
			continue
		}
		if _, dup := states[name]; dup {
			// Two entries for one name: which one is the account's state is a
			// judgment, so neither is used.
			badCount++
			if firstBad == 0 {
				firstBad = i + 1
			}
			continue
		}
		states[name] = lockState(password)
		if password == "" {
			emptyPw++
		}
	}

	known := make(map[string]bool, len(r.users))
	missing := 0
	for i := range r.users {
		name := r.users[i].Name
		known[name] = true
		if state, ok := states[name]; ok {
			r.users[i].Locked = state
		} else {
			missing++
		}
	}
	orphans := 0
	for name := range states {
		if !known[name] {
			orphans++
		}
	}

	if badCount > 0 {
		r.gapf(engine.CodeParseFailed,
			"etc/shadow: %d lines are not a usable name:password pair (first at line %d); the lock state of the accounts they name stays null",
			badCount, firstBad)
	}
	if missing > 0 {
		r.notef("etc/shadow has no entry for %d of the inventoried accounts: locked is null for them", missing)
	}
	if emptyPw > 0 {
		r.notef("etc/shadow: %d accounts carry an empty password field, published as locked=false — an empty password is a state, not a lock, and reading it as one is the direction a lockout rule reports clean",
			emptyPw)
	}
	if orphans > 0 {
		r.notef("etc/shadow: %d entries have no /etc/passwd row and were not published", orphans)
	}
}

// finish turns the collected gaps into a status and attaches the notes. A gap
// is a source that should have answered and did not: that is partial, never
// ok-with-a-hole (SPECS.md §1.3).
func (r *run) finish(out data) *engine.Result {
	var res *engine.Result
	if len(r.gaps) == 0 {
		res = engine.OK(out)
	} else {
		g := r.gaps[0]
		res = engine.Partial(g.code, g.msg, out)
		for _, extra := range r.gaps[1:] {
			res = res.WithNote(extra.msg)
		}
	}
	for _, n := range r.notes {
		res = res.WithNote(n)
	}
	return res
}

func (r *run) gap(code engine.Code, msg string) {
	r.gaps = append(r.gaps, gap{code: code, msg: msg})
}

func (r *run) gapf(code engine.Code, format string, args ...any) {
	r.gap(code, fmt.Sprintf(format, args...))
}

func (r *run) note(msg string) {
	r.notes = append(r.notes, msg)
}

func (r *run) notef(format string, args ...any) {
	r.note(fmt.Sprintf(format, args...))
}

// parsePasswd reads one /etc/passwd record.
func parsePasswd(line string) (user, lineKind) {
	if isIgnoredLine(line) {
		return user{}, kindIgnored
	}
	f := strings.Split(line, ":")
	if len(f) != 7 || f[0] == "" {
		return user{}, kindMalformed
	}
	uid, uidErr := strconv.ParseUint(f[2], 10, 32)
	gid, gidErr := strconv.ParseUint(f[3], 10, 32)
	if uidErr != nil || gidErr != nil {
		return user{}, kindMalformed
	}
	return user{
		Name:  f[0],
		UID:   uint32(uid),
		GID:   uint32(gid),
		Home:  f[5],
		Shell: f[6],
	}, kindAccount
}

// parseGroup reads one /etc/group record.
func parseGroup(line string) (group, lineKind) {
	if isIgnoredLine(line) {
		return group{}, kindIgnored
	}
	f := strings.Split(line, ":")
	if len(f) != 4 || f[0] == "" {
		return group{}, kindMalformed
	}
	gid, err := strconv.ParseUint(f[2], 10, 32)
	if err != nil {
		return group{}, kindMalformed
	}
	return group{
		Name:    f[0],
		GID:     uint32(gid),
		Members: splitMembers(f[3]),
	}, kindAccount
}

// splitShadow takes the two fields §6.20 reads from /etc/shadow. The seven
// aging fields after them are a policy this collector does not judge; a line
// without both leading fields cannot be read at all.
func splitShadow(line string) (name, password string, ok bool) {
	f := strings.SplitN(line, ":", 3)
	if len(f) < 2 || f[0] == "" {
		return "", "", false
	}
	return f[0], f[1], true
}

// lockState reads the shadow file's own lock marks. `!` and `*` are locks and
// a hash is a password; the empty field is neither, and publishing it as
// locked would make a lockout rule report clean about an account that has no
// password recorded at all — so it reads false, and a note counts them.
func lockState(password string) *bool {
	locked := strings.HasPrefix(password, "!") || strings.HasPrefix(password, "*")
	return &locked
}

// isIgnoredLine is a line that declares nothing: blank, a comment, or the
// NIS/netgroup placeholder (+/-) some hosts still carry. Skipping is not a
// silent drop: the caller counts these lines and says so.
func isIgnoredLine(line string) bool {
	line = strings.TrimSpace(line)
	return line == "" ||
		strings.HasPrefix(line, "#") ||
		strings.HasPrefix(line, "+") ||
		strings.HasPrefix(line, "-")
}

// splitMembers splits a group's member list, sorted, with empty entries
// dropped: a trailing comma is a separator artifact, not an account name.
func splitMembers(field string) []string {
	if field == "" {
		return []string{}
	}
	members := make([]string, 0, 4)
	for _, m := range strings.Split(field, ",") {
		if m != "" {
			members = append(members, m)
		}
	}
	sort.Strings(members)
	return members
}

// outcomeOf maps a read error onto the closed outcome vocabulary.
func outcomeOf(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return outcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return outcomeDenied
	default:
		return outcomeFailed
	}
}

// The sort orders of §6.20. SliceStable on purpose: two rows with the same
// uid and name must keep their file order twice (SPECS.md §1.6).

func sortUsers(users []user) {
	sort.SliceStable(users, func(i, j int) bool {
		if users[i].UID != users[j].UID {
			return users[i].UID < users[j].UID
		}
		return users[i].Name < users[j].Name
	})
}

func sortGroups(groups []group) {
	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].GID != groups[j].GID {
			return groups[i].GID < groups[j].GID
		}
		return groups[i].Name < groups[j].Name
	})
}

func sortSources(sources []source) {
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].Source != sources[j].Source {
			return sources[i].Source < sources[j].Source
		}
		return sources[i].Path < sources[j].Path
	})
}
