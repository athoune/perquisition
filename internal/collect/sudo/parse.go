package sudo

// The sudoers parser (SPECS.md §6.11). It is deliberately not a full
// sudoers grammar: it extracts one fact — which subjects carry
// `NOPASSWD: ALL` — and degrades to `partial` on anything it does not
// understand, because an unparsed line could hide exactly that fact
// ("facts are not guesses", §1.5).

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// knownTags are the sudoers command tags. Only NOPASSWD and PASSWD change
// the verdict; the rest are recognized so `NOEXEC: NOPASSWD: ALL` is not
// mistaken for a command.
var knownTags = map[string]bool{
	"NOPASSWD": true, "PASSWD": true, "NOEXEC": true, "EXEC": true,
	"SETENV": true, "NOSETENV": true, "LOG_INPUT": true, "NOLOG_INPUT": true,
	"LOG_OUTPUT": true, "NOLOG_OUTPUT": true, "MAIL": true, "NOMAIL": true,
	"FOLLOW": true, "NOFOLLOW": true, "LOG_HOST": true, "NOLOG_HOST": true,
	"LOG_TTY": true, "NOLOG_TTY": true, "INTERCEPT": true, "NOINTERCEPT": true,
}

var aliasKinds = []string{"User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias"}

// sudoListArtifact names the `sudo -n -l` output inside hit.file:line —
// there is no file, and line is the line of the captured output.
const sudoListArtifact = "sudo -n -l"

type logicalLine struct {
	num  int // 1-based number of the first physical line
	text string
}

type parser struct {
	keywords    []string // defaults_keywords from keywords.yaml
	files       []struct{ path, text string }
	hits        []hit
	hitSeen     map[string]bool
	grants      []grant // NOPASSWD on a specific command
	grantSeen   map[string]bool
	userAliases map[string][]string
	cmdAliases  map[string][]string
	unresolved  map[string]bool // aliases behind NOPASSWD rules needing review
	failed      map[string]bool // subset of unresolved that could not be expanded
	unparsed    int
	unparsedAt  string
}

func newParser(keywords []string) *parser {
	return &parser{
		keywords:    keywords,
		hitSeen:     make(map[string]bool),
		grantSeen:   make(map[string]bool),
		userAliases: make(map[string][]string),
		cmdAliases:  make(map[string][]string),
		unresolved:  make(map[string]bool),
		failed:      make(map[string]bool),
	}
}

func (p *parser) addFile(path, text string) {
	p.files = append(p.files, struct{ path, text string }{path, text})
}

// parse runs two passes: aliases first, then rules. sudo requires aliases to
// be defined before use, but reading every definition up front also covers
// files whose include order we cannot know (SPECS.md §13, finding 6).
func (p *parser) parse() {
	for _, f := range p.files {
		for _, ll := range logicalLines(f.text) {
			line, ok := statement(ll.text)
			if !ok {
				continue
			}
			if kind, name, rhs, isAlias := aliasDef(line); isAlias {
				p.storeAlias(kind, name, rhs)
			}
		}
	}
	for _, f := range p.files {
		for _, ll := range logicalLines(f.text) {
			p.parseLine(f.path, ll.num, ll.text)
		}
	}
}

// statement applies the preprocessing shared by both passes: trim, drop
// include directives (gather() follows those), strip comments. ok is false
// for a line with no statement left.
func statement(text string) (string, bool) {
	line := strings.TrimSpace(text)
	if line == "" {
		return "", false
	}
	if _, _, ok := includeDirective(line); ok {
		return "", false
	}
	line = strings.TrimSpace(stripComment(line))
	return line, line != ""
}

func (p *parser) parseLine(file string, ln int, text string) {
	line, ok := statement(text)
	if !ok {
		return
	}
	if isDefaultsLine(line) {
		p.parseDefaults(file, ln, line)
		return
	}
	if kind, name, rhs, isAlias := aliasDef(line); isAlias {
		p.storeAlias(kind, name, rhs)
		return
	}
	if p.parseRule(file, ln, line) {
		return
	}
	p.unparsed++
	if p.unparsedAt == "" {
		p.unparsedAt = fmt.Sprintf("%s:%d", file, ln)
	}
}

// parseRule splits `user_list sys_list = (runas) TAG: commands` at the first
// equals sign: neither a user list nor a host list can contain one.
func (p *parser) parseRule(file string, ln int, line string) bool {
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return false
	}
	users, ok := splitSubjects(strings.TrimSpace(line[:eq]))
	if !ok {
		return false
	}
	right := strings.TrimSpace(line[eq+1:])
	if right == "" {
		return false
	}
	// Each rule is a fresh command list: tags never leak between rules.
	sc := p.scanCommands(right, "")
	if !sc.saw {
		return false // syntactically a rule, but without one command
	}
	if !sc.grantsAll && len(sc.commands) == 0 {
		return true // a rule with nothing passwordless to report
	}
	subjects, failed := p.expandSubjects(users)
	for _, name := range failed {
		p.failed[name] = true
		p.unresolved[name] = true
	}
	if sc.grantsAll {
		for _, s := range subjects {
			p.addHit(hit{Subject: s, Tag: "NOPASSWD", Command: "ALL", File: file, Line: ln})
		}
	}
	for _, cmd := range sc.commands {
		for _, s := range subjects {
			p.addGrant(grant{Subject: s, Command: cmd, File: file, Line: ln})
		}
	}
	return true
}

// scanResult is what one command list yielded. commands holds the NOPASSWD
// grants that name a specific command rather than ALL: the fact §6.11 asks for
// is `ALL`, but `NOPASSWD: /bin/su` is also a root shell without a password,
// and leaving it invisible would make an `ok` answer wrong rather than narrow.
type scanResult struct {
	saw       bool
	grantsAll bool
	nextTag   string
	commands  []string
}

// scanCommands walks one comma-separated command list with sticky tags
// (sudo carries NOPASSWD forward until PASSWD overrides it). The tag enters
// as `tag` and leaves in nextTag, so a rule line starts clean while successive
// `sudo -n -l` output lines inherit each other's state, as sudo itself does.
// It also reports whether any command was present and records every NOPASSWD
// alias reference it meets.
func (p *parser) scanCommands(right, tag string) scanResult {
	var res scanResult
	defer func() { res.nextTag = tag }()

	for _, seg := range splitTop(right, ',') {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		// Each command spec may carry its own runas list: `(root) /bin/x`.
		if strings.HasPrefix(seg, "(") {
			end := matchParen(seg)
			if end < 0 {
				return res // an unbalanced runas list: nothing trusted after it
			}
			seg = strings.TrimSpace(seg[end+1:])
		}
		for {
			word, rest, ok := cutTag(seg)
			if !ok {
				break
			}
			tag = word
			seg = strings.TrimSpace(rest)
		}
		if seg == "" {
			continue
		}
		res.saw = true
		if tag != "NOPASSWD" {
			continue
		}
		all, cmd := p.nopasswdCommand(seg)
		if all {
			res.grantsAll = true
			continue
		}
		if cmd != "" {
			res.commands = append(res.commands, cmd)
		}
	}
	return res
}

// nopasswdCommand judges one command under a NOPASSWD tag. grantsAll is true
// when the command is certified as a full grant (literal ALL, or an alias
// expanding to ALL). literal is the command as written when the grant is real
// but specific — `NOPASSWD: /bin/su` is a root shell without a password, not
// nothing — and empty for ALL, for negations and for anything alias-shaped,
// which is published through unresolved_aliases instead (SPECS.md §13,
// finding 6: the probe cannot certify root-equivalence of /bin/su, so it
// reports the fact and lets the local phase judge).
func (p *parser) nopasswdCommand(seg string) (grantsAll bool, literal string) {
	if strings.HasPrefix(seg, "!") {
		// A negation is an exclusion, never a grant. It may still hide an
		// alias worth reviewing.
		if name, ok := aliasName(strings.TrimSpace(seg[1:])); ok {
			p.unresolved[name] = true
		}
		return false, ""
	}
	core := strings.Trim(seg, " \t\"'")
	if core == "" {
		return false, ""
	}
	if core == "ALL" {
		return true, ""
	}
	name, ok := aliasName(core)
	if !ok {
		return false, core // a specific command: a fact, not a verdict
	}
	if _, defined := p.cmdAliases[name]; !defined {
		p.unresolved[name] = true
		p.failed[name] = true
		return false, ""
	}
	all, complete := p.cmdGrantsAll(name, make(map[string]bool))
	switch {
	case !complete:
		p.unresolved[name] = true
		p.failed[name] = true
	case !all:
		// Expanded, but not literally ALL: `/bin/su` under NOPASSWD is the
		// exact blind spot finding 6 describes.
		p.unresolved[name] = true
	}
	return all && complete, ""
}

// cmdGrantsAll expands a Cmnd_Alias reference. complete is false when the
// expansion ran into an undefined or cyclic alias.
func (p *parser) cmdGrantsAll(name string, seen map[string]bool) (all, complete bool) {
	if seen[name] {
		return false, false // cycle
	}
	seen[name] = true
	defer delete(seen, name)

	complete = true // until an undefined or cyclic reference proves otherwise
	for _, def := range p.cmdAliases[name] {
		d := strings.TrimSpace(def)
		for {
			word, rest, ok := cutTag(d) // tags inside alias definitions
			if !ok {
				break
			}
			_ = word
			d = strings.TrimSpace(rest)
		}
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "!") {
			continue // exclusion inside the alias
		}
		core := strings.Trim(d, " \t\"'")
		if core == "ALL" {
			return true, true // already a full grant; the rest cannot take it away
		}
		if inner, ok := aliasName(core); ok {
			if _, defined := p.cmdAliases[inner]; !defined {
				complete = false
				continue
			}
			a, c := p.cmdGrantsAll(inner, seen)
			if a {
				all = true
			}
			if !c {
				complete = false
			}
		}
		// else: a concrete non-ALL command — contributes nothing
	}
	return all, complete
}

// expandSubjects resolves User_Alias references in the user list. An alias
// that cannot be expanded keeps its written name as the subject — the rule
// really does say that name — and is flagged so the gap is explicit.
func (p *parser) expandSubjects(users []string) (subjects, failed []string) {
	var seen map[string]bool
	var rec func(u string)
	rec = func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		if strings.HasPrefix(u, "!") {
			return // an exclusion, not a subject carrying the grant
		}
		if def, ok := p.userAliases[u]; ok {
			if seen[u] {
				failed = append(failed, u)
				subjects = append(subjects, u)
				return
			}
			if seen == nil {
				seen = make(map[string]bool)
			}
			seen[u] = true
			for _, m := range def {
				rec(m)
			}
			delete(seen, u)
			return
		}
		subjects = append(subjects, u)
	}
	for _, u := range users {
		rec(u)
	}
	return subjects, failed
}

// splitSubjects splits the left side of a rule into subjects. User and host
// lists are both comma-separated; a list continues while the previous token
// ends with a comma, so `alice, bob host1, host2` yields subjects
// [alice, bob] without leaking the hosts.
func splitSubjects(left string) ([]string, bool) {
	left = strings.ReplaceAll(left, " ,", ",")
	left = strings.ReplaceAll(left, ", ", ",")
	tokens := strings.Fields(left)
	if len(tokens) == 0 {
		return nil, false
	}
	userEnd := 1
	for i := 1; i < len(tokens); i++ {
		if strings.HasSuffix(tokens[i-1], ",") {
			userEnd = i + 1
		} else {
			break
		}
	}
	var users []string
	for _, tok := range strings.Split(strings.Join(tokens[:userEnd], " "), ",") {
		if t := strings.TrimSpace(tok); t != "" {
			users = append(users, t)
		}
	}
	if len(users) == 0 {
		return nil, false
	}
	return users, true
}

func isDefaultsLine(line string) bool {
	const k = "Defaults"
	if !strings.HasPrefix(line, k) {
		return false
	}
	if len(line) == len(k) {
		return true
	}
	switch line[len(k)] {
	case ' ', '\t', ':', ',', '@':
		return true
	}
	return false
}

// parseDefaults handles `Defaults !authenticate`, `Defaults:alice
// !authenticate` and `Defaults:!authenticate`. The subject is the specifier
// after : , or @ when there is one; a specifier starting with "!" is the
// keyword itself, not a name.
func (p *parser) parseDefaults(file string, ln int, line string) {
	rest := strings.TrimSpace(line[len("Defaults"):])
	subject := ""
	if rest != "" && strings.ContainsRune(":,@", rune(rest[0])) {
		rest = strings.TrimSpace(rest[1:])
		tok := firstField(rest)
		if tok != "" && !strings.HasPrefix(tok, "!") && !p.isKeyword(tok) {
			subject = tok
			rest = strings.TrimSpace(rest[len(tok):])
		}
	}
	hay := strings.ToLower(rest)
	for _, kw := range p.keywords {
		if kw != "" && strings.Contains(hay, strings.ToLower(kw)) {
			p.addHit(hit{Subject: subject, Tag: "Defaults", Command: kw, File: file, Line: ln})
		}
	}
}

func (p *parser) isKeyword(s string) bool {
	for _, kw := range p.keywords {
		if strings.EqualFold(s, kw) {
			return true
		}
	}
	return false
}

func (p *parser) storeAlias(kind, name, rhs string) {
	switch kind {
	case "User_Alias":
		if _, dup := p.userAliases[name]; !dup {
			p.userAliases[name] = splitTop(rhs, ',')
		}
	case "Cmnd_Alias":
		if _, dup := p.cmdAliases[name]; !dup {
			p.cmdAliases[name] = splitTop(rhs, ',')
		}
	}
	// Runas_Alias and Host_Alias cannot hide a NOPASSWD:ALL grant; the line
	// is consumed so it is not misparsed as a rule.
}

// parseSudoList extracts the same two facts from `sudo -n -l` output
// (best-effort, SPECS.md §6.11). It reports whether a command list header
// was seen — without one, the output was not understood.
func (p *parser) parseSudoList(out []byte) bool {
	const (
		sectionNone = iota
		sectionDefaults
		sectionCommands
	)
	section := sectionNone
	subject := ""
	sawCommands := false
	// sudo -l prints one rule's command list across several lines; the tag
	// travels with it, exactly as scanCommands carries it inside a rule.
	tag := ""

	lines := strings.Split(string(out), "\n")
	for i, raw := range lines {
		ln := i + 1
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		switch {
		case strings.HasPrefix(t, "Matching Defaults entries for"):
			section = sectionDefaults
			subject = between(t, "Matching Defaults entries for", " on ")
			tag = ""
		case strings.Contains(t, "may run the following commands"):
			section = sectionCommands
			sawCommands = true
			subject = between(t, "User ", " may run")
			tag = ""
		case section == sectionDefaults:
			hay := strings.ToLower(t)
			for _, kw := range p.keywords {
				if kw != "" && strings.Contains(hay, strings.ToLower(kw)) {
					p.addHit(hit{Subject: subject, Tag: "Defaults", Command: kw,
						File: sudoListArtifact, Line: ln})
				}
			}
		case section == sectionCommands:
			sc := p.scanCommands(t, tag)
			tag = sc.nextTag
			saw := sc.saw
			if !saw {
				p.unparsed++
				if p.unparsedAt == "" {
					p.unparsedAt = fmt.Sprintf("%s:%d", sudoListArtifact, ln)
				}
				continue
			}
			if subject == "" {
				continue
			}
			if sc.grantsAll {
				p.addHit(hit{Subject: subject, Tag: "NOPASSWD", Command: "ALL",
					File: sudoListArtifact, Line: ln})
			}
			for _, cmd := range sc.commands {
				p.addGrant(grant{Subject: subject, Command: cmd,
					File: sudoListArtifact, Line: ln})
			}
		}
	}
	return sawCommands
}

func (p *parser) addHit(h hit) {
	key := fmt.Sprintf("%s\x00%d\x00%s\x00%s\x00%s", h.File, h.Line, h.Subject, h.Tag, h.Command)
	if p.hitSeen[key] {
		return
	}
	p.hitSeen[key] = true
	p.hits = append(p.hits, h)
}

func (p *parser) addGrant(g grant) {
	key := fmt.Sprintf("%s\x00%d\x00%s\x00%s", g.File, g.Line, g.Subject, g.Command)
	if p.grantSeen[key] {
		return
	}
	p.grantSeen[key] = true
	p.grants = append(p.grants, g)
}

// sortedGrants orders the specific NOPASSWD grants the way hits are ordered,
// so two runs on the same files agree (SPECS.md §1.6).
func (p *parser) sortedGrants() []grant {
	out := make([]grant, len(p.grants))
	copy(out, p.grants)
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Command < out[j].Command
	})
	return out
}

func (p *parser) sortedHits() []hit {
	out := make([]hit, len(p.hits))
	copy(out, p.hits)
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Command < out[j].Command
	})
	return out
}

func (p *parser) sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// report maps the parser's findings onto the status contract: an unparsed
// line could hide a grant, an unresolved alias could be one.
func (p *parser) report() report {
	var rs report
	if p.unparsed > 0 {
		rs = append(rs, degrade{engine.CodeParseFailed,
			fmt.Sprintf("%d sudoers line(s) could not be parsed", p.unparsed)})
	}
	if len(p.unresolved) > 0 {
		rs = append(rs, degrade{engine.CodeIncomplete,
			fmt.Sprintf("%d alias reference(s) behind NOPASSWD rules need local review",
				len(p.unresolved))})
	}
	return rs
}

// logicalLines rejoins backslash continuations and remembers the first
// physical line, so file:line points at where a human sees the rule start.
func logicalLines(text string) []logicalLine {
	var out []logicalLine
	var buf strings.Builder
	start := 0
	cont := false
	for i, l := range strings.Split(text, "\n") {
		if !cont {
			start = i + 1
			buf.Reset()
		}
		trimmed := strings.TrimRight(l, " \t")
		if strings.HasSuffix(trimmed, "\\") {
			buf.WriteString(trimmed[:len(trimmed)-1])
			cont = true
			continue
		}
		buf.WriteString(l)
		out = append(out, logicalLine{num: start, text: buf.String()})
		cont = false
	}
	if cont {
		out = append(out, logicalLine{num: start, text: buf.String()})
	}
	return out
}

// stripComment cuts at a '#' outside quotes that starts a comment (line
// start or after whitespace). `#include` is checked by the caller first.
func stripComment(s string) string {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case '#':
			if inQuote {
				continue
			}
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

// includeDirective recognizes #include/@include/#includedir/@includedir and
// returns the path argument, unwrapped from <> or quotes.
func includeDirective(line string) (kind, arg string, ok bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", "", false
	}
	switch fields[0] {
	case "#include", "@include", "#includedir", "@includedir":
	default:
		return "", "", false
	}
	if len(fields) < 2 {
		return fields[0], "", true
	}
	arg = fields[1]
	arg = strings.Trim(arg, "<>\"'")
	return fields[0], arg, true
}

// aliasDef parses `Cmnd_Alias NAME = a, b`. One definition per line, as
// sudoers itself requires.
func aliasDef(line string) (kind, name, rhs string, ok bool) {
	for _, k := range aliasKinds {
		if !strings.HasPrefix(line, k) {
			continue
		}
		rest := line[len(k):]
		if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			return "", "", "", false
		}
		name = strings.TrimSpace(rest[:eq])
		if name == "" || strings.ContainsAny(name, " \t") {
			return "", "", "", false
		}
		return k, name, strings.TrimSpace(rest[eq+1:]), true
	}
	return "", "", "", false
}

// cutTag splits a leading `TAG:` off a command spec.
func cutTag(seg string) (tag, rest string, ok bool) {
	i := strings.IndexByte(seg, ':')
	if i <= 0 || i > 16 {
		return "", "", false
	}
	word := seg[:i]
	for c := 0; c < len(word); c++ {
		ch := word[c]
		if ch >= 'A' && ch <= 'Z' || ch == '_' {
			continue
		}
		return "", "", false
	}
	if !knownTags[word] {
		return "", "", false
	}
	return word, seg[i+1:], true
}

// aliasName reports that a command token is an alias reference: an
// identifier, not a path, not ALL, not sudoedit.
func aliasName(tok string) (string, bool) {
	if tok == "" || strings.ContainsRune(tok, '/') {
		return "", false
	}
	if len(strings.Fields(tok)) != 1 {
		return "", false // a command with arguments
	}
	if !isIdent(tok) || tok == "ALL" || tok == "sudoedit" {
		return "", false
	}
	return tok, true
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// splitTop splits on sep at paren depth zero, honoring double quotes, so
// `(root, www-data)` and `"/bin/echo a,b"` stay intact.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inQuote = !inQuote
		case !inQuote && c == '(':
			depth++
		case !inQuote && c == ')':
			if depth > 0 {
				depth--
			}
		case !inQuote && depth == 0 && c == sep:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// matchParen returns the index of the ')' closing a leading '('.
func matchParen(s string) int {
	depth, inQuote := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

// between extracts the text of `from ... to` from a sudo -l header line.
func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	s = s[i+len(from):]
	if j := strings.Index(s, to); j >= 0 {
		s = s[:j]
	}
	return strings.TrimSpace(s)
}
