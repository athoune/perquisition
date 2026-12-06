package auditd

import (
	"sort"
	"strconv"
	"strings"
)

// The three kinds a rule line can be, in auditctl(8)'s own vocabulary: control
// options configure the subsystem, watches watch a path, syscall rules filter.
// `op` says what the line does to its list, because -a and -A differ in
// evaluation order and -W and -d remove rather than add.
const (
	kindControl = "control"
	kindWatch   = "watch"
	kindSyscall = "syscall"

	opAdd     = "add"
	opPrepend = "prepend"
	opRemove  = "remove"
)

// The audit lists and actions auditctl accepts, in either order ("The fields
// may be in either order. It could be list,action or action,list").
//
// `entry` is kept although auditctl(8) no longer lists it among the valid
// lists: the tool rewrites it to `exit` with a warning instead of failing, so
// rejecting it here would report a host's real rule as this probe's parse
// error.
var (
	auditLists = map[string]bool{
		"task": true, "exit": true, "user": true, "exclude": true,
		"filesystem": true, "io_uring": true, "entry": true,
	}
	auditActions = map[string]bool{"always": true, "never": true}
)

// ruleControl is the option half of a control line. `value` is null for the
// options that take none (-D, -c, -i, --loginuid-immutable, ...) and the
// number for the ones that do.
type ruleControl struct {
	Option string `json:"option"`
	Value  *int   `json:"value"`
}

// ruleRow is one line of the declared policy, in the order the host loads it.
// `text` is the line as written — the string an administrator will search
// for — and the typed fields are what the audit branches on. A field that
// kind's grammar cannot carry is absent, not null; a line no grammar accepted
// is an unparsedRow, never a dropped one.
type ruleRow struct {
	File     string       `json:"file"`
	Line     int          `json:"line"`
	Kind     string       `json:"kind"`
	Op       *string      `json:"op"`
	Text     string       `json:"text"`
	Control  *ruleControl `json:"control,omitempty"`
	Path     *string      `json:"path,omitempty"`
	Perm     *string      `json:"perm,omitempty"`
	Action   *string      `json:"action,omitempty"`
	List     *string      `json:"list,omitempty"`
	Syscalls []string     `json:"syscalls,omitempty"`
	Keys     []string     `json:"keys,omitempty"`
}

// unparsedRow is a line no grammar accepted. It is published, never dropped:
// auditctl -R executes a stream line by line and stops at the first error
// unless -c or -i says otherwise, so one unparsed line means every rule after
// it in the stream was not loaded either — a consequence the status carries,
// not a warning.
type unparsedRow struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// parseRulesFile turns one fragment into rows and unparsed lines. Comments are
// whole-line only ("Lines starting with the '#' character are treated as
// comment lines"), so nothing inside a rule is stripped, and a trailing \r is
// dropped the way augenrules drops it.
func parseRulesFile(file, text string) (rows []ruleRow, unparsed []unparsedRow) {
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		row, reason := parseRule(trimmed)
		if reason != "" {
			unparsed = append(unparsed, unparsedRow{File: file, Line: i + 1, Text: trimmed, Reason: reason})
			continue
		}
		row.File, row.Line, row.Text = file, i+1, trimmed
		rows = append(rows, row)
	}
	return rows, unparsed
}

// parseRule classifies one non-empty, non-comment line. The first token picks
// the grammar: -a/-A/-d are syscall rules, -w/-W are watches, the options that
// configure the subsystem are control. Anything else — a -F with no rule to
// hang it on, a typo — is unparsed with the reason.
func parseRule(line string) (ruleRow, string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ruleRow{}, "empty"
	}
	switch fields[0] {
	case "-a", "-A", "-d":
		return parseSyscallRule(fields)
	case "-w", "-W":
		return parseWatchRule(fields)
	case "-e", "-f", "-b", "-r", "-D", "-c", "-i",
		"--loginuid-immutable", "--backlog_wait_time",
		"--reset_backlog_wait_time_actual", "--reset-lost":
		return parseControlRule(fields)
	default:
		return ruleRow{}, "no recognised option before the first field"
	}
}

// parseControlRule types the subsystem options. -e and -f carry 0, 1 or 2 and
// nothing else; -D may carry a key, and only the bare form is the one
// augenrules hoists.
func parseControlRule(fields []string) (ruleRow, string) {
	row := ruleRow{Kind: kindControl, Op: nil}
	switch fields[0] {
	case "-e", "-f":
		if len(fields) != 2 {
			return ruleRow{}, fields[0] + " expects one value"
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 0 || n > 2 {
			return ruleRow{}, fields[0] + " expects 0, 1 or 2"
		}
		row.Control = &ruleControl{Option: fields[0], Value: &n}
	case "-b", "-r", "--backlog_wait_time":
		if len(fields) != 2 {
			return ruleRow{}, fields[0] + " expects one value"
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 0 {
			return ruleRow{}, fields[0] + " expects a non-negative number"
		}
		row.Control = &ruleControl{Option: fields[0], Value: &n}
	case "-D":
		keys, reason := collectKeys(fields[1:])
		if reason != "" {
			return ruleRow{}, reason
		}
		row.Control = &ruleControl{Option: "-D"}
		row.Keys = keys
	case "-c", "-i", "--loginuid-immutable", "--reset-lost", "--reset_backlog_wait_time_actual":
		if len(fields) != 1 {
			return ruleRow{}, fields[0] + " takes no value"
		}
		row.Control = &ruleControl{Option: fields[0]}
	}
	return row, ""
}

// parseWatchRule types -w/-W. "The only valid options when using a watch are
// the -p and -k" (auditctl(8)), so anything else is unparsed rather than
// tolerated: a tolerated token would be a rule this probe cannot describe.
func parseWatchRule(fields []string) (ruleRow, string) {
	row := ruleRow{Kind: kindWatch}
	op := opAdd
	if fields[0] == "-W" {
		op = opRemove
	}
	row.Op = &op
	if len(fields) < 2 || strings.HasPrefix(fields[1], "-") {
		return ruleRow{}, fields[0] + " expects a path"
	}
	row.Path = strPtr(relPath(fields[1]))
	for i := 2; i < len(fields); {
		switch fields[i] {
		case "-p", "-k":
			if i+1 >= len(fields) || strings.HasPrefix(fields[i+1], "-") {
				return ruleRow{}, fields[i] + " expects a value"
			}
			if fields[i] == "-p" {
				row.Perm = strPtr(fields[i+1])
			} else {
				row.Keys = append(row.Keys, fields[i+1])
			}
			i += 2
		default:
			return ruleRow{}, "unexpected " + fields[i] + " (a watch takes -p and -k only)"
		}
	}
	return row, ""
}

// parseSyscallRule types -a/-A/-d and the fields around them. Out of -F only
// path, dir, perm and key are typed — the modern watch spelling is
// `-a always,exit -F path=… -F perm=wa`, and those four are what the audit
// branches on. The other fields (-F auid!=unset and its nine operators, -C's
// inter-field comparisons, -q's subtree equivalence) change what a rule
// matches but not what this audit needs, and typing them would be a parser
// auditctl does not need and this probe could get wrong. `text` keeps every
// one of them verbatim.
func parseSyscallRule(fields []string) (ruleRow, string) {
	row := ruleRow{Kind: kindSyscall}
	op := opAdd
	switch fields[0] {
	case "-A":
		op = opPrepend
	case "-d":
		op = opRemove
	}
	row.Op = &op
	if len(fields) < 2 {
		return ruleRow{}, fields[0] + " expects list,action"
	}
	list, action, reason := listAction(fields[1])
	if reason != "" {
		return ruleRow{}, reason
	}
	row.List, row.Action = &list, &action
	for i := 2; i < len(fields); {
		switch tok := fields[i]; tok {
		case "-S":
			if i+1 >= len(fields) {
				return ruleRow{}, "-S expects a syscall"
			}
			for _, s := range strings.Split(fields[i+1], ",") {
				if s != "" {
					row.Syscalls = append(row.Syscalls, s)
				}
			}
			i += 2
		case "-F":
			if i+1 >= len(fields) {
				return ruleRow{}, "-F expects a field"
			}
			name, value, _ := strings.Cut(fields[i+1], "=")
			switch name {
			case "path", "dir":
				row.Path = strPtr(relPath(value))
			case "perm":
				row.Perm = strPtr(value)
			case "key":
				row.Keys = append(row.Keys, value)
			}
			i += 2
		case "-k":
			if i+1 >= len(fields) {
				return ruleRow{}, "-k expects a value"
			}
			row.Keys = append(row.Keys, fields[i+1])
			i += 2
		case "-C", "-q":
			if i+1 >= len(fields) {
				return ruleRow{}, tok + " expects a value"
			}
			i += 2
		default:
			return ruleRow{}, "unexpected " + tok
		}
	}
	return row, ""
}

// listAction accepts both orders of the list,action argument.
func listAction(arg string) (string, string, string) {
	parts := strings.Split(arg, ",")
	if len(parts) != 2 {
		return "", "", "expected list,action"
	}
	var list, action string
	for _, p := range parts {
		switch {
		case auditActions[p]:
			action = p
		case auditLists[p]:
			list = p
		default:
			return "", "", "unknown audit list or action " + strconv.Quote(p)
		}
	}
	if list == "" || action == "" {
		return "", "", "expected one list and one action in " + strconv.Quote(arg)
	}
	return list, action, ""
}

// collectKeys types the tokens that may follow a bare option, which is -D's
// shape: `-D -k key` deletes one key's rules and stays where augenrules put
// the rest.
func collectKeys(tokens []string) ([]string, string) {
	var keys []string
	for i := 0; i < len(tokens); i++ {
		if tokens[i] != "-k" {
			return nil, "unexpected " + tokens[i]
		}
		if i+1 >= len(tokens) || strings.HasPrefix(tokens[i+1], "-") {
			return nil, "-k expects a value"
		}
		i++
		keys = append(keys, tokens[i])
	}
	return keys, ""
}

// hoistStream reorders one concatenated stream the way augenrules builds
// /etc/audit/audit.rules (init.d/augenrules.in): the last bare -D is emitted
// first, then the last -b, then the last -f, the rest keeps file order, and
// the last -e is emitted last. A -D carrying a key stays where it is, because
// the awk that does this matches the bare form only.
//
// The order is the semantics. A -e 2 hoisted behind every watch means those
// watches do load and the host then locks — a replay in file order would
// publish "the rules after the lock never loaded" and be wrong. And the bare
// -D on the first line means no `-a never,task` in the stream can be deleted
// by it, which is why never_task is a presence test and not a replay.
func hoistStream(rows []ruleRow) []ruleRow {
	var rest []ruleRow
	var bareD, b, f, e *ruleRow
	for i := range rows {
		row := rows[i]
		if row.Kind != kindControl || row.Control == nil {
			rest = append(rest, row)
			continue
		}
		switch row.Control.Option {
		case "-D":
			if len(row.Keys) == 0 {
				bareD = &rows[i]
			} else {
				rest = append(rest, row)
			}
		case "-b":
			b = &rows[i]
		case "-f":
			f = &rows[i]
		case "-e":
			e = &rows[i]
		default:
			rest = append(rest, row)
		}
	}
	out := make([]ruleRow, 0, len(rows))
	if bareD != nil {
		out = append(out, *bareD)
	}
	if b != nil {
		out = append(out, *b)
	}
	if f != nil {
		out = append(out, *f)
	}
	out = append(out, rest...)
	if e != nil {
		out = append(out, *e)
	}
	return out
}

// resolveControls takes the last assignment of each control option over the
// concatenated stream — the state auditctl ends in, and what the hoist exists
// to preserve: the last -e is the one emitted last, so "last in the stream"
// and "applied last" are the same value.
//
// never_task is a presence test over the stream (§6.24): a -d task,never
// removal is not modelled here, and §12 says why rather than guessing.
// loginuid_immutable is the same shape: a one-way switch the stream either
// asks for or does not.
func resolveControls(rows []ruleRow) (enabled, failure, backlog, rateLimit *int, loginuid, neverTask bool) {
	for _, row := range rows {
		if row.Kind != kindControl || row.Control == nil {
			if row.Kind == kindSyscall && row.Action != nil && row.List != nil &&
				*row.Action == "never" && *row.List == "task" {
				neverTask = true
			}
			continue
		}
		switch row.Control.Option {
		case "-e":
			enabled = row.Control.Value
		case "-f":
			failure = row.Control.Value
		case "-b":
			backlog = row.Control.Value
		case "-r":
			rateLimit = row.Control.Value
		case "--loginuid-immutable":
			loginuid = true
		}
	}
	return enabled, failure, backlog, rateLimit, loginuid, neverTask
}

// versionLess orders fragment names the way `sort -zV` does, because that is
// the order augenrules concatenates them in: digit runs compare as numbers,
// everything else byte by byte. `10-base.rules` sorting *after*
// `2-early.rules` is the whole difference from a plain lexical sort, and the
// difference decides which -e is last.
//
// GNU's filevercmp has corner rules this does not reproduce — a leading zero
// makes a digit run compare as a fraction, and it orders a leading `~`
// specially. The fraction rule cannot change an ordering between two
// `NN-name.rules` fragments, and a leading `~` would be an editor backup
// spelled backwards; both corners are stated here rather than assumed away.
func versionLess(a, b string) bool {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		ca, cb := a[ia], b[ib]
		if isDigit(ca) && isDigit(cb) {
			ea, eb := ia, ib
			for ea < len(a) && isDigit(a[ea]) {
				ea++
			}
			for eb < len(b) && isDigit(b[eb]) {
				eb++
			}
			// Leading zeros do not make a number bigger: compare the
			// significant digits by length first, then byte by byte.
			na := strings.TrimLeft(a[ia:ea], "0")
			nb := strings.TrimLeft(b[ib:eb], "0")
			switch {
			case len(na) != len(nb):
				return len(na) < len(nb)
			case na != nb:
				return na < nb
			}
			ia, ib = ea, eb
			continue
		}
		if ca != cb {
			return ca < cb
		}
		ia, ib = ia+1, ib+1
	}
	// The shorter name is the prefix: it sorts first unless the next
	// character of the longer one is a digit — then strverscmp's fraction
	// rule applies, which this comparator deliberately does not reproduce.
	return len(a) < len(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// sortRuleFiles sorts fragment names in augenrules' order, in place.
func sortRuleFiles(names []string) {
	sort.Slice(names, func(i, j int) bool { return versionLess(names[i], names[j]) })
}
