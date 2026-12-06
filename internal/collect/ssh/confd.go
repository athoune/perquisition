// /etc/conf.d/sshd is shell, and §6.1 already refuses `ExecStart` for the
// same reason: this file is *scanned* for the three declarations that can move
// the configuration, never evaluated. `cfgfile=` points the daemon at another
// file, `command_args=` adds `-o` overrides, `SSHD_BINARY=` swaps the daemon
// itself — and once any of them is set, the file this collector read may not
// be the file in force, which is why a declared override forces `partial`
// with `in_force: null` (SPECS.md §6.25).
package ssh

import (
	"errors"
	"io/fs"
	"strings"
)

// The variables the Alpine and Gentoo init scripts read, by the kind of fact
// they move. They are the init scripts' own vocabulary, not a tunable.
var (
	confdConfigVars = []string{"cfgfile", "SSHD_CONFIG", "SSHD_CONFDIR"}
	confdArgsVars   = []string{"command_args", "SSHD_OPTS"}
	confdBinaryVars = []string{"SSHD_BINARY"}
)

const confdFileBytes = 64 << 10

// readConfd scans /etc/conf.d/sshd for the declarations of §6.25. A file that
// is absent, or present with everything commented — the state every default
// install ships — yields no overrides and no degrade: the configuration file
// we read is the one in force as far as files can say.
func (s *scan) readConfd() (bool, []override) {
	text, truncated, err := s.root.ReadFileLimited(confdSshd, confdFileBytes)
	switch {
	case err == nil && truncated:
		s.budgetNote("etc/conf.d/sshd exceeds the read cap; its declarations are not published")
		s.sources = append(s.sources, sourceRow{
			Source: "openssh", Path: relPath(confdSshd),
			Outcome: outcomeFailed, Detail: "exceeds the read cap; not parsed",
		})
		return false, []override{}
	case err == nil:
		s.sources = append(s.sources, sourceRow{
			Source: "openssh", Path: relPath(confdSshd), Outcome: outcomeRead,
		})
	case errors.Is(err, fs.ErrNotExist):
		return false, []override{}
	case errors.Is(err, fs.ErrPermission):
		s.deniedPaths = append(s.deniedPaths, relPath(confdSshd))
		s.sources = append(s.sources, sourceRow{
			Source: "openssh", Path: relPath(confdSshd),
			Outcome: outcomeDenied, Detail: "could not be read without root",
		})
		return false, []override{}
	default:
		s.sources = append(s.sources, sourceRow{
			Source: "openssh", Path: relPath(confdSshd),
			Outcome: outcomeFailed, Detail: firstReason(err),
		})
		return false, []override{}
	}

	var out []override
	for i, line := range splitLines(string(text)) {
		kind, variable, args, ok := confdAssignment(line)
		if !ok {
			continue
		}
		out = append(out, override{
			Path:     relPath(confdSshd),
			Line:     i + 1,
			Kind:     kind,
			Variable: variable,
			Args:     args,
			// Always null in this build: deciding it means evaluating the
			// init script's shell, which §6.1 refuses for ExecStart.
			InForce: nil,
		})
	}
	return len(out) > 0, out
}

// confdAssignment recognises `name=value` (and `export name=value`) for the
// variables that can move the configuration. The value is never evaluated: a
// cfgfile or binary value is published as one string with its paired quotes
// stripped, an args value as whitespace-split tokens with quotes kept —
// stripping them is where interpreting shell begins, and this collector
// refuses.
func confdAssignment(line string) (kind, variable string, args []string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", nil, false
	}
	line = strings.TrimPrefix(line, "export ")
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", nil, false
	}
	name := strings.TrimSpace(line[:eq])
	value := strings.TrimSpace(line[eq+1:])

	switch {
	case inSet(name, confdConfigVars):
		kind = "cfgfile"
	case inSet(name, confdArgsVars):
		kind = "args"
	case inSet(name, confdBinaryVars):
		kind = "binary"
	default:
		return "", "", nil, false
	}

	// A shell default (`: "${cfgfile:=...}"`) or a commented line never
	// reaches this point; an empty value is not a declaration.
	value = stripPairedQuotes(value)
	if value == "" {
		return "", "", nil, false
	}
	if kind == "args" {
		args = strings.Fields(value)
	} else {
		args = []string{value}
	}
	return kind, name, args, true
}

// stripPairedQuotes removes one pair of matching double or single quotes
// around the whole value, and nothing else.
func stripPairedQuotes(v string) string {
	if len(v) >= 2 {
		first, last := v[0], v[len(v)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func inSet(needle string, hay []string) bool {
	for _, h := range hay {
		if needle == h {
			return true
		}
	}
	return false
}
