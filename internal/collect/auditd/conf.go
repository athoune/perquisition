package auditd

import (
	"strconv"
	"strings"
)

// auditd.conf is a flat `key = value` file. Two of its rules are the daemon's,
// not ours, and the parser reproduces them rather than inventing its own:
//
//   - "All option names and values are case insensitive" (auditd.conf(5)), so a
//     key is matched lowercased while the value is published as written — as
//     written is what an administrator will grep for;
//   - "Each line should be limited to 160 characters or the line will be
//     skipped": a longer line is not configuration. Publishing it as a setting
//     would publish something auditd never read.
//
// There is no inline comment syntax: auditd.conf(5) says comments start the
// line with '#', so nothing after a value is stripped.
const confMaxLine = 160

// The closed allowlist of *local* keys §6.24 publishes, split by the grammar
// the daemon's own man page gives each key. The remote half — tcp_listen_port,
// transport, tls_*, krb5_*, distribute_network, action_mail_acct — is §12's,
// not this collector's: a receiver is a network service, and reading it here
// would add a secret-bearing surface (a pre-shared-key path) to a collector
// that needs none. A key outside the three lists is ignored by name; the file
// carries more keys than the audit needs, and inventing a grammar for them
// would be a guess.
//
// space_left and admin_space_left stay strings although they are usually
// numbers: auditd accepts `5%` there, and turning that into a number would
// invent a partition size.
var (
	confBoolKeys = map[string]bool{
		"local_events": true,
		"write_logs":   true,
	}
	confIntKeys = map[string]bool{
		"freq":         true,
		"num_logs":     true,
		"max_log_file": true,
		"q_depth":      true,
	}
	confStringKeys = map[string]bool{
		"log_file":                true,
		"log_format":              true,
		"log_group":               true,
		"flush":                   true,
		"max_log_file_action":     true,
		"space_left":              true,
		"space_left_action":       true,
		"admin_space_left":        true,
		"admin_space_left_action": true,
		"disk_full_action":        true,
		"disk_error_action":       true,
		"overflow_action":         true,
	}
)

// confUnparsed is a line the daemon would not read as a setting. The reason is
// part of the data, not a note about the probe: "auditd skips this line" is a
// fact an administrator must see.
type confUnparsed struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// parseConf returns the interpreted settings and the lines the daemon skips.
// A value that does not fit its key's grammar is unparsed rather than coerced:
// "yes-ish" is not a boolean auditd understands, and a silent coercion would
// publish a configuration the daemon rejected at startup.
func parseConf(text string) (map[string]any, []confUnparsed) {
	settings := map[string]any{}
	var unparsed []confUnparsed
	for i, line := range strings.Split(text, "\n") {
		// The daemon counts the characters of the line it read; so does this.
		line = strings.TrimSuffix(line, "\r")
		if len(line) > confMaxLine {
			unparsed = append(unparsed, confUnparsed{
				Line:   i + 1,
				Reason: "longer than 160 characters: auditd skips the line",
			})
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			unparsed = append(unparsed, confUnparsed{
				Line:   i + 1,
				Reason: "no '=': not a line auditd reads as a setting",
			})
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch {
		case confBoolKeys[key]:
			switch strings.ToLower(value) {
			case "yes":
				settings[key] = true
			case "no":
				settings[key] = false
			default:
				unparsed = append(unparsed, confUnparsed{
					Line:   i + 1,
					Reason: "expected yes or no for " + key,
				})
			}
		case confIntKeys[key]:
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				settings[key] = n
			} else {
				unparsed = append(unparsed, confUnparsed{
					Line:   i + 1,
					Reason: "expected a non-negative number for " + key,
				})
			}
		case confStringKeys[key]:
			if value == "" {
				unparsed = append(unparsed, confUnparsed{
					Line:   i + 1,
					Reason: "empty value for " + key,
				})
				continue
			}
			settings[key] = value
		}
	}
	return settings, unparsed
}
