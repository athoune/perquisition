// The credential half of §6.20: which key each inventoried account may log in
// with, read from the two conventional paths `AuthorizedKeysFile` names when
// nobody changed it. A host whose sshd_config points the lookup elsewhere is
// §6.25's `authorizedkeysfile` row, joined in Phase 2 — reading that file here
// would give one fact two owners, and §3.1 forbids the join inside the probe.
//
// Three rules shape the code:
//
//   - `[]` and null are different answers. `[]` means the home was looked at
//     and holds no key file — including a `nologin` account whose home does
//     not exist, which is a definite answer. null means the home could not be
//     looked at: a `0700` directory belonging to another uid, a file past our
//     byte budget, a home /etc/passwd does not anchor. `[]` for "I could not
//     look" would be the `locked` lie in a second column, and it is the
//     direction a "no keys are authorized" report happens to want.
//   - The options are parsed, not split on commas. `authorized_keys` separates
//     options with commas, but a quoted value may contain one
//     (`command="a,b"`), so `strings.Split` invents options out of a command
//     line. `command` and `from` carry their value — they decide *what runs*
//     and *who may offer the key*; every other option is published by name,
//     `environment=` included, because its value is by construction a
//     variable some administrator believed was secret (§6.15's allowlist
//     discipline).
//   - The fingerprint is recomputed, never copied: SHA-256 over the decoded
//     blob, base64 without padding, `SHA256:` prefix — the string
//     `ssh-keygen -lf` prints, so an operator compares it with the host's own
//     output without a second tool.
package accounts

import (
	"crypto/sha256"
	"encoding/base64"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// The two conventional paths, in sshd's own lookup order (sshd_config(5)):
// the default of `AuthorizedKeysFile` is ".ssh/authorized_keys
// .ssh/authorized_keys2", relative to the user's home.
var authorizedKeyFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

const (
	maxKeyFileBytes = 64 << 10
	maxKeyRows      = 4096
	// maxDeniedKeyPaths bounds the refused paths that become sources[] rows:
	// a thousand 0700 homes must not become a thousand rows, and the note
	// carries the total instead (§6.20).
	maxDeniedKeyPaths = 64
	// Comment and option values are attacker-influenced text on a host nobody
	// has audited yet; they are published whole up to this bound and marked
	// with a trailing "..." beyond it, never silently cut mid-word.
	maxCommentBytes = 200
)

// keyState says what one line of a key file was. A blank line or a comment is
// normal (§6.20's format allows them); a line that looked like a key and did
// not parse is counted, because a parser bug that dropped a valid key would
// make an account look safer than it is.
type keyState int

const (
	keyOK keyState = iota
	keyEmpty
	keyBad
)

// keyOption is one option of one key line. Value is nil for every option
// except `command` and `from`: their value is the fact (what runs, who may
// offer the key), and no other option's value is published — `environment=`'s
// especially, because its value is a variable someone believed was secret.
type keyOption struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// keyRow is one authorized key, anchored where it was read. Rows stay in
// lookup order — file, then line — which is the order sshd tries them.
type keyRow struct {
	File        string      `json:"file"`
	Line        int         `json:"line"`
	Type        string      `json:"type"`
	Fingerprint *string     `json:"fingerprint"`
	Comment     *string     `json:"comment"`
	Options     []keyOption `json:"options"`
}

// readAuthorizedKeys resolves every inventoried account's key files against
// its /etc/passwd home: two lookups per account and one bounded read per file
// that exists. No walk, no exec, nothing outside ctx.Root.
func (r *run) readAuthorizedKeys() {
	if len(r.users) == 0 {
		return
	}

	var (
		rows       int
		refused    []string
		deniedAll  int
		unparsable int
		firstBad   string
	)

	for i := range r.users {
		u := &r.users[i]
		if u.Home == "" || !path.IsAbs(u.Home) {
			// No home, or one /etc/passwd cannot anchor: there is nowhere to
			// look, and null says exactly that.
			continue
		}

		keys := make([]keyRow, 0, 2)
		refusals := 0
		for _, rel := range authorizedKeyFiles {
			abs := path.Join(u.Home, rel)

			b, truncated, err := r.ctx.Root.ReadFileLimited(abs, maxKeyFileBytes)
			switch {
			case err != nil:
				if outcomeOf(err) == outcomeDenied {
					refusals++
					refused = append(refused, strings.TrimPrefix(abs, "/"))
				}
				continue
			case truncated:
				// Not parsed: half a credential file can invent a key the
				// host never authorized, or drop one it did.
				refusals++
				r.gapf(engine.CodeBudget,
					"%s is larger than our %d-byte read budget: its keys were not inventoried",
					strings.TrimPrefix(abs, "/"), maxKeyFileBytes)
				continue
			}

			for n, line := range splitFileLines(string(b)) {
				key, state := parseKeyLine(line)
				switch state {
				case keyEmpty:
					continue
				case keyBad:
					unparsable++
					if firstBad == "" {
						firstBad = strings.TrimPrefix(abs, "/") + ":" +
							strconv.Itoa(n+1)
					}
					continue
				}
				key.File = strings.TrimPrefix(abs, "/")
				key.Line = n + 1
				keys = append(keys, key)
				rows++
			}
		}

		switch {
		case refusals == len(authorizedKeyFiles) && len(keys) == 0:
			// Every lookup was refused: the honest value is null, never the
			// empty list that reads "no keys are authorized".
			deniedAll++
		case len(keys) > 0 || refusals == 0:
			// Looked at, and either found keys or found nothing to find —
			// both are answers about the home, and `[]` is the second.
			u.AuthorizedKeys = keys
		default:
			// Some lookups refused, none readable, no key found: null, and
			// the gap below is what makes the status say so.
		}
	}

	// The row cap cuts after the walk, in (uid, name) order, so two runs keep
	// the same subset (§1.6). An account whose rows are all past the cap keeps
	// null — not `[]`, which would read "no keys are authorized".
	if rows > maxKeyRows {
		kept := 0
		for i := range r.users {
			u := &r.users[i]
			if u.AuthorizedKeys == nil {
				continue
			}
			if kept >= maxKeyRows {
				u.AuthorizedKeys = nil
				continue
			}
			if kept+len(u.AuthorizedKeys) > maxKeyRows {
				u.AuthorizedKeys = u.AuthorizedKeys[:maxKeyRows-kept]
			}
			kept += len(u.AuthorizedKeys)
		}
		r.gapf(engine.CodeBudget,
			"more than %d authorized keys are declared: only the first %d, in (uid, name) order, were inventoried — our cap, not the host's",
			maxKeyRows, maxKeyRows)
	}

	if len(refused) > 0 {
		r.gapf(engine.CodePermission,
			"%d authorized_keys file(s) could not be read (permission denied): authorized_keys is null for the %d account(s) whose every lookup refused",
			len(refused), deniedAll)
		// The first 64 refused paths by path are named; the note carries the
		// total, so a thousand 0700 homes do not become a thousand rows.
		sort.Strings(refused)
		total := len(refused)
		if len(refused) > maxDeniedKeyPaths {
			refused = refused[:maxDeniedKeyPaths]
		}
		for _, p := range refused {
			r.sources = append(r.sources, source{Source: srcFile, Path: p, Outcome: outcomeDenied})
		}
		r.notef("%d key file(s) could not be read without root; the first %d by path are in sources[]",
			total, len(refused))
	}
	if unparsable > 0 {
		r.notef("%d authorized_keys line(s) could not be parsed (first at %s); sshd ignores such a line, and each account's other keys are published",
			unparsable, firstBad)
	}
}

// scanner walks a key line one word at a time, quote-aware: a word may carry
// spaces inside double quotes, and `\"` escapes a quote inside one — which is
// how `command="a b"` stays one word.
type scanner struct {
	s   string
	pos int
}

func (sc *scanner) word() (string, bool) {
	for sc.pos < len(sc.s) && (sc.s[sc.pos] == ' ' || sc.s[sc.pos] == '\t') {
		sc.pos++
	}
	if sc.pos >= len(sc.s) {
		return "", false
	}
	start := sc.pos
	for sc.pos < len(sc.s) {
		if sc.s[sc.pos] == '\\' && sc.pos+1 < len(sc.s) && sc.s[sc.pos+1] == '"' {
			sc.pos += 2
			continue
		}
		if sc.s[sc.pos] == '"' {
			sc.pos++
			for sc.pos < len(sc.s) {
				if sc.s[sc.pos] == '\\' && sc.pos+1 < len(sc.s) && sc.s[sc.pos+1] == '"' {
					sc.pos += 2
					continue
				}
				if sc.s[sc.pos] == '"' {
					sc.pos++
					break
				}
				sc.pos++
			}
			continue
		}
		if sc.s[sc.pos] == ' ' || sc.s[sc.pos] == '\t' {
			break
		}
		sc.pos++
	}
	return sc.s[start:sc.pos], true
}

// parseKeyLine reads one authorized_keys line. The options field is decided
// by evidence, not by a key-type vocabulary: the second word is the blob when
// it decodes, and when it does not, the first word is the options — which is
// what makes `restrict ssh-ed25519 AAAA…` (an option with no `=` in it) parse
// the way sshd reads it.
func parseKeyLine(line string) (keyRow, keyState) {
	trimmed := strings.TrimSpace(strings.TrimRight(line, "\r"))
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return keyRow{}, keyEmpty
	}

	sc := scanner{s: trimmed}
	w1, ok := sc.word()
	if !ok {
		return keyRow{}, keyEmpty
	}

	// The fast path: type, blob, and whatever follows is the comment.
	if !strings.ContainsAny(w1, "=,") {
		rest := sc
		w2, ok2 := rest.word()
		if ok2 && decodableBase64(w2) {
			comment := strings.TrimSpace(rest.s[rest.pos:])
			row := keyRow{Type: w1, Options: []keyOption{}}
			fp := fingerprint(w2)
			row.Fingerprint = &fp
			if comment != "" {
				bounded := bound(comment, maxCommentBytes)
				row.Comment = &bounded
			}
			return row, keyOK
		}
	}

	// The first word is the options field: either it says so itself (`=` or
	// `,`), or the type-blob reading of the line failed above.
	sc = scanner{s: trimmed}
	w1, _ = sc.word()
	w2, ok2 := sc.word()
	w3, ok3 := sc.word()
	if !ok2 || !ok3 || !decodableBase64(w3) {
		return keyRow{}, keyBad
	}
	comment := strings.TrimSpace(sc.s[sc.pos:])
	row := keyRow{Type: w2, Options: parseKeyOptions(w1)}
	fp := fingerprint(w3)
	row.Fingerprint = &fp
	if comment != "" {
		bounded := bound(comment, maxCommentBytes)
		row.Comment = &bounded
	}
	return row, keyOK
}

// parseKeyOptions splits an options field on commas outside double quotes —
// a quoted value may contain one (`command="a,b"`) — and keeps `\"` as `"`.
func parseKeyOptions(field string) []keyOption {
	var (
		out    []keyOption
		token  strings.Builder
		quoted bool
	)
	flush := func() {
		if token.Len() == 0 {
			return
		}
		out = append(out, keyOptionFrom(token.String()))
		token.Reset()
	}
	for i := 0; i < len(field); i++ {
		switch c := field[i]; {
		case c == '\\' && i+1 < len(field) && field[i+1] == '"':
			token.WriteByte('"')
			i++
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			flush()
		default:
			token.WriteByte(c)
		}
	}
	flush()
	return out
}

// keyOptionFrom splits one option token on its first '=': the name decides
// whether the value is a fact (`command`, `from`) or somebody's idea of a
// secret, and only the first kind is published (§6.20).
func keyOptionFrom(token string) keyOption {
	name, value, hasValue := strings.Cut(token, "=")
	name = strings.Trim(name, " \t")
	opt := keyOption{Name: name}
	if !hasValue {
		return opt
	}
	switch name {
	case "command", "from":
		v := bound(strings.Trim(value, " \t"), maxCommentBytes)
		opt.Value = &v
	}
	return opt
}

// decodableBase64 reports whether s is a blob this parser can fingerprint.
func decodableBase64(s string) bool {
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

// fingerprint returns the SHA-256 fingerprint ssh-keygen prints: over the
// decoded blob, base64 without padding, `SHA256:` prefix. The caller has
// already checked that the argument decodes.
func fingerprint(blobB64 string) string {
	raw, _ := base64.StdEncoding.DecodeString(blobB64)
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// bound publishes attacker-influenced text whole up to n bytes and marks the
// cut with a trailing "...", so a truncated comment reads as truncated rather
// than as the author's own words.
func bound(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// splitFileLines splits without swallowing a trailing empty line, so line
// numbers match the host's own file.
func splitFileLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
