package pkgdb

import "strings"

// ParseDPKG turns the control stanzas of a dpkg status file into records.
//
// The rules are the ones the format actually has: a field starts at column 0,
// a continuation line starts with a space, an empty line ends the stanza, and
// the first value of a repeated key wins (dpkg does not repeat keys; a file
// that does is not something to guess about).
func ParseDPKG(body []byte, db string) []Record {
	var (
		recs []Record
		cur  map[string]string
		last string
	)
	flush := func() {
		if cur == nil {
			return
		}
		// Only a nameless stanza is dropped: a record without a `Package:`
		// field cannot be attributed to anything. A *versionless* stanza is
		// kept — dpkg really writes those (`install ok not-installed`, a
		// package never unpacked, typically of a foreign architecture) and
		// it records no `Version:` for them. Throwing those away is what
		// made the tally disagree with a database that was perfectly sound:
		// the mismatch is supposed to mean "our parser lost something", not
		// "our policy refused something dpkg did on purpose".
		if name := cur["Package"]; name != "" {
			recs = append(recs, dpkgRecord(cur, name, db))
		}
		cur, last = nil, ""
	}

	for _, line := range splitLines(body) {
		switch {
		case line == "":
			flush()
		case line[0] == ' ' || line[0] == '\t':
			// RFC822-style folding: the value continues on the next line.
			if cur != nil && last != "" {
				cur[last] += "\n" + line
			}
		default:
			i := strings.IndexByte(line, ':')
			if i <= 0 {
				// Not a field at all. Leaving it alone keeps the stanza, which
				// the tally will then disagree with — visible, not silent.
				continue
			}
			if cur == nil {
				cur = map[string]string{}
			}
			key := line[:i]
			if _, seen := cur[key]; seen {
				continue
			}
			cur[key] = strings.TrimSpace(line[i+1:])
			last = key
		}
	}
	flush()
	return recs
}

// dpkgRecord normalizes one stanza.
//
// dpkg writes `Source:` only when the source package differs from the binary
// one, and `Source: name (version)` only when the source version differs too.
// Absent means "same as the binary", which is also what the spec's example
// record shows — so the fallback is the fact, not a guess. When dpkg recorded
// no version at all, both `version` and `source_version` fall to null: a
// fallback of a missing value is still a missing value, and an empty string
// that reads like a version would be the worse lie (§1.3).
func dpkgRecord(stanza map[string]string, name, db string) Record {
	version := stanza["Version"]
	source, sourceVersion := splitSourceField(stanza["Source"], name, version)
	return Record{
		Manager:       "dpkg",
		Name:          name,
		Version:       str(version),
		Arch:          str(stanza["Architecture"]),
		Source:        str(source),
		SourceVersion: str(sourceVersion),
		Status:        stanza["Status"],
		DB:            db,
	}
}

// splitSourceField parses dpkg's `Source:` value, which is either `name` or
// `name (version)`. When the field is absent the binary package is its own
// source at its own version.
func splitSourceField(value, fallbackName, fallbackVersion string) (string, string) {
	if value == "" {
		return fallbackName, fallbackVersion
	}
	if i := strings.Index(value, " ("); i > 0 && strings.HasSuffix(value, ")") {
		return value[:i], value[i+2 : len(value)-1]
	}
	return value, fallbackVersion
}
