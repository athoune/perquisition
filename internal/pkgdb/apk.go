package pkgdb

import "strings"

// ParseAPK splits /lib/apk/db/installed into records.
//
// The separator does not have to be assumed: a blank line ends a record, and
// so does a second `P:` key, because a package has exactly one name. Whichever
// convention the installed db follows, the result is the same set of records —
// and the tally counts `P:` lines, so the two can still disagree if a record
// is dropped.
func ParseAPK(body []byte, db string) []Record {
	var (
		recs []Record
		cur  map[string]string
	)
	flush := func() {
		if cur == nil {
			return
		}
		// Same rule as dpkg: a name without a version is a damaged record,
		// and the `P:` tally is what makes the damage visible.
		if p, ok := cur["P"]; ok && p != "" && cur["V"] != "" {
			recs = append(recs, apkRecord(cur, p, db))
		}
		cur = nil
	}

	for _, line := range splitLines(body) {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") && cur != nil {
			flush()
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		if cur == nil {
			cur = map[string]string{}
		}
		key := line[:i]
		if _, seen := cur[key]; seen {
			continue
		}
		cur[key] = line[i+1:]
	}
	flush()
	return recs
}

// apkRecord normalizes one record.
//
// `o:` (or `origin:`) is the source package Alpine built this one from. When
// it is absent the package is its own source, which is how abuild names the
// origin by default. Alpine has no separate source-version field: the source
// version is the package version, so that is what is reported.
func apkRecord(fields map[string]string, name, db string) Record {
	origin := fields["o"]
	if origin == "" {
		origin = fields["origin"]
	}
	if origin == "" {
		origin = name
	}
	version := fields["V"]
	return Record{
		Manager:       "apk",
		Name:          name,
		Version:       str(version),
		Arch:          str(fields["A"]),
		Source:        str(origin),
		SourceVersion: str(version),
		Status:        "present",
		DB:            db,
	}
}
