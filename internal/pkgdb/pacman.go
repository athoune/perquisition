package pkgdb

// ParsePacmanDesc collects the `%SECTION%` blocks of a pacman desc file.
// Values are joined with a newline when a section has several lines (DEPENDS
// does); an empty line ends a section, which is what keeps NAME from
// swallowing the header that follows it.
func ParsePacmanDesc(body []byte) map[string]string {
	sections := map[string]string{}
	key := ""
	for _, line := range splitLines(body) {
		if line == "" {
			key = ""
			continue
		}
		if len(line) > 2 && line[0] == '%' && line[len(line)-1] == '%' {
			key = line[1 : len(line)-1]
			if _, seen := sections[key]; !seen {
				sections[key] = ""
			}
			continue
		}
		if key == "" {
			continue
		}
		if sections[key] == "" {
			sections[key] = line
		} else {
			sections[key] += "\n" + line
		}
	}
	return sections
}

// PacmanRecord normalizes one desc file. A desc must carry both NAME and
// VERSION — pacman always writes both, so a missing one means the file is
// damaged, and the directory tally is what makes that visible to the
// collector. Only NAME, VERSION and ARCH are part of the normalized record;
// the rest (DEPENDS, PROVIDES, …) belongs to the local phase.
//
// A package in local/ is installed by definition — pacman has no other state —
// so the status is the constant "installed" rather than an inference from a
// field that does not exist.
func PacmanRecord(sections map[string]string, db string) (Record, bool) {
	name, version := sections["NAME"], sections["VERSION"]
	if name == "" || version == "" {
		return Record{}, false
	}
	return Record{
		Manager:       "pacman",
		Name:          name,
		Version:       str(version),
		Arch:          str(sections["ARCH"]),
		Source:        str(name),
		SourceVersion: str(version),
		Status:        "installed",
		DB:            db,
	}, true
}
