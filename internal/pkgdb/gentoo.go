package pkgdb

// ParseGentooPF normalizes one portage package directory from its PF file.
//
// PF is the package-version string the directory is named after, and the only
// file with everything the record needs. Portage records no per-package
// architecture in the vardb, so arch is null rather than the host's — guessing
// it would be a wrong positive on a cross-compiling or multilib system.
//
// dir is the package directory, which is where the record's `db` points: the
// directory is the unit portage itself treats as one installed package.
func ParseGentooPF(pf, dir string) (Record, bool) {
	name, version, ok := SplitPF(pf)
	if !ok {
		return Record{}, false
	}
	return Record{
		Manager:       "gentoo",
		Name:          name,
		Version:       str(version),
		Source:        str(name),
		SourceVersion: str(version),
		Status:        "installed",
		DB:            dir,
	}, true
}

// SplitPF splits a portage PF ("libpng-1.6.37-r1") into name and version.
//
// The version starts at the last '-' followed by a digit: revisions (-r1),
// suffixes (_p1) and slots all live inside the version, and a package name may
// end in digits, so scanning from the right for the first digit-bearing
// separator is the rule portage itself uses. A separator at position 0 would
// leave an empty name, and an empty name is not a package.
func SplitPF(pf string) (name, version string, ok bool) {
	for i := len(pf) - 2; i > 0; i-- {
		if pf[i] == '-' && pf[i+1] >= '0' && pf[i+1] <= '9' {
			return pf[:i], pf[i+1:], true
		}
	}
	return "", "", false
}
