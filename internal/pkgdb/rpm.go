//go:build !norpm

package pkgdb

import (
	"strings"

	rpmdb "github.com/anchore/go-rpmdb/pkg"
)

// RPMRecords normalizes the rpm entries of a database go-rpmdb has opened.
//
// rpm is the only manager with a real epoch and release: they are separate
// fields here rather than folded into the version, because that is how a PURL
// qualifier is built (§12) and folding them would lose the boundary.
func RPMRecords(infos []*rpmdb.PackageInfo, db string) []Record {
	recs := make([]Record, 0, len(infos))
	for _, info := range infos {
		source, sourceVersion := SplitSourceRPM(info.SourceRpm)
		recs = append(recs, Record{
			Manager:       "rpm",
			Name:          info.Name,
			Version:       str(info.Version),
			Arch:          str(info.Arch),
			Source:        str(source),
			SourceVersion: str(sourceVersion),
			Status:        "installed",
			Epoch:         info.Epoch,
			Release:       str(info.Release),
			DB:            db,
		})
	}
	return recs
}

// SplitSourceRPM turns "openssl-3.0.11-1.el9.src.rpm" into
// ("openssl", "3.0.11"). rpm's source package is name-version-release like
// the binary one, so the release comes off first; a package with no source rpm
// recorded has no source to report, and "" becomes null rather than a name
// that was never there.
func SplitSourceRPM(sourceRPM string) (name, version string) {
	s := strings.TrimSuffix(sourceRPM, ".src.rpm")
	if s == sourceRPM || s == "" {
		return "", ""
	}
	// Drop the release, then the version: neither may contain a '-', so
	// scanning from the right is unambiguous.
	i := strings.LastIndexByte(s, '-')
	if i <= 0 {
		return "", ""
	}
	s = s[:i]
	i = strings.LastIndexByte(s, '-')
	if i <= 0 {
		return "", ""
	}
	return s[:i], s[i+1:]
}
