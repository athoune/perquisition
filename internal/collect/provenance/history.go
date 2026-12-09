package provenance

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

const (
	maxHistoryFile    = 8 << 20
	maxHistoryRotated = 3
	maxHistoryEntries = 200
)

var (
	aptHistory     = "/var/log/apt/history.log"
	zypperHistory  = "/var/log/zypp/history"
	dnfHistoryDBs  = []string{"/var/lib/dnf/history.sqlite", "/var/lib/yum/history/history.sqlite"}
	dnfHistoryGlob = "/var/lib/yum/history"
)

// readHistory collects what the managers' own logs say about installs.
//
// This is not a duplicate of the package inventory: it is the only record of
// *how* a package arrived. `apt install nginx` and `apt install ./nginx.deb`
// leave the same dpkg database and the same file lists, and the difference is
// exactly the one this collector is asked about — a package installed from a
// file rather than from a repository. zypper goes further and records the
// repository id.
//
// Nothing here is exhaustive: logs rotate, and an absence proves nothing. That
// is why the result is published as evidence with its own file and line, not
// folded into an `origin` verdict.
func readHistory(ctx *engine.Context) ([]install, []problem) {
	var (
		out      []install
		problems []problem
	)

	apt, probs := readAptHistory(ctx)
	out = append(out, apt...)
	problems = append(problems, probs...)

	zypp, probs := readZypperHistory(ctx)
	out = append(out, zypp...)
	problems = append(problems, probs...)

	if len(out) > maxHistoryEntries {
		out = out[len(out)-maxHistoryEntries:]
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Manager != out[j].Manager {
			return out[i].Manager < out[j].Manager
		}
		a, b := "", ""
		if out[i].At != nil {
			a = *out[i].At
		}
		if out[j].At != nil {
			b = *out[j].At
		}
		if a != b {
			return a < b
		}
		ca, cb := "", ""
		if out[i].Command != nil {
			ca = *out[i].Command
		}
		if out[j].Command != nil {
			cb = *out[j].Command
		}
		return ca < cb
	})
	return out, problems
}

// readAptHistory parses /var/log/apt/history.log and its rotated siblings.
//
// Rotated files are read newest first and the older ones stop being read once
// the entry budget is full, so a host with years of history does not turn this
// into a decompression of everything.
func readAptHistory(ctx *engine.Context) ([]install, []problem) {
	var (
		out      []install
		problems []problem
	)
	names := []string{aptHistory}
	for i := 1; i <= maxHistoryRotated; i++ {
		names = append(names, fmt.Sprintf("%s.%d.gz", aptHistory, i))
	}

	for _, name := range names {
		if len(out) >= maxHistoryEntries {
			break
		}
		body, p := readMaybeGzip(ctx, name)
		if p != nil {
			problems = append(problems, *p)
			continue
		}
		if body == nil {
			continue
		}
		out = append(out, parseAptHistory(name, body)...)
	}
	return out, problems
}

// readMaybeGzip reads a plain or gzip-compressed log inside the audited root.
// The decompressed stream is bounded: a compressed log is an input we did not
// size, and an unbounded decompression is the §4 memory ceiling waiting to
// happen.
func readMaybeGzip(ctx *engine.Context, name string) ([]byte, *problem) {
	if strings.HasSuffix(name, ".gz") {
		f, err := ctx.Root.Open(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, &problem{engine.CodeIncomplete, fmt.Sprintf("%s: %s", name, errText(err))}
		}
		defer func() { _ = f.Close() }()
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, &problem{engine.CodeParseFailed, fmt.Sprintf("%s: not gzip: %s", name, errText(err))}
		}
		defer func() { _ = zr.Close() }()
		body, err := io.ReadAll(io.LimitReader(zr, maxHistoryFile))
		if err != nil {
			return nil, &problem{engine.CodeParseFailed, fmt.Sprintf("%s: %s", name, errText(err))}
		}
		return body, nil
	}

	body, truncated, err := ctx.Root.ReadFileLimited(name, maxHistoryFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, &problem{engine.CodeIncomplete, fmt.Sprintf("%s: %s", name, errText(err))}
	}
	if truncated {
		return nil, &problem{engine.CodeBudget,
			fmt.Sprintf("%s is larger than %d bytes; older events are not published", name, maxHistoryFile)}
	}
	return body, nil
}

// parseAptHistory reads the blank-line-separated blocks of apt's history log.
func parseAptHistory(file string, body []byte) []install {
	var out []install
	for _, block := range strings.Split(string(body), "\n\n") {
		fields := map[string]string{}
		last := ""
		for _, line := range strings.Split(block, "\n") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				if last != "" {
					fields[last] += "\n" + strings.TrimSpace(line)
				}
				continue
			}
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			last = strings.TrimSpace(key)
			fields[last] = strings.TrimSpace(value)
		}
		packages := fields["Install"]
		if packages == "" {
			continue
		}
		one := install{Manager: "apt", Packages: splitPackageList(packages)}
		one.At = optString(fields["Start-Date"])
		one.Command = optString(fields["Commandline"])
		out = append(out, one)
	}
	return out
}

// splitPackageList splits apt's `a:amd64 (1.0, automatic), b (2.0)` on the
// commas that separate packages, not on the ones inside the version tuple.
func splitPackageList(value string) []string {
	var (
		out   []string
		cur   strings.Builder
		depth int
	)
	for _, r := range value {
		switch r {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				if s := strings.TrimSpace(cur.String()); s != "" {
					out = append(out, s)
				}
				cur.Reset()
				continue
			}
		}
		cur.WriteRune(r)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// readZypperHistory parses zypper's pipe-separated history, the one log that
// records the repository a package came from:
//
//	2026-11-20 10:12:33|install|nginx|1.24.0-1.1|x86_64|repo-oss|abc123
func readZypperHistory(ctx *engine.Context) ([]install, []problem) {
	body, p := readMaybeGzip(ctx, zypperHistory)
	if p != nil {
		return nil, []problem{*p}
	}
	if body == nil {
		return nil, nil
	}
	var out []install
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) < 6 || fields[1] != "install" {
			continue
		}
		one := install{Manager: "zypper"}
		one.At = optString(fields[0])
		one.Packages = []string{fields[2] + " (" + fields[3] + ")"}
		one.Repo = optString(fields[5])
		out = append(out, one)
	}
	return out, nil
}

// dnfNote reports the one manager whose origin record exists and is not read.
//
// dnf keeps `(package, version) → repository` in /var/lib/dnf/history.sqlite,
// which is the strongest origin evidence on the rpm side. Reading it needs the
// sqlite engine under *both* build tags, because `-tags norpm` drops the whole
// closure; that is a dependency decision (DEPENDENCIES.md), not a collector
// one, so the gap is announced instead of hidden.
func dnfNote(ctx *engine.Context) *string {
	for _, name := range dnfHistoryDBs {
		if ctx.Root.Exists(name) {
			s := "the dnf transaction history (which repository each package came from) is not read; see SPECS.md §6.17"
			return &s
		}
	}
	if ctx.Root.IsDir(dnfHistoryGlob) {
		s := "the yum transaction history (which repository each package came from) is not read; see SPECS.md §6.17"
		return &s
	}
	return nil
}
