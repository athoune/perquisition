package provenance

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

const (
	maxRepoFile  = 1 << 20
	maxRepoFiles = 500
	maxRepos     = 2000
)

// Repository configuration, per manager. These are configuration reads: no
// exec, no network, no index parsing.
var (
	aptListFile = "/etc/apt/sources.list"
	aptListDir  = "/etc/apt/sources.list.d"
	repoDirs    = []struct{ manager, dir string }{
		{"dnf", "/etc/yum.repos.d"},
		{"zypper", "/etc/zypp/repos.d"},
	}
	apkRepoFile = "/etc/apk/repositories"
	pacmanConf  = "/etc/pacman.conf"
)

// readRepos collects the configured package sources.
//
// What this deliberately does not do: match an installed version against the
// index of each repository. That match is the only way to say "this exact
// version came from that repository" on the Debian family, but it costs reading
// tens of megabytes of apt lists that are usually lz4-compressed — a
// decompressor is a new dependency (DEPENDENCIES.md closes the list at two) and
// the filename→URL mapping is heuristic. The published facts (configured URLs,
// key paths, install history) are what the local phase needs to make that call
// where the tooling exists; guessing here would be the confident wrong answer
// §1.3 forbids.
func readRepos(ctx *engine.Context) ([]repo, []problem) {
	var (
		repos    []repo
		problems []problem
	)

	// apt: the one-line format, then the deb822 one that replaced it on
	// Debian 12 and Ubuntu 24.04.
	if body, p := readRepoFile(ctx, aptListFile); p != nil {
		problems = append(problems, *p)
	} else if body != nil {
		repos = append(repos, parseAptOneLine(aptListFile, body)...)
	}
	files, probs := listRepoFiles(ctx, aptListDir)
	problems = append(problems, probs...)
	for _, name := range files {
		body, p := readRepoFile(ctx, name)
		if p != nil {
			problems = append(problems, *p)
			continue
		}
		if body == nil {
			continue
		}
		switch path.Ext(name) {
		case ".sources":
			repos = append(repos, parseDeb822(name, body)...)
		case ".list":
			repos = append(repos, parseAptOneLine(name, body)...)
		}
	}

	// dnf/yum and zypper share the `.repo` format.
	for _, rd := range repoDirs {
		files, probs := listRepoFiles(ctx, rd.dir)
		problems = append(problems, probs...)
		for _, name := range files {
			body, p := readRepoFile(ctx, name)
			if p != nil {
				problems = append(problems, *p)
				continue
			}
			if body != nil {
				repos = append(repos, parseINIRepo(rd.manager, name, body)...)
			}
		}
	}

	// apk and pacman.
	if body, p := readRepoFile(ctx, apkRepoFile); p != nil {
		problems = append(problems, *p)
	} else if body != nil {
		repos = append(repos, parseApkRepositories(apkRepoFile, body)...)
	}
	if body, p := readRepoFile(ctx, pacmanConf); p != nil {
		problems = append(problems, *p)
	} else if body != nil {
		var extra []problem
		repos = append(repos, parsePacmanConf(ctx, pacmanConf, body, &extra)...)
		problems = append(problems, extra...)
	}

	if len(repos) > maxRepos {
		repos = repos[:maxRepos]
		problems = append(problems, problem{engine.CodeBudget,
			fmt.Sprintf("more than %d configured repositories; the list is truncated", maxRepos)})
	}
	sort.SliceStable(repos, func(i, j int) bool {
		if repos[i].Manager != repos[j].Manager {
			return repos[i].Manager < repos[j].Manager
		}
		if repos[i].File != repos[j].File {
			return repos[i].File < repos[j].File
		}
		return repos[i].Line < repos[j].Line
	})
	return repos, problems
}

// readRepoFile reads one small configuration file. A file that does not exist
// is not a problem: it is "this manager is not configured here".
func readRepoFile(ctx *engine.Context, name string) ([]byte, *problem) {
	body, truncated, err := ctx.Root.ReadFileLimited(name, maxRepoFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, &problem{engine.CodeIncomplete, fmt.Sprintf("%s: %s", name, errText(err))}
	}
	if truncated {
		return nil, &problem{engine.CodeBudget,
			fmt.Sprintf("%s is larger than %d bytes; its repository list is partial", name, maxRepoFile)}
	}
	return body, nil
}

// listRepoFiles lists a configuration directory. It does not descend: a
// sources.list.d is flat, and a recursive read of /etc would be a walk for no
// answer (§1.4).
func listRepoFiles(ctx *engine.Context, dir string) ([]string, []problem) {
	var problems []problem
	entries, err := ctx.Root.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			problems = append(problems, problem{engine.CodeIncomplete,
				fmt.Sprintf("%s: %s", dir, errText(err))})
		}
		return nil, problems
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), "~") {
			continue
		}
		if len(out) >= maxRepoFiles {
			problems = append(problems, problem{engine.CodeBudget,
				fmt.Sprintf("%s: more than %d files; the list is truncated", dir, maxRepoFiles)})
			break
		}
		out = append(out, path.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out, problems
}

// parseAptOneLine parses a deb822-less sources line:
//
//	deb [arch=amd64 signed-by=/etc/apt/keyrings/x.gpg] https://host/x bookworm main
//
// Only binary sources are published: a deb-src line feeds no installed package.
func parseAptOneLine(file string, body []byte) []repo {
	var out []repo
	for i, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "deb" {
			continue
		}
		fields = fields[1:]
		r := repo{Manager: "apt", File: file, Line: i + 1}
		if strings.HasPrefix(fields[0], "[") {
			end := 0
			for end < len(fields) && !strings.HasSuffix(fields[end], "]") {
				end++
			}
			if end < len(fields) {
				opts := strings.Join(fields[:end+1], " ")
				opts = strings.TrimSuffix(strings.TrimPrefix(opts, "["), "]")
				applyAptOptions(&r, opts)
				fields = fields[end+1:]
			}
		}
		if len(fields) < 2 {
			continue
		}
		url, suite := fields[0], fields[1]
		r.URL, r.Suite = &url, &suite
		if len(fields) > 2 {
			r.Components = append(r.Components, fields[2:]...)
		}
		enabled := true
		r.Enabled = &enabled
		out = append(out, r)
	}
	return out
}

// parseDeb822 parses the stanza format (`URI:`, `Suites:`, `Components:`).
func parseDeb822(file string, body []byte) []repo {
	var out []repo
	for _, stanza := range splitStanzas(string(body)) {
		fields := parseDeb822Stanza(stanza)
		types := strings.Fields(fields["types"])
		binary := false
		for _, t := range types {
			if t == "deb" {
				binary = true
			}
		}
		if !binary {
			continue
		}
		r := repo{Manager: "apt", File: file, Line: stanzaLine(body, stanza)}
		r.SignedBy = splitList(fields["signed-by"])
		enabled := true
		if v, ok := fields["enabled"]; ok {
			enabled = !strings.EqualFold(strings.TrimSpace(v), "no") &&
				!strings.EqualFold(strings.TrimSpace(v), "false")
		}
		r.Enabled = &enabled
		components := splitList(fields["components"])
		for _, uri := range splitList(fields["uris"]) {
			for _, suite := range splitList(fields["suites"]) {
				one := r
				u, s := uri, suite
				one.URL, one.Suite = &u, &s
				one.Components = components
				out = append(out, one)
			}
		}
	}
	return out
}

// parseINIRepo parses a `.repo` file, the format dnf, yum and zypper share.
func parseINIRepo(manager, file string, body []byte) []repo {
	var (
		out     []repo
		cur     *repo
		section string
	)
	flush := func() {
		if cur != nil {
			out = append(out, *cur)
		}
		cur = nil
	}
	for i, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			section = strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			enabled := true
			// A copy per section: one pointer reused across sections would
			// rename every earlier repository to the last one.
			id := section
			cur = &repo{Manager: manager, File: file, Line: i + 1, ID: &id, Enabled: &enabled}
			continue
		}
		if cur == nil {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "baseurl", "metalink", "mirrorlist":
			// The first URL identifies the source. A metalink is a redirector
			// and is published as the URL it is, not resolved (§1.2).
			if cur.URL == nil {
				if v := firstField(value); v != "" {
					cur.URL = &v
				}
			}
		case "enabled":
			v := isYes(value)
			cur.Enabled = &v
		case "gpgcheck", "repo_gpgcheck":
			v := isYes(value)
			cur.GPGCheck = &v
		}
	}
	flush()
	return out
}

// parseApkRepositories parses /etc/apk/repositories: one URL per line, with an
// optional @tag pinning prefix. Commented lines are disabled sources and are
// not published — an operator's `#` is not a fact about a repository.
func parseApkRepositories(file string, body []byte) []repo {
	var out []repo
	for i, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		url := fields[len(fields)-1]
		enabled := true
		out = append(out, repo{Manager: "apk", File: file, Line: i + 1, URL: &url, Enabled: &enabled})
	}
	return out
}

// parsePacmanConf parses /etc/pacman.conf. A section is a repository, `Server`
// lines name mirrors, and `Include` pulls in a mirrorlist, which is followed
// one level because that is how every Arch host is configured.
func parsePacmanConf(ctx *engine.Context, file string, body []byte, problems *[]problem) []repo {
	var (
		out     []repo
		section string
	)
	for i, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if section == "" || section == "options" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "server":
			u := strings.TrimSpace(value)
			s := section
			enabled := true
			out = append(out, repo{Manager: "pacman", File: file, Line: i + 1, ID: &s, URL: &u, Enabled: &enabled})
		case "include":
			name := strings.TrimSpace(value)
			if !strings.HasPrefix(name, "/") {
				continue
			}
			included, p := readRepoFile(ctx, name)
			if p != nil {
				*problems = append(*problems, *p)
				continue
			}
			for j, mraw := range strings.Split(string(included), "\n") {
				mline := strings.TrimSpace(mraw)
				if !strings.HasPrefix(mline, "Server") {
					continue
				}
				_, mvalue, ok := strings.Cut(mline, "=")
				if !ok {
					continue
				}
				u := strings.TrimSpace(mvalue)
				s := section
				enabled := true
				out = append(out, repo{Manager: "pacman", File: name, Line: j + 1, ID: &s, URL: &u, Enabled: &enabled})
			}
		}
	}
	return out
}

// applyAptOptions reads the bracketed options of a one-line source.
//
// `trusted=yes` is published as `gpg_check: false` — the repository is
// configured without signature verification, which belongs on the same line as
// the URL rather than in an operator's head.
func applyAptOptions(r *repo, opts string) {
	for _, field := range strings.Fields(opts) {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "signed-by":
			r.SignedBy = append(r.SignedBy, strings.Split(value, ",")...)
		case "trusted":
			if isYes(value) {
				v := false
				r.GPGCheck = &v
			}
		}
	}
}

// splitStanzas splits deb822 text into stanzas, blank line separated.
func splitStanzas(body string) []string {
	var (
		out []string
		cur []string
	)
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				out = append(out, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, "\n"))
	}
	return out
}

// parseDeb822Stanza turns one stanza into a key/value map keyed by the
// lower-cased field name, keeping the folding rule: a line starting with a
// space continues the previous value.
func parseDeb822Stanza(stanza string) map[string]string {
	fields := map[string]string{}
	last := ""
	for _, line := range strings.Split(stanza, "\n") {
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
		last = strings.ToLower(strings.TrimSpace(key))
		fields[last] = strings.TrimSpace(value)
	}
	return fields
}

// stanzaLine reports the line the stanza starts on, so the location points at
// the declaration rather than at the file.
func stanzaLine(body []byte, stanza string) int {
	first := strings.SplitN(stanza, "\n", 2)[0]
	for i, line := range strings.Split(string(body), "\n") {
		if line == first {
			return i + 1
		}
	}
	return 1
}

// splitList splits a deb822 list value on whitespace and commas.
func splitList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == ','
	})
}

// firstField keeps the first whitespace-separated token of a value.
func firstField(value string) string {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// isYes reads the several spellings the managers accept for a boolean.
func isYes(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
