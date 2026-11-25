// Package sudo reports which subjects can become root without a password.
//
// SPECS.md §6.11: as root the probe parses /etc/sudoers, its include
// directives and /etc/sudoers.d, and extracts the subjects carrying
// `NOPASSWD: ALL` plus `Defaults !authenticate`. Those files are 0440, so
// without root the collector falls back to `sudo -n -l`, which lists only the
// invoking user's rules — a strictly partial answer, never `ok`. Absence of
// evidence is not evidence of absence: every degradation carries a
// machine-readable reason (SPECS.md §1.3).
package sudo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
)

// Budgets (SPECS.md §1.4). sudoers files are small by design; 1 MiB per file
// and 128 paths are already absurd for a valid configuration.
const (
	maxFileBytes    = 1 << 20
	maxFiles        = 128
	maxIncludeDepth = 8
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "sudo",
		Summary:     "Passwordless sudo rights parsed from sudoers",
		RuntimeOnly: false,
		Privileged:  true,
		Priority:    50,
	}
}

// hit is one subject carrying one passwordless grant, anchored where it was
// read (SPECS.md §6.11: {subject, tag, command, file:line}).
type hit struct {
	Subject string `json:"subject"`
	// Tag is "NOPASSWD" for a rule grant, "Defaults" for an !authenticate
	// Defaults entry.
	Tag string `json:"tag"`
	// Command is "ALL" for rule hits — the effective grant, even when it came
	// through an alias — or the matched defaults keyword.
	Command string `json:"command"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

// grant is a NOPASSWD rule pinned to a specific command. Same anchoring as
// hit, minus the tag: the tag is always NOPASSWD by definition.
type grant struct {
	Subject string `json:"subject"`
	Command string `json:"command"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

type data struct {
	// Source is where the answer came from: the sudoers files (complete) or
	// `sudo -n -l` (invoking user only).
	Source string `json:"source"`
	// Files lists every sudoers file parsed, in read order.
	Files []string `json:"files"`
	Hits  []hit    `json:"hits"`
	// Grants lists the NOPASSWD rules that name a specific command instead of
	// ALL. They are not `hits` — the spec's fact is a full grant — but they
	// are not nothing either: `NOPASSWD: /bin/bash` is a root shell without a
	// password. Publishing them keeps an `ok` answer honest without turning
	// every host with one `NOPASSWD: /usr/sbin/something` rule into `partial`;
	// judging root-equivalence stays a local task (SPECS.md §6.11).
	Grants []grant `json:"nopasswd_commands"`
	// UnresolvedAliases lists the aliases behind NOPASSWD rules whose
	// effective grant the probe cannot certify: expansion failed (definition
	// unreadable or cyclic), or expansion succeeded but the commands are not
	// "ALL" and root-equivalence (/bin/su) is a local judgment
	// (SPECS.md §13, finding 6).
	UnresolvedAliases []string `json:"unresolved_aliases"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	g := gather(ctx)
	p := newParser(ctx.Config.Sudo.DefaultsKeywords)

	if len(g.files) == 0 {
		if len(g.readFail) > 0 {
			// The paths exist but this process may not read them: the 0440
			// case of the §7 matrix. Only a live host can fall back.
			return withGatherNotes(c.fallback(ctx), g)
		}
		if len(g.truncated) > 0 || g.budget != "" {
			// Present, but refused before a single line was parsed.
			out := data{Source: "sudoers", Files: []string{},
				Hits: []hit{}, Grants: []grant{}, UnresolvedAliases: []string{}}
			return withGatherNotes(finish(g.report(), p, out), g)
		}
		return engine.Skippedf(engine.CodeNotFound,
			"no sudoers file found (checked %s)", strings.Join(ctx.Config.Sudo.Paths, ", "))
	}

	for _, f := range g.files {
		p.addFile(f.path, f.text)
	}
	p.parse()

	out := data{
		Source:            "sudoers",
		Files:             fileNames(g.files),
		Hits:              p.sortedHits(),
		Grants:            p.sortedGrants(),
		UnresolvedAliases: p.sortedSet(p.unresolved),
	}
	return withGatherNotes(finish(g.report(), p, out), g)
}

// gather reads the configured sudoers paths, follows #include/@include and
// @includedir directives, and records what could not be read. Directories are
// enumerated with sudo's own rule: names containing "." or ending in "~" are
// ignored, because a backup file is not sudoers policy.
func gather(ctx *engine.Context) gatherResult {
	var g gatherResult
	queue := make([]pend, 0, len(ctx.Config.Sudo.Paths))
	for _, name := range ctx.Config.Sudo.Paths {
		queue = append(queue, pend{path: name})
	}
	visited := make(map[string]bool)
	attempts := 0

	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		if visited[it.path] {
			continue
		}
		visited[it.path] = true
		if attempts >= maxFiles {
			g.budget = fmt.Sprintf("file budget of %d sudoers paths exhausted", maxFiles)
			break
		}
		attempts++

		info, err := ctx.Root.Stat(it.path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			// Permission denied or a symlink loop: record it as present but
			// unreadable so the fallback decides instead of a false "sudo is
			// not installed".
			g.readFail = append(g.readFail, it.path)
			continue
		}

		if info.IsDir() {
			entries, err := ctx.Root.ReadDir(it.path)
			if err != nil {
				g.readFail = append(g.readFail, it.path)
				continue
			}
			for _, e := range entries {
				name := e.Name()
				if strings.Contains(name, ".") || strings.HasSuffix(name, "~") {
					continue // sudo ignores these in an includedir
				}
				if it.depth+1 > maxIncludeDepth {
					g.budget = fmt.Sprintf("include depth budget of %d exhausted", maxIncludeDepth)
					continue
				}
				child := path.Join(it.path, name)
				st, err := ctx.Root.Stat(child)
				if err != nil || st.IsDir() {
					continue
				}
				queue = append(queue, pend{path: child, depth: it.depth + 1})
			}
			continue
		}

		text, truncated, err := ctx.Root.ReadFileLimited(it.path, maxFileBytes)
		if err != nil {
			g.readFail = append(g.readFail, it.path)
			continue
		}
		if truncated {
			// A truncated sudoers is not parsed: half a policy file could
			// invent grants the host never granted.
			g.truncated = append(g.truncated, it.path)
			continue
		}
		g.files = append(g.files, gatheredFile{path: it.path, text: string(text)})

		for _, line := range strings.Split(string(text), "\n") {
			_, arg, ok := includeDirective(strings.TrimSpace(line))
			if !ok || arg == "" {
				continue
			}
			target := arg
			if !path.IsAbs(target) {
				// Relative includes resolve against the including file's
				// directory, as sudo does.
				target = path.Join(path.Dir(it.path), target)
			}
			if it.depth+1 > maxIncludeDepth {
				g.budget = fmt.Sprintf("include depth budget of %d exhausted", maxIncludeDepth)
				continue
			}
			queue = append(queue, pend{path: target, depth: it.depth + 1})
		}
	}
	return g
}

// fallback is the non-root path of §6.11: `sudo -n -l` lists privileges
// without prompting (-n never asks for a password). A refusal means the
// invoking user is not in sudoers or a password would be required — either
// way the answer needs root.
func (c *collector) fallback(ctx *engine.Context) *engine.Result {
	if ctx.Offline {
		return engine.Skipped(engine.CodePermission, requiresRoot).
			WithNote("offline mode: sudo -n -l is not attempted against a mounted tree")
	}

	res, err := execSudoList(ctx)
	if err != nil {
		switch {
		case errors.Is(err, execx.ErrNotFound):
			return engine.Skipped(engine.CodePermission, requiresRoot).
				WithNote("sudo is not installed; no passwordless fallback available")
		case errors.Is(err, context.DeadlineExceeded):
			return engine.Failed(engine.CodeTimeout, "sudo -n -l hit its deadline", err)
		default:
			return engine.Failedf(engine.CodeExecFailed, err, "sudo -n -l failed")
		}
	}
	if res.ExitCode != 0 {
		out := engine.Skipped(engine.CodePermission, requiresRoot)
		if msg := firstLine(string(res.Stderr)); msg != "" {
			out = out.WithNote("sudo -n -l: " + msg)
		}
		return out
	}

	p := newParser(ctx.Config.Sudo.DefaultsKeywords)
	sawCommands := p.parseSudoList(res.Stdout)
	out := data{
		Source:            "sudo -n -l",
		Files:             []string{},
		Hits:              p.sortedHits(),
		Grants:            p.sortedGrants(),
		UnresolvedAliases: p.sortedSet(p.unresolved),
	}
	if !sawCommands {
		return finish(report{{engine.CodeParseFailed,
			"sudo -n -l output contained no command list"}}, p, out)
	}
	// Complete for the invoking user, blind for every other account: partial
	// by construction, never ok (SPECS.md §6.11, §7).
	return finish(report{{engine.CodeIncomplete,
		"sudo -n -l reports only the invoking user's rules; run as root for the full sudoers"}}, p, out)
}

const requiresRoot = "requires root to read /etc/sudoers"

// execSudoList runs `sudo -n -l` with argv only, an explicit PATH and a
// deadline (exec policy, SPECS.md §1.1). AllowExit 1: "a password is
// required" and "not allowed to run sudo" are answers, not exec failures —
// the caller reads ExitCode and turns them into the §7 skip.
//
// It is a package variable so unit tests can drive the refusal and success
// paths without executing the host's sudo (SPECS.md §11).
var execSudoList = func(ctx *engine.Context) (*execx.Result, error) {
	return ctx.Exec.RunOpts(ctx, "sudo", []string{"-n", "-l"},
		execx.Opts{AllowExit: []int{1}})
}

// degrade is one reason the result is not ok. The first reason carries the
// status code; every reason is attached as a note as well.
type degrade struct {
	code engine.Code
	msg  string
}

type report []degrade

// finish assembles the status: ok only when nothing degraded, otherwise
// partial with the first reason as code and every detail as a note.
func finish(base report, p *parser, out data) *engine.Result {
	rs := append(base, p.report()...)
	if len(rs) == 0 {
		return engine.OK(out)
	}
	res := engine.Partial(rs[0].code, rs[0].msg, out)
	for _, r := range rs[1:] {
		res = res.WithNote(r.msg)
	}
	if p.unparsed > 0 {
		res = res.WithNote("first unparsed line: " + p.unparsedAt)
	}
	if len(p.failed) > 0 {
		res = res.WithNote("alias reference(s) not expanded: " +
			strings.Join(p.sortedSet(p.failed), ", "))
	}
	return res
}

// gatherResult is the outcome of reading the sudoers tree.
type gatherResult struct {
	files     []gatheredFile
	readFail  []string
	truncated []string
	budget    string
}

type gatheredFile struct{ path, text string }

type pend struct {
	path  string
	depth int
}

// report maps the gather-level degrades onto the status contract.
func (g gatherResult) report() report {
	var rs report
	if len(g.readFail) > 0 {
		rs = append(rs, degrade{engine.CodePermission,
			fmt.Sprintf("%d sudoers path(s) could not be read without root", len(g.readFail))})
	}
	if g.budget != "" {
		rs = append(rs, degrade{engine.CodeBudget, g.budget})
	}
	if len(g.truncated) > 0 {
		rs = append(rs, degrade{engine.CodeBudget,
			fmt.Sprintf("%d sudoers file(s) exceed the read cap and were skipped", len(g.truncated))})
	}
	return rs
}

// withGatherNotes names the paths behind the aggregate degrades.
func withGatherNotes(res *engine.Result, g gatherResult) *engine.Result {
	for _, name := range g.readFail {
		res = res.WithNotePath("could not be read without root", name)
	}
	for _, name := range g.truncated {
		res = res.WithNotePath("exceeds read cap; not parsed", name)
	}
	return res
}

func fileNames(files []gatheredFile) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.path)
	}
	return out
}

// firstLine keeps a command's first stderr line, bounded — stderr is
// attacker-influenced data on an audited host (SPECS.md §1.4).
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
