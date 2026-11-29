package svc

import (
	"path"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// Cron scans the crontab ladder of SPECS.md §6.19: the `@reboot` lines of
// /etc/crontab, of /etc/cron.d and of the user crontabs under the spool. Only
// @reboot is read — it is the schedule §6.19 asks for, and the others are
// schedules this probe cannot evaluate from files alone.
//
// The user field follows the file's own layout: system files carry it in the
// line, user crontabs carry it in their file name (the file is the account).
// A system file whose line has no user field contradicts that layout, and is
// reported unparsable rather than reinterpreted (§6.19: a declaration we
// cannot certify is a declaration reported as such).
func Cron(ctx *engine.Context) Scan {
	l := newLadder(ctx, KindCron)
	if l.disabled {
		return l.finish()
	}
	cfg := ctx.Config.Supervisors.Cron
	in := newInstance(KindCron, defaultInstance)
	present := false
	consulted := map[string]bool{}

	for i, file := range cfg.Paths {
		if !l.canRead() {
			l.cutNote()
			remaining := make([]string, 0, len(cfg.Paths)-i)
			for _, p := range cfg.Paths[i:] {
				if !consulted[p] {
					remaining = append(remaining, p)
				}
			}
			l.skipNotAttempted(remaining)
			break
		}
		if consulted[file] {
			continue
		}
		consulted[file] = true
		data, outcome, _ := l.consult(file)
		if outcome == OutcomeAbsent {
			continue
		}
		present = true
		in.addPath(file, outcome)
		if outcome != OutcomeRead {
			continue
		}
		progs, ok := parseCron(data, file, true)
		if !ok {
			in.worsen(OutcomeUnparsable)
		}
		in.add(progs)
	}

	var files []string
	for _, dir := range cfg.Dirs {
		outcome, degraded := l.walkFiles(dir, l.b.MaxWalkDepth, isCronFile, isAtSpool, &files)
		if outcome == OutcomeAbsent {
			continue
		}
		present = true
		in.addPath(dir, outcome)
		if degraded {
			// A directory below the spool refused us: the crontab list is
			// incomplete and the row must say so (§6.19's status rule).
			in.worsen(OutcomeDenied)
		}
	}

	for i, file := range files {
		if consulted[file] {
			continue
		}
		if !l.canRead() {
			l.cutNote()
			remaining := make([]string, 0, len(files)-i)
			for _, p := range files[i:] {
				if !consulted[p] {
					remaining = append(remaining, p)
				}
			}
			l.skipNotAttempted(remaining)
			break
		}
		consulted[file] = true
		data, outcome, _ := l.consult(file)
		if outcome == OutcomeAbsent {
			continue
		}
		present = true
		in.addPath(file, outcome)
		if outcome != OutcomeRead {
			continue
		}
		progs, ok := parseCron(data, file, !isUserCrontab(file))
		if !ok {
			in.worsen(OutcomeUnparsable)
		}
		in.add(progs)
	}

	if !present {
		return l.finish() // no cron on this root: sources[] names every absence
	}
	l.scan.Instances = append(l.scan.Instances, in.row(l))
	return l.finish()
}

// isCronFile matches every non-hidden file: a crontab carries no extension, in
// /etc/cron.d as in the spool.
func isCronFile(string) bool { return true }

// isAtSpool prunes at's own spools. /var/spool/cron holds crontabs/ (and, on
// older layouts, tabs/) beside atjobs/ and atspool/ whenever `at` is installed —
// the walk depth reaches them on every Debian host, and a job file parsed as a
// crontab is a declaration that does not exist. They are not consulted at all,
// so they are not published as consulted sources either.
func isAtSpool(name string) bool {
	switch name {
	case "atjobs", "atspool":
		return true
	}
	return false
}

// isUserCrontab reports whether a path is an account's own crontab, where the
// line has no user field because the file *is* the user. The two spellings
// Debian/Gentoo (crontabs/) and the older tabs/ layout are the ones in the
// wild; anything else in a configured directory is a system file.
func isUserCrontab(file string) bool {
	switch path.Base(path.Dir(file)) {
	case "crontabs", "tabs":
		return true
	}
	return false
}

// parseCron returns the @reboot declarations of one crontab, with the account
// each line runs as: the explicit user field of a system file, or the owner
// named by a user crontab's own file name.
//
// ok is false when a line we saw could not be described — a missing user
// field where the layout promises one, an empty command, or a ${ENV} that
// reaches argv0 (§6.19: reported as unparsable rather than expanded).
func parseCron(data []byte, file string, system bool) (progs []Program, ok bool) {
	ok = true
	user := path.Base(file)
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if fields[0] != "@reboot" {
			continue // any other schedule is not this ladder's question
		}
		rest := fields[1:]
		if system {
			if len(rest) < 2 || strings.HasPrefix(rest[0], "/") {
				// Either the user field or the command is missing: the line
				// is not the shape this parser certifies.
				ok = false
				continue
			}
			user = rest[0]
			rest = rest[1:]
		} else if len(rest) < 1 {
			ok = false
			continue
		}
		exe := argv0(strings.Join(rest, " "))
		if exe == "" {
			ok = false
			continue
		}
		if strings.Contains(exe, "$") {
			ok = false
			continue
		}
		progs = append(progs, Program{
			Name:       exe,
			CommandExe: strp(exe),
			Expected:   true,
			Evidence:   "@reboot",
			User:       strp(user),
		})
	}
	return progs, ok
}
