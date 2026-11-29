// Package network answers "what is listening on this host, and who owns it"
// (SPECS.md §6.9).
//
// The ports come from four reads of /proc/net/* — no exec, no privilege. The
// socket->process mapping is where this collector degrades: /proc/<pid>/fd is
// 0500, so without root every process owned by another user is out of reach.
// That degradation is reported as `partial` with the count of refused
// processes (SPECS.md §7), never folded into an answer that looks complete.
package network

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "network",
		Summary:     "Listening TCP/UDP sockets with owning processes",
		RuntimeOnly: true,
		// The listening ports answer without root; the full answer — a socket
		// mapped to a process owned by another user — needs it, and the
		// collector degrades to `partial` with a code when it cannot
		// (SPECS.md §6.9, §7; AGENTS.md, Meta table).
		Privileged: true,
		Priority:   50,
	}
}

// Where one entry came from. §6.9 requires the source on every entry: the two
// sources do not carry the same evidence, and Phase 2 has to be able to tell.
const (
	sourceProc = "proc"
	sourceSS   = "ss"
)

type data struct {
	Sockets []socket `json:"sockets"`
}

// socket is one listening TCP socket or one bound UDP socket.
type socket struct {
	Proto     string  `json:"proto"`
	LocalAddr string  `json:"local_address"`
	LocalPort int     `json:"local_port"`
	State     string  `json:"state"`
	PID       *int    `json:"pid"`
	Comm      *string `json:"comm"`
	Exe       *string `json:"exe"`
	// Cgroup is the owning process's cgroup, in the spelling this host uses
	// (SPECS.md §6.9): the unified path on a v2 host, the `name=systemd` line
	// on a v1 one. One path, not two, because the join target — a unit's
	// `control_group` (§6.1) or a container's `cgroup` (§6.18) — is spelled
	// the same way on the same host. `processes` publishes both spellings
	// because it is the reference fact; this field is the edge.
	Cgroup  *string `json:"cgroup"`
	Service *string `json:"service"`
	Source  string  `json:"source"`

	// inode links the entry to the fd scan. Unexported on purpose: it is
	// kernel bookkeeping, not a fact anyone audits.
	inode string
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	// The engine skips RuntimeOnly collectors in --root mode already; this
	// guard keeps a direct call (a test, a future caller) honest too.
	if ctx.Offline {
		return engine.Skipped(engine.CodeOffline, "offline mode: runtime data unavailable")
	}

	guess := newServiceGuesser(ctx)
	proc := readProcNet(ctx, guess)

	var (
		sockets   []socket
		truncated bool
		malformed int
		code      engine.Code
		message   string
		notes     []string
	)

	if proc.filesRead > 0 {
		sockets = proc.sockets
		truncated = proc.truncated
		malformed = proc.malformed

		owners, stats, err := scanOwners(ctx, sockets)
		attachOwners(owners, sockets)
		code, message = scanVerdict(stats, err)
	} else {
		// /proc/net is unreadable (unusual): fall back to the host's own ss,
		// after checking that iproute2 exists at all (SPECS.md §1.1, §6.9).
		fallback := readSS(ctx, guess)
		if fallback.err != nil {
			return fallbackFailure(proc.err, fallback.err)
		}
		sockets = fallback.sockets
		truncated = fallback.truncated
		notes = append(notes, "/proc/net is unreadable; these sockets come from `ss -lntup`")
		if fallback.inferred {
			notes = append(notes,
				"this ss prints no protocol column (old iproute2); the protocol was inferred from the socket state")
		}
		// With /proc we count the refused processes and know exactly what is
		// missing; with ss we only know that a non-root `ss -p` cannot name
		// other users' processes. §7 says `partial` for a non-root run either
		// way, so the capability — not the output — decides here.
		if os.Geteuid() != 0 {
			code = engine.CodePermission
			message = "ss -p names only the probe's own processes without root; foreign socket owners are missing"
		}
	}

	if sockets == nil {
		sockets = []socket{}
	}
	sortSockets(sockets)

	out := data{Sockets: sockets}
	var res *engine.Result
	switch {
	case truncated:
		res = engine.Partial(engine.CodeBudget,
			"socket tables exceed the read budget; the list is truncated", out)
	case code != "":
		res = engine.Partial(code, message, out)
	case malformed > 0:
		res = engine.Partialf(engine.CodeParseFailed, out,
			"%d rows of /proc/net could not be parsed", malformed)
	default:
		res = engine.OK(out)
	}
	for _, note := range notes {
		res = res.WithNote(note)
	}
	return res
}

// sortSockets puts the answer in a fixed order (SPECS.md §1.6): proto, then
// port, then address. Rows that tie keep the order they had in their table,
// which is the kernel's and therefore stable between two runs.
func sortSockets(sockets []socket) {
	sort.SliceStable(sockets, func(i, j int) bool {
		a, b := sockets[i], sockets[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.LocalPort != b.LocalPort {
			return a.LocalPort < b.LocalPort
		}
		return a.LocalAddr < b.LocalAddr
	})
}

// scanVerdict turns the fd scan's evidence into a status, or "" when the
// answer is complete. A socket with no owner is only a gap when we had a
// reason not to look — a refusal or the deadline. A process that exited
// between the two reads is not the probe's failure and does not degrade
// anything.
func scanVerdict(stats scanStats, err error) (engine.Code, string) {
	switch {
	case err != nil && errors.Is(err, fs.ErrPermission):
		return engine.CodePermission, fmt.Sprintf(
			"cannot scan /proc for socket owners: %v; ports are complete, owners are unknown", err)
	case err != nil:
		return engine.CodeIncomplete, fmt.Sprintf(
			"cannot scan /proc for socket owners: %v", err)
	case stats.missing > 0 && stats.denied > 0:
		return engine.CodePermission, fmt.Sprintf(
			"%d process fd directories refused the scan (another user's /proc/<pid>/fd needs root); %d sockets have no owner, so no cgroup either",
			stats.denied, stats.missing)
	case stats.missing > 0 && stats.timedOut:
		return engine.CodeTimeout, fmt.Sprintf(
			"socket-to-process scan hit its budget with %d sockets unmapped", stats.missing)
	}
	return "", ""
}

// fallbackFailure says why neither source could answer, with the code that
// matches the real cause: a missing binary, a missing /proc, a refused read
// and a slow ss are four different facts for Phase 2 (SPECS.md §3).
func fallbackFailure(procErr, ssErr error) *engine.Result {
	switch {
	case errors.Is(ssErr, context.DeadlineExceeded):
		return engine.Failedf(engine.CodeTimeout, ssErr,
			"neither /proc/net nor `ss -lntup` answered before the deadline")
	case errors.Is(ssErr, execx.ErrNotFound):
		if errors.Is(procErr, fs.ErrPermission) {
			return engine.Failedf(engine.CodePermission, ssErr,
				"/proc/net is unreadable without root and ss is not installed")
		}
		return engine.Failedf(engine.CodeNotFound, ssErr,
			"/proc/net is not readable and ss is not installed")
	default:
		return engine.Failedf(engine.CodeExecFailed, ssErr, "`ss -lntup` failed")
	}
}
