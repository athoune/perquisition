package network

import (
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// ssResult is what the exec fallback answered.
type ssResult struct {
	sockets   []socket
	truncated bool
	// inferred reports that the output had no protocol column (old iproute2)
	// and the protocol came from the socket state instead.
	inferred bool
	err      error
}

// readSS is the fallback of §6.9: /proc/net unreadable, so ask the host's own
// ss. Capability detection comes first (SPECS.md §1.1), and execx supplies the
// timeout, the explicit PATH, the clean environment and the refusal to
// execute anything in offline mode.
func readSS(ctx *engine.Context, guess nameGuess) ssResult {
	if _, err := ctx.Exec.LookPath("ss"); err != nil {
		return ssResult{err: err}
	}
	res, err := ctx.Exec.Run(ctx, "ss", "-lntup")
	if err != nil {
		return ssResult{err: err}
	}
	sockets, inferred := parseSS(string(res.Stdout), guess)
	return ssResult{sockets: sockets, truncated: res.Truncated, inferred: inferred}
}

// parseSS reads `ss -lntup` output.
//
// Two column layouts are in the wild: modern iproute2 prefixes every row with
// the protocol ("Netid State Recv-Q Send-Q Local Peer ..."), older builds
// start at the state column. With no Netid column the protocol is inferred
// from the state — ss -l shows listening TCP (LISTEN) and bound UDP (UNCONN),
// and nothing else carries those two states in that combination.
func parseSS(out string, guess nameGuess) ([]socket, bool) {
	var (
		sockets  []socket
		inferred bool
	)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		var proto, state, local string
		switch {
		case fields[0] == "Netid" || fields[0] == "State":
			continue // header
		case isNetID(fields[0]):
			if len(fields) < 5 {
				continue
			}
			proto, state, local = fields[0], fields[1], fields[4]
		default:
			if len(fields) < 5 {
				continue
			}
			p, ok := inferSSProto(fields[0])
			if !ok {
				continue
			}
			proto, inferred = p, true
			state, local = fields[0], fields[3]
		}

		addr, port := splitSSAddr(local)
		proto = protoWithFamily(proto, addr)
		pid, comm := parseSSUsers(line)
		sockets = append(sockets, socket{
			Proto:     proto,
			LocalAddr: addr,
			LocalPort: port,
			State:     normalizeSSState(state),
			PID:       pid,
			Comm:      comm,
			Service:   guess(port, proto),
			Source:    sourceSS,
		})
	}
	if sockets == nil {
		sockets = []socket{}
	}
	return sockets, inferred
}

// isNetID reports whether the first column is ss's protocol column.
func isNetID(s string) bool {
	switch s {
	case "tcp", "tcp6", "udp", "udp6":
		return true
	}
	return false
}

// inferSSProto recovers the protocol column old iproute2 does not print.
func inferSSProto(state string) (string, bool) {
	switch state {
	case "LISTEN":
		return "tcp", true
	case "UNCONN":
		return "udp", true
	}
	return "", false
}

// splitSSAddr handles "0.0.0.0:22", "[::]:80" and the portless "*" wildcard.
func splitSSAddr(s string) (string, int) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, 0
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return s, 0
	}
	return strings.Trim(s[:i], "[]"), port
}

// protoWithFamily turns ss's netid into /proc/net's spelling. ss prints
// "tcp" for a socket in either family; an IPv6 literal in the address is
// what tells a tcp6 socket from a tcp one, and it is not a guess.
func protoWithFamily(proto, addr string) string {
	if strings.HasSuffix(proto, "6") {
		return proto
	}
	if strings.Contains(addr, ":") {
		return proto + "6"
	}
	return proto
}

// normalizeSSState keeps one vocabulary across sources: ss abbreviates what
// /proc/net spells out.
func normalizeSSState(state string) string {
	if state == "ESTAB" {
		return "ESTABLISHED"
	}
	return state
}

// parseSSUsers reads `users:(("sshd",pid=123,fd=3))`, the process column of
// `ss -p`. Several processes can hold one socket; the first is reported,
// because §6.9 asks for a pid, not a list.
func parseSSUsers(line string) (*int, *string) {
	i := strings.Index(line, "users:((")
	if i < 0 {
		return nil, nil
	}
	rest := line[i+len("users:(("):]
	q := strings.IndexByte(rest, '"')
	if q < 0 {
		return nil, nil
	}
	name := rest[q+1:]
	q = strings.IndexByte(name, '"')
	if q < 0 {
		return nil, nil
	}
	comm := name[:q]
	// The pid is searched after the name, so a process called "pid=99"
	// cannot borrow someone else's number.
	tail := name[q+1:]

	var pid *int
	if j := strings.Index(tail, "pid="); j >= 0 {
		k := j + len("pid=")
		end := k
		for end < len(tail) && tail[end] >= '0' && tail[end] <= '9' {
			end++
		}
		if v, err := strconv.Atoi(tail[k:end]); err == nil {
			pid = &v
		}
	}
	return pid, &comm
}
