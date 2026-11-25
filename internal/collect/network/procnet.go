package network

import (
	"net"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// procNetFile is one of the four /proc/net tables §6.9 reads. listenOnly
// marks the TCP tables: only st=0A (LISTEN) is an answer there, while every
// row of a UDP table is a bound socket by construction.
type procNetFile struct {
	path       string
	proto      string
	v6         bool
	listenOnly bool
}

var procNetFiles = []procNetFile{
	{path: "/proc/net/tcp", proto: "tcp", listenOnly: true},
	{path: "/proc/net/tcp6", proto: "tcp6", v6: true, listenOnly: true},
	{path: "/proc/net/udp", proto: "udp"},
	{path: "/proc/net/udp6", proto: "udp6", v6: true},
}

// procNetBudget caps one /proc/net table. /proc is not attacker-controlled,
// but a host under a connection spike must not turn into an unbounded buffer
// (SPECS.md §1.4): over budget is reported, never silently cut.
const procNetBudget = 4 << 20

// procNet is what /proc/net offered.
type procNet struct {
	sockets   []socket
	filesRead int
	truncated bool
	// malformed counts rows that did not match the kernel's format. A healthy
	// host reports 0; anything else is parse_error, not an empty answer.
	malformed int
	err       error
}

// readProcNet reads every table it can. Missing tables (no IPv6 on this
// kernel) are "not this host", not an error: only a total miss is, and the
// caller turns that into the ss fallback.
func readProcNet(ctx *engine.Context, guess nameGuess) procNet {
	var out procNet
	for _, f := range procNetFiles {
		b, truncated, err := ctx.Root.ReadFileLimited(f.path, procNetBudget)
		if err != nil {
			if out.err == nil {
				out.err = err
			}
			continue
		}
		out.filesRead++
		out.truncated = out.truncated || truncated
		sockets, malformed := parseProcNet(string(b), f, guess)
		out.sockets = append(out.sockets, sockets...)
		out.malformed += malformed
	}
	return out
}

// parseProcNet decodes one table. The sl column ("0:", "1:", ...) is the only
// reliable way to tell a data row from the header line.
func parseProcNet(content string, f procNetFile, guess nameGuess) ([]socket, int) {
	var (
		out       []socket
		malformed int
	)
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "sl" {
			continue // header
		}
		if len(fields) < 10 || !strings.HasSuffix(fields[0], ":") {
			malformed++ // the cut row of a truncated read lands here too
			continue
		}
		state := fields[3]
		if f.listenOnly && !strings.EqualFold(state, "0A") {
			continue // an established connection is not what §6.9 asks for
		}
		addr, port, ok := decodeHexAddr(fields[1], f.v6)
		if !ok {
			malformed++
			continue
		}
		out = append(out, socket{
			Proto:     f.proto,
			LocalAddr: addr,
			LocalPort: port,
			State:     stateName(f.proto, state),
			Service:   guess(port, f.proto),
			Source:    sourceProc,
			inode:     fields[9],
		})
	}
	return out, malformed
}

// tcpStates is the kernel's TCP state table (net/tcp_states.h). Stable since
// 2.6; anything outside it is reported as "unknown" rather than guessed.
var tcpStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
	"0C": "NEW_SYN_RECV",
}

const unknownState = "unknown"

// stateName is one vocabulary for both sources: the kernel prints hex in
// /proc/net, ss prints its own names.
func stateName(proto, st string) string {
	// A UDP row in state 07 (CLOSE) is a bound, unconnected socket — ss calls
	// that UNCONN, and so do we, so the same socket reads the same whichever
	// source answered.
	if !strings.HasPrefix(proto, "tcp") && strings.EqualFold(st, "07") {
		return "UNCONN"
	}
	if name, ok := tcpStates[strings.ToUpper(st)]; ok {
		return name
	}
	return unknownState
}

// decodeHexAddr decodes /proc/net's "0100007F:0016" form.
//
// The kernel writes an IPv4 address as one 32-bit little-endian word and an
// IPv6 address as four of them, so the bytes of every 4-byte group come out
// reversed: "0100007F" is 127.0.0.1, and a trailing "01000000" on a tcp6 row
// is ::1. net.IP then normalises a v4-mapped address to dotted notation, so
// a socket the kernel lists on tcp6 as ::ffff:127.0.0.1 reads "127.0.0.1"
// here — with proto "tcp6" beside it, which is where it came from.
func decodeHexAddr(s string, v6 bool) (string, int, bool) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, false
	}
	want := 8 // 4 bytes of hex: an IPv4 address
	if v6 {
		want = 32
	}
	if len(host) != want {
		return "", 0, false
	}
	raw := make([]byte, 0, len(host)/2)
	for i := 0; i < len(host); i += 2 {
		b, err := strconv.ParseUint(host[i:i+2], 16, 8)
		if err != nil {
			return "", 0, false
		}
		raw = append(raw, byte(b))
	}
	ip := make(net.IP, len(raw))
	for w := 0; w+4 <= len(raw); w += 4 {
		ip[w+0] = raw[w+3]
		ip[w+1] = raw[w+2]
		ip[w+2] = raw[w+1]
		ip[w+3] = raw[w+0]
	}
	return ip.String(), int(port), true
}
