//go:build linux

package auditd

import (
	"encoding/binary"
	"errors"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The kernel half of §6.24: one AF_NETLINK socket, two questions. The family
// is the one `ip` already speaks and the write-and-socket contract of §11
// admits by name. There is no exec tier, by the argument written in §6.24:
// auditctl asks the same socket with the same capability and answers in a
// human format.
const (
	netlinkAudit = 9    // NETLINK_AUDIT, uapi/linux/netlink.h
	auditGet     = 1000 // AUDIT_GET
	auditList    = 1013 // AUDIT_LIST_RULES

	// sizeof(struct audit_status) and of the nlmsghdr that carries it. The
	// request sends the full status size — what auditctl sends — although the
	// kernel ignores an AUDIT_GET's payload.
	auditStatusSize = 44
	nlmsgHeaderSize = 16

	// The kernel sends one message per loaded rule. Past this many, the count
	// is published as a lower bound and the cut is named as ours.
	maxLoadedRules = 4096

	// A netlink read does not honour a context: this bounds it, so a kernel
	// that never answers costs this collector two seconds, not the audit.
	kernelDeadline = 2 * time.Second
)

// queryKernel asks the kernel for its audit status and its loaded-rule count.
// The three refusals are three facts (§6.24's table) and each becomes a
// different outcome or a different note:
//
//	EPROTONOSUPPORT  the kernel was built without CONFIG_AUDIT — the only
//	                 refusal that is evidence of *absence*, returned as absent
//	ECONNREFUSED     not the initial user namespace (a container): the kernel
//	                 answers this deliberately so PAM stacks do not reject
//	                 logins on hosts without audit
//	EPERM            not the initial pid namespace, or no CAP_AUDIT_CONTROL —
//	                 two causes one errno cannot separate, and the note says
//	                 both rather than picking one
//
// None of them is published as "disabled": auditctl prints "The audit system
// is disabled" on ECONNREFUSED, and copying that sentence would publish a
// host nobody saw.
func queryKernel() (kernelState, []string, bool) {
	var notes []string
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, netlinkAudit)
	if err != nil {
		if errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EAFNOSUPPORT) {
			return kernelState{Outcome: outcomeUnsupported}, nil, true
		}
		return kernelState{Outcome: outcomeFailed}, nil, false
	}
	defer unix.Close(fd)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return kernelState{Outcome: kernelOutcomeOf(err)}, kernelNotesOf(err), false
	}
	tv := unix.NsecToTimeval(int64(kernelDeadline))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	payload, err := request(fd, auditGet, 1)
	if err != nil {
		return kernelState{Outcome: kernelOutcomeOf(err)}, kernelNotesOf(err), false
	}
	out := decodeStatus(payload)

	loaded, truncated, err := countRules(fd, 2)
	switch {
	case err != nil:
		// The status answered; the count is one more question, and losing it
		// degrades a field. The note names the question, and the state stays
		// the kernel's own answer.
		notes = append(notes, "AUDIT_LIST_RULES did not answer: "+err.Error())
	case truncated:
		notes = append(notes, "more than "+strconv.Itoa(maxLoadedRules)+
			" rules are loaded: the count is a lower bound and the cut is ours")
		out.LoadedRules = int64Ptr(int64(loaded))
	default:
		out.LoadedRules = int64Ptr(int64(loaded))
	}
	return out, notes, false
}

// request sends one question and returns the payload of the reply that carries
// our sequence number.
func request(fd int, kind uint16, seq uint32) ([]byte, error) {
	if err := send(fd, kind, seq); err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		typ, payload, mine, err := parseMessage(buf[:n], seq)
		if err != nil {
			return nil, err
		}
		if !mine {
			continue
		}
		switch typ {
		case kind:
			return payload, nil
		case unix.NLMSG_ERROR:
			return nil, netlinkErrno(payload)
		case unix.NLMSG_DONE:
			return nil, errors.New("the kernel closed the exchange without answering")
		default:
			continue
		}
	}
}

func send(fd int, kind uint16, seq uint32) error {
	msg := make([]byte, nlmsgHeaderSize+auditStatusSize)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], kind)
	binary.NativeEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	// nlmsg_pid 0: the kernel fills in the caller's own.
	return unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

// parseMessage splits one datagram into its header type and payload. The
// audit answers this collector asks for are one message per datagram; a
// datagram whose sequence number is not ours is skipped, not read.
func parseMessage(buf []byte, seq uint32) (uint16, []byte, bool, error) {
	if len(buf) < nlmsgHeaderSize {
		return 0, nil, false, errors.New("short netlink message")
	}
	length := int(binary.NativeEndian.Uint32(buf[0:4]))
	if length < nlmsgHeaderSize || length > len(buf) {
		return 0, nil, false, errors.New("netlink message length out of range")
	}
	if binary.NativeEndian.Uint32(buf[8:12]) != seq {
		return 0, nil, false, nil
	}
	typ := binary.NativeEndian.Uint16(buf[4:6])
	return typ, buf[nlmsgHeaderSize:length], true, nil
}

// netlinkErrno reads struct nlmsgerr's first member: the negative errno the
// kernel refused the request with. A zero there would be an ACK, and this
// collector never sends a write to be acknowledged.
func netlinkErrno(payload []byte) error {
	if len(payload) < 4 {
		return errors.New("short netlink error message")
	}
	code := int32(binary.NativeEndian.Uint32(payload[0:4]))
	if code >= 0 {
		return errors.New("the kernel acknowledged a request this collector never sends")
	}
	return syscall.Errno(-code)
}

// countRules asks AUDIT_LIST_RULES and counts the reply messages: the kernel
// sends one per rule and then NLMSG_DONE. The content is struct
// audit_rule_data — syscall bitmasks that need the kernel's own per-arch
// tables to name — so the count is the answer and the content is §12's, by
// the argument written there. The count is never compared to the declared
// line count: auditctl expands -w into one rule per matching syscall, so 37
// against 37 would be a coincidence (§6.24).
func countRules(fd int, seq uint32) (int, bool, error) {
	if err := send(fd, auditList, seq); err != nil {
		return 0, false, err
	}
	count := 0
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return count, false, err
		}
		typ, payload, mine, err := parseMessage(buf[:n], seq)
		if err != nil {
			return count, false, err
		}
		if !mine {
			continue
		}
		switch typ {
		case auditList:
			count++
			if count > maxLoadedRules {
				return maxLoadedRules, true, nil
			}
		case unix.NLMSG_DONE:
			return count, false, nil
		case unix.NLMSG_ERROR:
			return count, false, netlinkErrno(payload)
		}
	}
}

// decodeStatus reads struct audit_status. The reply zeroes the structure and
// fills every member (kernel/audit.c), so a zero is a zero: `mask` is a
// request field and is not consulted, and there is no absent-field logic on
// the way in. The union member is the feature bitmap on any kernel this build
// can talk to — the deprecated `version` overlays it, and reading the union
// as `version` would publish the bitmap under a name that means something
// else, so the offset is skipped (§6.24).
func decodeStatus(p []byte) kernelState {
	if len(p) < auditStatusSize {
		return kernelState{Outcome: outcomeFailed}
	}
	u32 := func(off int) int64 { return int64(binary.NativeEndian.Uint32(p[off : off+4])) }
	return kernelState{
		Outcome:         outcomeRead,
		Enabled:         intPtr(int(u32(4))),
		Failure:         intPtr(int(u32(8))),
		DaemonPID:       intPtr(int(u32(12))),
		RateLimit:       int64Ptr(u32(16)),
		BacklogLimit:    int64Ptr(u32(20)),
		Lost:            int64Ptr(u32(24)),
		Backlog:         int64Ptr(u32(28)),
		BacklogWaitTime: int64Ptr(u32(36)),
	}
}

// kernelOutcomeOf maps a refusal to §6.24's table.
func kernelOutcomeOf(err error) string {
	switch {
	case errors.Is(err, syscall.EPROTONOSUPPORT), errors.Is(err, syscall.EAFNOSUPPORT),
		errors.Is(err, syscall.ECONNREFUSED):
		return outcomeUnsupported
	case errors.Is(err, syscall.EPERM):
		return outcomeDenied
	default:
		return outcomeFailed
	}
}

// kernelNotesOf writes the sentence a refusal deserves. EPERM carries two
// causes the errno cannot separate, and the note says both: picking one would
// be a guess about a host we could not see.
func kernelNotesOf(err error) []string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return []string{"the audit netlink answered ECONNREFUSED: not the initial user namespace " +
			"(a container) — the host's audit state is unreachable from here, not absent"}
	case errors.Is(err, syscall.EPERM):
		return []string{"the audit netlink answered EPERM: not the initial pid namespace, " +
			"or no CAP_AUDIT_CONTROL — the errno cannot separate the two"}
	}
	return nil
}

// int64Ptr lives here because only the linux tier uses it: the counters are
// u32 in the kernel, and int64 is the width that cannot truncate one on any
// build this project ships.
func int64Ptr(i int64) *int64 { return &i }
