package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/fsx"
)

// TimeFormat is the only timestamp format in the envelope. Fixed precision and
// UTC: locale-dependent or sub-millisecond timestamps make golden files flaky
// for no diagnostic gain.
const TimeFormat = "2006-01-02T15:04:05.000Z"

// Timestamp renders t in the envelope format.
func Timestamp(t time.Time) string { return t.UTC().Format(TimeFormat) }

// newAuditID returns a random RFC 4122 version 4 UUID. Random rather than
// host-derived on purpose: the ID identifies the audit, not the machine, so two
// audits of the same host stay distinguishable (SPECS.md §13, open question 7).
func newAuditID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail in practice; a degraded ID beats no audit.
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// hostname is the probe's hostname. In offline mode it describes the operator's
// machine, and the audit says so through audit.mode.
func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}

// readIdentifier reads a small text identifier through the audited root, so
// --root reports the image's machine-id rather than the operator's.
func readIdentifier(root *fsx.Root, name string) *string {
	b, truncated, err := root.ReadFileLimited(name, 4096)
	if err != nil || truncated {
		return nil
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	return &s
}

// machineID returns the audited host's D-Bus/systemd machine identifier.
func machineID(root *fsx.Root) *string {
	if id := readIdentifier(root, "/etc/machine-id"); id != nil {
		return id
	}
	return readIdentifier(root, "/var/lib/dbus/machine-id")
}

// bootID returns the kernel boot identifier. It is runtime data: absent in
// offline mode by construction, and the null is the honest answer.
func bootID(offline bool) *string {
	if offline {
		return nil
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	return &s
}

// privileges describes who the probe was when it looked.
func privileges(offline bool) Privileges {
	groups, _ := os.Getgroups()
	sort.Ints(groups)
	p := Privileges{
		UID:    os.Getuid(),
		EUID:   os.Geteuid(),
		GID:    os.Getgid(),
		EGID:   os.Getegid(),
		Groups: groups,
		IsRoot: os.Geteuid() == 0,
	}
	if !offline {
		p.CapEff, p.CapEffNames = selfCapEff()
	}
	if p.Groups == nil {
		p.Groups = []int{}
	}
	return p
}
