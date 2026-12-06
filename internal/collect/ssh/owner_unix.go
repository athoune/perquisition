//go:build unix

package ssh

import (
	"io/fs"
	"syscall"
)

// fileUID returns the owning uid of a stat'ed file. It exists for
// `owned_by_root`, published and never judged: sshd(8) says a private host
// key "should" be root-owned, and the refusal this build can prove from the
// file alone is the mode, not the owner.
func fileUID(info fs.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
