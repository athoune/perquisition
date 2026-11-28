//go:build !linux

package ip

// The two netlink questions, published as the value of their sources[] entries
// (netlink has no path, so the value carries the artifact's identity the way a
// path does for a file). They live here rather than in the Linux file so a
// test on any platform can assert on them.
const (
	nlLinkQuery = "RTM_GETLINK"
	nlAddrQuery = "RTM_GETADDR"
)

// readNetlink is the non-Linux stub, in the spirit of engine/kernel_darwin.go:
// the netlink tier is Linux only (§6.16), so a developer's Mac exercising the
// file tiers against fixtures never reaches AF_NETLINK — and the outcome is
// published, not skipped in silence (§6.13).
//
// Release targets are linux/amd64 and linux/arm64 (§9); this stub exists so
// `go test` on a developer's machine exercises the file tiers against fixtures
// instead of reading the host's interfaces.
func (r *run) readNetlink() {
	detail := "AF_NETLINK is Linux-only: this build cannot ask a kernel directly"
	r.addArtifact(srcNetlink, outcomeNotAttempted, strptr(nlLinkQuery), strptr(detail))
	r.addArtifact(srcNetlink, outcomeNotAttempted, strptr(nlAddrQuery), strptr(detail))
}
