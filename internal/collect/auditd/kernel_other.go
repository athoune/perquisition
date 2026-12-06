//go:build !linux

package auditd

// On a non-Linux build there is no audit netlink to ask, and pretending would
// audit the development machine. The outcome names this binary, not the host:
// "unsupported" is a fact about the probe's platform, and the probe targets
// Linux hosts — the darwin build exists for development (§11).
func queryKernel() (kernelState, []string, bool) {
	return kernelState{Outcome: outcomeUnsupported},
		[]string{"this build has no Linux audit netlink: the kernel half runs on linux only"},
		false
}
