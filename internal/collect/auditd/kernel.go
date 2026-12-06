package auditd

import (
	"github.com/athoune/perquisition/internal/engine"
)

// readKernel fills the kernel half of the payload, or the refusal that stands
// in for it. The offline check comes before the platform one because it is the
// same answer on every platform: a mounted image has no kernel to ask, and
// pretending otherwise would audit the machine that mounted it (§4).
func (r *run) readKernel() {
	if r.ctx.Offline {
		r.out.Kernel = kernelState{Outcome: outcomeOffline}
		r.note("offline mode: the audit netlink describes a running kernel and was not consulted")
		return
	}
	state, notes, absent := queryKernel()
	r.out.Kernel = state
	r.auditAbsent = absent
	for _, n := range notes {
		r.note("%s", n)
	}
	switch {
	case state.Outcome == outcomeRead:
		// The answer is the data.
	case absent:
		// EPROTONOSUPPORT is positive evidence that the kernel has no audit
		// subsystem — the one refusal that is not a refusal. It is a note on
		// the result, never a degradation: nothing was denied.
	case state.Outcome == outcomeUnsupported:
		r.problem(engine.CodeUnsupported,
			"the audit netlink could not be consulted: the kernel's audit state is unknown")
	case state.Outcome == outcomeDenied:
		r.problem(engine.CodePermission,
			"the audit netlink refused the query: the kernel's audit state is unknown")
	default:
		r.problem(engine.CodeIncomplete,
			"the audit netlink failed: the kernel's audit state is unknown")
	}
}
