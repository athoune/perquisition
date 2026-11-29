package svc

import "github.com/athoune/perquisition/internal/engine"

// Init systems the probe can name. Anything else is Unknown on purpose: a
// wrong positive here would send every gated collector to skip or to run
// against a host it does not understand (SPECS.md §5, "facts are not guesses").
const (
	Systemd  = "systemd"
	OpenRC   = "openrc"
	Sysvinit = "sysvinit"
	Busybox  = "busybox"
	Unknown  = "unknown"
)

// InitSystem detects the init system of the audited root: PID 1 (the truth)
// first, filesystem artifacts second, for live hosts where /proc is hidden and
// for images.
//
// comm is /proc/1/comm as the caller read it (nil when it could not be read).
// Every piece of evidence is appended to signals in the caller's slice, in the
// order it is found: the caller publishes both the verdict and the reason for
// it, and a verdict without its reason is the thing §5 exists to prevent.
//
// The container interior (§6.18) runs this same function against a container's
// root with proc/1/comm of that root read the same way, which is why detection
// lives here and not inside the init collector.
func InitSystem(ctx *engine.Context, comm *string, signals *[]string) string {
	name := ""
	if comm != nil {
		name = *comm
	}
	add := func(format string) { *signals = append(*signals, format) }

	switch name {
	case "systemd":
		add("pid1=systemd")
		return Systemd
	case "openrc-init":
		add("pid1=openrc-init")
		return OpenRC
	case "init":
		// Busybox's init and sysvinit are both called "init"; the filesystem
		// decides.
		if ctx.Root.Exists("/etc/runlevels") {
			add("pid1=init;/etc/runlevels")
			return OpenRC
		}
		if ctx.Root.Exists("/bin/busybox") || ctx.Root.Exists("/usr/bin/busybox") {
			add("pid1=init;busybox")
			return Busybox
		}
		add("pid1=init")
		return Sysvinit
	}

	// Artifact fallback: live systems where /proc is hidden, and images.
	if ctx.Root.Exists("/run/systemd/system") {
		add("/run/systemd/system")
		return Systemd
	}
	if ctx.Root.Exists("/etc/runlevels") {
		add("/etc/runlevels")
		return OpenRC
	}
	if ctx.Root.Exists("/etc/inittab") {
		add("/etc/inittab")
		return Sysvinit
	}
	if ctx.Root.Exists("/bin/busybox") || ctx.Root.Exists("/usr/bin/busybox") {
		add("busybox binary")
		return Busybox
	}
	add("no init artifact")
	return Unknown
}
