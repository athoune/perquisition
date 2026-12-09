# A SELinux host, for the collectors a container cannot reach

The golden suite runs distributions as **containers**. A container cannot see a
security module's runtime state: `/sys` inside it is a fresh sysfs mount, and
`selinuxfs` is a separate filesystem mounted beneath it on the host. That is why
every committed baseline says `selinux: skipped` — and why the `fedora` image,
which does not even ship `/etc/selinux/config`, says it too. The same is true of
`apparmor`, whose row is `_stripped` in the goldens for the same reason.

So the runtime half is qualified on a host, not on an image. This guest is that
host for SELinux; **AppArmor needs no guest of its own** — `../golden-vm`'s
Ubuntu guest has it enabled, and `make -C ../golden-vm qual ONLY=apparmor` reads
it (118 profiles: 24 enforce, 4 complain, 90 named-unconfined, matching the
kernel's own file exactly).

```sh
make up        # first boot; nothing is installed, so this is just a boot
make qual      # build the probe, copy it in, run it live as root
make permissive | boot-not-booted | boot-disabled | restore
make ssh | console | status | down
make state     # print where the guest lives
```

An arm64 guest runs with `hvf` on Apple silicon — native speed, unlike the amd64
guest. Measured: `make up` 21s once provisioned, and a reboot-and-probe cycle
24s.

The state lives in your cache, not in this directory: `make state` prints
`${XDG_CACHE_HOME:-~/.cache}/perquisition/lsm-vm-arm64`, and `../golden-vm/README.md`
explains why (a guest must outlive the worktree) and how a second concurrent
guest and its forwarded port are handled. `make distclean` drops the disk, the
image and the probe binary.

## Nothing is installed, on purpose

The probe is a static binary the Makefile copies in and runs as root; the guest
exists to serve its **kernel**, not a toolchain. That keeps it to one 468 MB
cloud image (Rocky 10 aarch64, smaller than Ubuntu's 593 MB) and takes `dnf` out
of the path — which matters, because Rocky ships podman and no docker, and none
of it is needed here.

## The state matrix, as observed

`boot-not-booted` and `boot-disabled` change the kernel command line with
`grubby` and reboot; `permissive` is `setenforce 0` and needs no reboot.

| how the host is booted | what the collector publishes |
|---|---|
| Rocky's default: `SELINUX=enforcing`, no `selinux=` argument | `state: enforcing`, `mode: enforcing`, `active: true`, `policy_version: 33`, `config: {selinux: enforcing, selinux_type: targeted}`, `cmdline: null` |
| `setenforce 0` | `state: permissive`, `mode: permissive`, config still `enforcing`, plus the note *"/etc/selinux/config requests SELINUX=enforcing but the kernel is permissive"* — the divergence is named, never averaged |
| `selinux=0` on the cmdline, `SELINUX=enforcing` in the config | `state: not_booted`, `active: false`, `cmdline: {selinux: "0"}`, `mode`/`policy_version`/`self_context: null`, plus *"SELinux is not active: selinuxfs is not mounted (kernel parameter selinux=0)"* |
| `selinux=0` on the cmdline, `SELINUX=disabled` in the config | `state: disabled`, `active: false`, same `cmdline` — a different state from `not_booted`, which is the distinction the vocabulary exists for |

`restore` puts the command line back and reboots to `enforcing`.

## One finding, for the collector's owner

On a real host `self_context` is published as

```
unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\u0000
```

`/proc/self/attr/current` is NUL-terminated and `readTrimmed` uses
`strings.TrimSpace`, which trims whitespace and not `\x00`. The collector's
fixtures use clean strings, so no unit test can see this; only a live read can.
The fix is one line in `internal/collect/selinux/selinux.go` (`strings.TrimRight`
before `TrimSpace`, or `TrimFunc`), with a fixture carrying the NUL — its own
change, not this harness's.

## Scope

This is a qualification tool, not a gate: it needs a boot and a human to read
the rows. Nothing here goes in CI, and nothing here produces a baseline — a
baseline is a fact about an image, and this guest is a host. Findings belong in
that collector's fixtures, where they become a test.

A second guest for another subject (systemd in a privileged VM is the remaining
one) is this directory copied with `IMAGE_URL`, `SSH_PORT` and a `seed.sh` of
its own; the boot core is `../vm.mk` and is distro-agnostic — it needs ssh.
