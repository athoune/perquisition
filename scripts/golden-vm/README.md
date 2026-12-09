# A local amd64 host for the golden suite

`make golden-update` writes the baselines of the machine that runs it, and
refuses an emulated architecture: a binfmt translator changes the facts
(`/proc/<pid>/exe` is the interpreter, `provenance` loses its surface,
`auditd`'s netlink never reaches the kernel — the six facts `scripts/golden.py`
names in `EMULATED`). So an arm64 laptop has no local way to regenerate
`testdata/golden/amd64/`: that is `.github/workflows/golden-update.yml`'s job,
and it costs a CI round-trip plus an artifact download.

A full-system `qemu-system-x86_64` guest is an amd64 host in the only sense that
matters here: a real x86_64 kernel, no interpreter in the way. It has been
checked rather than assumed — a guest provisioned by this directory ran
`make golden-update` and produced **twelve files byte-identical** (same sha256,
`git status` clean) to the set the amd64 runner published.

```sh
make up            # boot; first boot provisions (docker + the Go go.mod asks for)
make golden        # compare the amd64 baselines, in the guest
make golden-update # regenerate them there, then fetch them into testdata/golden/amd64/
make qual          # AppArmor is this guest's: read the row live, as root
make ssh | console | status | down
make state         # print where the guest lives
make clean         # drop seed, keys, logs — keeps the disk
make fresh         # ... and the disk: new guest, new host keys, docker layers gone
```

The boot, readiness and ssh core is `../vm.mk`, shared with `../lsm-vm/` so the
two guests cannot drift on the two traps below.

## Where the guest lives

The base image, the overlay disk, the seed, the host keys and the console log
live in your cache, not in this directory (issue #79):

```
${XDG_CACHE_HOME:-~/.cache}/perquisition/golden-vm-amd64
```

`make state` prints the exact path — it is a thing a reader should be able to
find and delete. It is outside the worktree on purpose: a guest costs a 592 MB
download and a ~8 min cloud-init pass, and `git worktree remove` used to take it
with the worktree. Keyed by guest and architecture, so two worktrees of this
repository share one provisioned guest instead of paying that twice.

Two guests of the *same* architecture at the same time need a second state,
outside the tree as well:

```sh
make up STATE=~/.cache/perquisition/golden-vm-amd64-b
```

The forwarded port follows the state instead of being a constant. `make up`
takes the first free port at or above `SSH_PORT` (2222 here), records it in the
state directory, and names what holds every port it skips — the other guest by
name when it is one of ours, the process otherwise. So two worktrees can each
have a guest up, and a guest that had to move keeps answering without a
hand-picked `SSH_PORT=`.

`make clean` drops the seed, the keys and the logs and keeps the disk; `make
fresh` drops the disk too (new guest, new host keys, docker layers gone); `make
distclean` drops the base image as well and leaves the directory empty.

The first `make up` takes **7m54s** on an M-series laptop: cloud-init's `apt`
pass — `docker.io`, then `golang-1.25-go`, which drags in `golang-1.25-src`
(23 MB) — is the CPU-bound part under TCG. A later `make up` is under a minute,
half of it boot. The harness itself costs 8m14s cold (six pulls) and 1m29s once
the images are in the guest's docker: twelve audits at 2.4–5.0s each, against
0.2–0.9s under binfmt.

`make golden-update` ends by telling you to read the diff. Do: a baseline is
evidence, and the review is what makes it one. `make golden` on the host is
still the fast loop — it compares *both* architectures, the arm64 half natively
and the amd64 half under emulation.

## What the guest installs, and why these packages

- `docker.io` from the release: in noble-updates it is **29.1.3**, the current
  line. There is nothing stale to work around and no reason to add Docker's own
  repository.
- Go from `golang-<minor>-go`, where `<minor>` is read from the repository's
  `go.mod`: noble's `golang-go` is 1.22 while `go.mod` asks for 1.25, so the
  obvious package is the wrong one. That package installs
  `/usr/lib/go-1.25/bin/go` and creates **no** `/usr/bin/go` (only the 1.22 meta
  package does), so the seed symlinks it into `/usr/local/bin`. A minor the
  release does not ship yet falls back to the upstream tarball rather than
  failing the boot.
- The instance id is a hash of `user-data`, so editing the seed (another Go
  minor, another key) makes cloud-init re-provision the *same* disk instead of
  leaving a guest provisioned by the previous version.

## Two traps this directory exists to remove

**Readiness is not the port.** qemu binds the forwarded port when it starts and
slirp accepts the connection: `nc -z 127.0.0.1 2222` answered at 5s on a guest
whose sshd only came up at 47s. `make up` therefore waits on an actual ssh
command, then on `cloud-init status --wait` — sshd is up *before* cloud-init has
installed anything, so the two gates are not the same gate.

**Host keys change with the disk, not with the reboot.** cloud-init generates
the guest's host keys on first boot, so a rebuilt disk is a new key behind the
same forwarded port, which is the warning ssh exists to make. The fix is not
`StrictHostKeyChecking=no`: each VM keeps its own `known_hosts` in its state
directory and uses `accept-new`, which records the key and still refuses a
changed one. Never `~/.ssh/known_hosts` — the next guest would collide with it
on the same host:port. And do not `make fresh` casually: a reused disk keeps
both its keys and its docker layers.

## Scope

This regenerates baselines. It is not a gate: a VM that takes a minute to boot
and pulls six images belongs in a loop that runs before a release, not on every
commit. CI keeps a single amd64 golden job; the arm64 half is compared locally
by `make golden` and regenerated by `make golden-update` on an arm64 host.

## Dedicated guests for low-level collectors

The golden suite runs distributions as **containers**, and a container cannot
see the bottom half of some collectors. The relevant one here is `selinux`: in a
container `/sys` is a fresh sysfs mount, and `selinuxfs` is a separate
filesystem mounted beneath it on the host, so `Active` is always false — every
committed baseline says `skipped`, and even the `fedora` image ships no
`/etc/selinux/config`. `auditd` hits the same wall past its `EPERM` (the
host's netlink answers EINVAL to a translator and EPERM to a container), and
`systemd` needs a privileged container or a VM to be anything but `unknown`.

Those halves are qualified on a purpose-built guest instead — the same recipe
(cloud image, NoCloud seed, ssh, run the probe *inside*, not in a container).
That guest now exists: `../lsm-vm/` is a Rocky 10 aarch64 one for SELinux, and
its README records the four states it was booted through. AppArmor needs no
second guest — this one has it, which is what `make qual` here reads.

A second guest means copying a guest directory and changing `IMAGE_URL`,
`SSH_PORT` and its `seed.sh`; the boot core is `../vm.mk`, and it is
distro-agnostic — it needs ssh, and a guest that runs the harness also needs
docker and a Go toolchain matching `go.mod`.

## The rules this obeys

`testdata/golden/README.md` is the reference: what a baseline is, which facts
are normalised and why, and why an emulated run is compared but never written.
This directory only supplies an amd64 machine; it changes none of that.
