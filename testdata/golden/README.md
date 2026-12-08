# Golden integration runs

One audit per (distribution, mode), compared to a committed baseline: the
binary half of `SPECS.md` §11. The unit tests pin parsers against fixtures; this
pins the whole envelope against a real image.

```sh
make golden-update          # FIRST, on a machine with no baseline: creates it
make golden                 # then compare against the baselines for this arch
make golden STRICT=1        # a case without a baseline fails (CI)
python3 scripts/golden.py --case debian-12,alpine-3.22   # iterate quickly
python3 scripts/golden.py --verbose                      # the probe's own progress
python3 scripts/golden.py --print-pins                   # current image digests
```

Docker is the only requirement; the images are pulled on first use and the
harness builds a static `linux/<arch>` binary itself (a stale `bin/` would be a
gate measuring the previous commit).

Progress goes to STDERR as it happens — the case, the platform, a pull with
docker's own output, a build, then `running …` and `ok in 1.2s` per mode —
because this runs on slow machines and an emulated container, and a command that
prints nothing for four minutes is indistinguishable from a hung one.
`--verbose` additionally streams the probe's per-collector lines.

`make golden` **fails immediately** when there is no baseline for an
architecture it will run: comparing against nothing is a green run that measured
nothing, and the message names `make golden-update` instead of spending ten
minutes on pulls to conclude `skipped` twelve times.

## Images are pinned by digest, not by tag

A tag is a moving reference. `debian:bookworm-slim` changed between two machines
a day apart — `/etc/debian_version` 12.13 vs 12.15, thirteen package versions —
and the gate failed on that alone. Every case carries the manifest-list digest of
its image in `scripts/golden.py`, so `debian@sha256:…` is the same bytes here,
on a maintainer's laptop and on the CI runner.

An image update is therefore a reviewed change: `--print-pins` prints the current
digests as `digest=` values to paste, `make golden-update` regenerates, and the
diff between the two is the review.

## Regenerating: a button for amd64, a host for arm64

A baseline belongs to the machine that generated it — `--update` refuses an
emulated architecture — so the two halves come from different places:

- **amd64** — `.github/workflows/golden-update.yml`:
  `gh workflow run golden-update.yml --ref main`. It regenerates, prints
  `git diff --stat testdata/golden/amd64` in the step summary, and publishes the
  set as the `golden-amd64` artifact. It **never commits**: a baseline is
  evidence, and the review that reads the diff is what makes it one. Then
  `gh run download <run-id> -n golden-amd64`, copy over
  `testdata/golden/amd64/`, read the diff, commit.
- **arm64** — a local job on an arm64 host: `make golden-update` writes
  `testdata/golden/arm64/` and nothing else. There is no button for it, because
  the runner is not an arm64 host.

*Comparing* the amd64 half does not need either: on an arm64 host `make golden`
compares it under emulation (see the section above), which is what makes a
collector change reviewable from this project's own machine instead of a CI
round-trip.

**A local amd64 host is a third route**, and it is measured rather than argued:
`scripts/golden-vm/` boots a qemu guest, provisions it with cloud-init
(docker from the release, the Go minor `go.mod` asks for), runs the harness
*inside* it, and produced **twelve files byte-identical** to the set the runner
published — same sha256, `git status` clean. It costs 6m52s for six pulls and
twelve audits at 2.4–4.2s each, plus about 50s of boot. Readiness, host keys and
the guest a low-level collector needs are that directory's README.

**The artifact is a snapshot of the binary at the ref it ran on.** Generate it
after the last merge that changes the binary, or expect one more lap: a
regeneration at `b645696` was merged after another branch had changed
`accounts`' data shape, and the gate stayed red on one field (`authorized_keys`,
13 to 21 rows per case) until a second artifact carried it. The "never commit"
rule is what makes that lap safe — the second artifact is a review of one field,
not a rewrite of twelve files.

## Layout

`<arch>/<case>-<mode>.json`, one per case and mode, where mode is `root`
(`0:0`) or `nobody` (`65534:65534`) and arch is the container's own
(`amd64`, `arm64`).

The baselines are **per architecture on purpose**. Fedora's amd64 and arm64
images do not ship the same package set — checked against the images' own
`rpm -qa`, not assumed — so one file cannot answer for both. Debian, Ubuntu and
Alpine do match across arches (also checked), which is why normalising `arch` out
of the payload still leaves a portable golden *for those three*. `archlinux`
publishes no arm64 manifest at all: its case pins `linux/amd64`.

**Every case runs on both architectures**, always: `amd64` and `arm64`, one run
per case and per architecture, the foreign one under binfmt_misc emulation
(qemu-user, or Apple's Rosetta where Docker Desktop uses it). The facts the
translator owns are dropped from both sides — the list is in `EMULATED` in
`scripts/golden.py` and is printed at the end of every run. A case that pins a
platform is left alone, because the image decides: `archlinux` publishes no
arm64 manifest.

This is deliberate: a gate that ran only the host's architecture was "tested on
arm64" and meant "only on arm64", and that is how the amd64 half stopped being
checked at all on an arm64 machine. So on an Apple-silicon host `make golden`
covers `testdata/golden/amd64/` too, without a Linux box:

```sh
make golden                                   # six cases x two architectures x two modes
python3 scripts/golden.py --native-only       # this host's architecture only (CI)
python3 scripts/golden.py --platform linux/amd64   # one architecture, on purpose
```

CI passes `NATIVE_ONLY=1`: a GitHub runner has no binfmt translator, so it
judges the architecture it runs on, and the other half is judged here.

What emulation costs, measured rather than assumed: the translator execs the
guest, so `/proc/<pid>/exe` is the interpreter (`/usr/bin/qemu-x86_64`, or
`/run/rosetta/rosetta`) and `/proc/self/exe` is only faked back to the guest
path — `init.pid1_exe`, `processes[].exe` and `processes[].cmdline` are
therefore the translator's. `provenance` takes its entire surface from those
paths, so its `paths[]` and coverage counters (and the note saying no database
was consulted) describe one unresolvable interpreter path. And `auditd`'s
netlink never reaches the kernel: qemu-user answers `EINVAL` to
`sendto(AF_NETLINK)`, so §6.24's refusals become a `failed` outcome no real
kernel returns. Repositories, install history and auditd's configuration half
are read from files and stay compared.

`--update` never writes an emulated baseline — a baseline is a fact about an
architecture, and a translator is not one — and `make golden-update` on an arm64
host writes `testdata/golden/arm64/` and nothing else.

`make golden` on a machine with no baseline for its architecture fails
immediately rather than passing: a gate that measures nothing must not look
green.

## What is normalised, and why each one is not a weakening

- **Identity**: `audit.id`, `hostname`, `machine_id`, `boot_id`, both
  timestamps, the audit duration, `probe.{version,commit,built_at}`. Every run
  through Docker has a different id and a 12-hex hostname; pinning them would
  mean regenerating the baseline on every run.
- **`audit.kernel` and `audit.arch`**, plus `packages[].arch`: a container shares
  the host's kernel, and a laptop and a CI runner do not share an architecture.
- **The whole row of a collector that reads the host through a container**:
  `cpu`, `load`, `machine`, `ip`, `kernelmodules` and `apparmor`. Their input is
  the machine running the harness — CPU model, uptime, DMI, `/sys/class/net`,
  `/proc/modules`, the LSM in force — so their *status* and *notes* are host
  facts too, and comparing them compares two machines that were never meant to
  agree (`kernelmodules` is `error` on one and `permission_denied` on another;
  `ip` is `ok` where the host has no erspan0 and `partial` where it has). Each
  becomes a row with `"status": "_stripped"` — deliberately **not** a Status, so
  nothing can mistake it for a real one — and `data: null`, with a note naming
  the reason. Their presence in `results` is still asserted.
- **`vpn`'s two host facts**: a `sys/module/*` source row is this machine's
  module presence, and a product detected only that way (`installed`, never
  `configured`) is a row about the harness machine. Also nulled is the interface
  count on `proc/net/dev`: the kernel's fallback tunnel devices (`tunl0`, `gre0`,
  `gretap0`, `erspan0`, `sit0`, `ip6tnl0`, …) exist in **every** network
  namespace, and only where the host has their modules — a container here sees
  ten, a CI runner sees one. What stays of `vpn` is the configuration, which is
  the image's.
- **Process identity**: pids are renumbered in one place, by ascending order,
  and every reference follows the same map — `ppid`, `pgid`, `sid`, `ns_pids`, a
  socket's `pid`, a container's `pid`. A pid not in that table becomes `null`
  rather than a value that drifts. `start_ticks` is null and `boot_time_unix` is
  0 (`/proc/uptime` is the run's fact), and `state` is null because the audited
  process is `R` or `S` depending on where the scheduler put it between two
  reads — a golden that flakes teaches people to rerun it. The
  kernel-thread/zombie distinction is asserted by `processes`' own fixtures,
  where the input is fixed.
- **Container and cgroup ids**: a 64-hex run in any string becomes `<id>`.
- **An emulated run's translator facts** (only when the case's architecture is
  not the host's): `init.pid1_exe`, `processes[].exe`, `processes[].cmdline`,
  `auditd`'s kernel state with its error and netlink note, `provenance`'s
  `paths[]` and the coverage counters derived from them, and the note that
  surface produces. All six are dropped from both sides, so the comparison
  covers the image and not the transport; `scripts/golden.py`'s `EMULATED` is
  the list, and the run prints it. This is the gate's second declared hole — a
  native run of that architecture is what closes it.

Everything else is compared verbatim: package sets and versions, unit files,
accounts, vhosts, supervisors, provenance's repositories and history, auditd's
configuration, every remaining status and note.

## What is asserted besides the diff

A golden proves *nothing changed*; these prove the run was the one §11 asked
for. The list is deliberately short — a second copy of §7 in code would drift
from the table.

- every collector in `requested ∪ implicit` ran;
- `privileges.is_root` matches the mode;
- `distribution.id` is the case's distribution;
- `packages` is `ok` and its record count equals the image's own tally
  (`dpkg-query -W`, `apk info`, `rpm -qa`, `pacman -Q`);
- no collector is `error` except the six host-readers above;
- `--network=none` held: no `eth0`, no `veth*`, no bridge in `ip.data.interfaces`.
  The *count* is not asserted, for the fallback-tunnel reason above;
- without root, `sudo` is `skipped` — never a wrongly complete `ok`.

## What it found on its first pass

Findings, not fixes — the collectors that own them are their owners' to change:

- `vhosts` reports `partial/permission_denied` on a non-root audit of an image
  with no Caddy at all: it consults `/root/.config/caddy/autosave.json`, and
  `/root` being `0700` makes an engine that is not installed look like an
  engine we were refused. Every non-root audit of a host without Caddy would
  carry that degradation.
- `ip` reports `partial` with
  `class/net/erspan0/iflink: iflink is not an interface number: "0"` — and the
  same reading, on the fallback tunnel devices above, is why the collector is
  host-dependent and stripped here.
- `kernelmodules` is `error` inside a container whose `/proc/modules` does not
  parse. The host's file, and a shape the collector rejected wholesale rather
  than per line.
- Under `linux/amd64` emulation on Apple silicon, `provenance` finds no package
  database on a Debian image where `packages` reads all 88 records. **Explained
  since**: it is the translator, not the architecture. `/proc/<pid>/exe` is the
  interpreter binfmt_misc exec'd, so `provenance`'s surface is one path that
  resolves to nothing inside the image and it consults no database at all —
  `packages` was never affected because it reads files. The same run also shows
  `/proc/1/exe` naming the interpreter while `/proc/self/exe` is faked back to
  the guest path, which is why the fact looked like a Rosetta artifact and an
  architecture bug at once. Those fields are now dropped from emulated
  comparisons (`EMULATED`), and the amd64 baselines are generated on a real
  amd64 host, as before.
- The first CI run of this gate failed on twelve cases and none of them was a
  regression: three were the host-readers above, four per case were image drift
  between two pulls of the same tag, and the rest was `vpn`'s module evidence.
  That diagnosis is why the three fixes in this file exist.

## Not here yet

`systemd` in a privileged container or VM is the one §11 promise this harness
does not keep, and it shares its cause with two collectors whose bottom half a
container cannot reach at all: `selinux` (in a container `/sys` is a fresh sysfs
mount, so `selinuxfs` — a separate filesystem on the host — is never there, and
every baseline here says `skipped`) and `auditd` past its `EPERM`. SELinux is
qualified on `scripts/lsm-vm/`, a Rocky 10 aarch64 guest that boots with it: its
README records the four states observed there (enforcing, permissive,
not_booted, disabled) and the one defect the live read found. AppArmor needs no
guest of its own — `scripts/golden-vm`'s Ubuntu guest has it, and `make -C
scripts/golden-vm qual ONLY=apparmor` reads it. The other two are built and
gating: the `--root`/live
equivalence run is `scripts/equivalence.py` (`make equivalence`), and the
memory budget under `--memory=256m` is `scripts/mem-budget.py`
(`make mem-budget`) — both are in `make ci`, so leaving them in this list would
be the drift this file exists to prevent.
