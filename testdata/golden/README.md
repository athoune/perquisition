# Golden integration runs

One audit per (distribution, mode), compared to a committed baseline: the
binary half of `SPECS.md` §11. The unit tests pin parsers against fixtures; this
pins the whole envelope against a real image.

```sh
make golden-update          # FIRST, on a machine with no baseline: creates it
make golden                 # then compare against the baselines for this arch
python3 scripts/golden.py --case debian-12,alpine-3.22   # iterate quickly
python3 scripts/golden.py --verbose                      # the probe's own progress
python3 scripts/golden.py --strict                       # a missing baseline fails (CI)
```

Docker is the only requirement; the images are pulled on first use and the
harness builds a static `linux/<arch>` binary itself (a stale `bin/` would be a
gate measuring the previous commit).

Progress goes to STDERR as it happens — the case, the platform, a pull with
docker's own output, a build, then `running …` and `ok in 1.2s` per mode —
because this runs on slow machines and an emulated container, and a command that
prints nothing for four minutes is indistinguishable from a hung one.
`--verbose` additionally streams the probe's per-collector lines.

`make golden` **fails immediately** when there is no baseline for the host's
architecture: comparing against nothing is a green run that measured nothing,
and the message names `make golden-update` instead of spending ten minutes on
pulls to conclude `skipped` twelve times.

## Layout

`<arch>/<case>-<mode>.json`, one per case and mode, where mode is `root`
(`0:0`) or `nobody` (`65534:65534`) and arch is the container's own
(`amd64`, `arm64`).

The baselines are **per architecture on purpose**. Fedora's amd64 and arm64
images do not ship the same package set — the harness checks the image's own
tally, and the two tallies differ — so one file cannot answer for both. Debian,
Ubuntu and Alpine do match across arches (verified against the images' own
tools, not assumed), which is why normalising `arch` out of the payload still
leaves a portable golden *for those three*. `archlinux` publishes no arm64
manifest at all: its case pins `linux/amd64`, so the baseline has to be
generated on an amd64 machine.

That is the one thing this harness cannot bootstrap for you: a baseline is
generated where it runs. `make golden` on a machine with no baseline for its
architecture prints `skipped: no linux/<arch> baseline` and does not fail;
`--strict` (what CI should pass) turns that into a failure, so a gate cannot
pass by measuring nothing.

## What is normalised, and why each one is not a weakening

- **Identity**: `audit.id`, `hostname`, `machine_id`, `boot_id`, both
  timestamps, the audit duration, `probe.{version,commit,built_at}`. Every run
  through Docker has a different id and a 12-hex hostname; pinning them would
  mean regenerating the baseline on every run.
- **`audit.kernel` and `audit.arch`**, plus `packages[].arch`: a container shares
  the host's kernel, and a laptop and a CI runner do not share an architecture.
- **The payloads of the collectors that read the host through a container**:
  `cpu`, `load`, `machine`, `ip`, `kernelmodules`. Their input is the machine
  running the harness, never the image. Their `data` is nulled and their
  *status* is not asserted either: `kernelmodules` is `error` on the developer's
  macOS VM (its `/proc/modules` is five lines the parser refuses) and that says
  nothing about Debian. **This is the real hole in the gate**, stated here
  rather than discovered later.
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

Everything else is compared verbatim: package sets and versions, unit files,
accounts, vhosts, supervisors, provenance, every status and every note.

## What is asserted besides the diff

A golden proves *nothing changed*; these prove the run was the one §11 asked
for. The list is deliberately short — a second copy of §7 in code would drift
from the table.

- every collector in `requested ∪ implicit` ran;
- `privileges.is_root` matches the mode;
- `distribution.id` is the case's distribution;
- `packages` is `ok` and its record count equals the image's own tally
  (`dpkg-query -W`, `apk info`, `rpm -qa`, `pacman -Q`);
- no collector is `error` except the host-readers listed above;
- without root, `sudo` is `skipped` (never a wrongly complete `ok`).

## What it found on its first pass

Findings, not fixes — the collectors that own them are their owners' to change:

- `vhosts` reports `partial/permission_denied` on a non-root audit of an image
  with no Caddy at all: it consults `/root/.config/caddy/autosave.json`, and
  `/root` being `0700` makes an engine that is not installed look like an
  engine we were refused. Every non-root audit of a host without Caddy would
  carry that degradation.
- `ip` reports `partial` on the same host with
  `class/net/erspan0/iflink: iflink is not an interface number: "0"` — host
  sysfs, so the golden cannot gate it, but it is a reading the collector
  assumed away.
- `kernelmodules` is `error` inside a container whose `/proc/modules` does not
  parse. Again the host's file, and again a shape the collector rejected
  wholesale rather than per line.
- Under `linux/amd64` emulation on Apple silicon, `provenance` finds no package
  database on a Debian image where `packages` reads all 88 records. Either a
  Rosetta artifact (an injected `/run/rosetta/rosetta` is visible in the run) or
  an architecture-dependent defect. Untested on native amd64 — which is why the
  emulated baselines were not committed.

## Not here yet

The rest of §11: the `--root`/live equivalence run (the same image audited
twice, mounted and live), the memory budget under `--memory=256m`, and
`systemd` in a privileged container or VM. The `--root` equivalence is the next
one worth building: it needs no new host, only a second container that mounts
the first one's filesystem.
