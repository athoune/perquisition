#!/usr/bin/env python3
"""Golden integration runs for SPECS.md §11.

The unit tests pin parsers against fixtures; this pins the *binary* against real
distributions: one audit per image, as root and as an unprivileged user, compared
to a committed golden file with the volatile paths normalised away.

Why a golden file and not only assertions: a fixture tests a parser, an
assertion tests a claim, and neither notices that a collector silently stopped
publishing a field. A golden diff notices.

What is normalised, and why each one is not a weakening of the test:

  - identity: `audit.id`, `hostname`, `machine_id`, `boot_id`, both timestamps,
    the audit duration and `probe.{version,commit,built_at}`. Every run through
    Docker has a different id and hostname; a golden that pinned them would be
    regenerated on every run, which is the same as having none.
  - `audit.kernel` and `audit.arch`: the kernel is the *host's* (a container
    shares it), and the architecture differs between a laptop and CI. Both are
    replaced by a marker, and `packages[].arch` with them, because the package
    sets of a slim image are identical on amd64 and arm64 (checked, not assumed,
    for debian:bookworm-slim: 88 names and versions, byte-identical).
  - the whole row of a collector that reads the *host* through a container:
    `cpu`, `load`, `machine`, `ip`, `kernelmodules`, `apparmor`. In a container
    their inputs are the host's CPU model, uptime, DMI, `/sys/class/net`,
    `/proc/modules` and the LSM in force — and their *status* and *notes* are
    host facts too: `kernelmodules` is `error` on one machine and
    `permission_denied` on another, `ip` is `ok` where the host has no erspan0
    and `partial` where it has. Each becomes a row with `"status": "_stripped"`
    (deliberately not a Status, so nothing mistakes it for a real one) and a note
    naming the reason; their presence in `results` is still asserted. That is
    the one real hole in this gate, and it is written here rather than
    discovered later.
  - `vpn`'s host evidence: a `sys/module/*` source row, a product detected only
    by it (installed, never configured), and the interface count on
    `proc/net/dev` — the kernel's fallback tunnel devices exist in every netns
    and only where the host has their modules, so a container here sees ten and
    a CI runner one.
  - process identity: pids are renumbered in one place, by ascending order, and
    every reference (`ppid`, `pgid`, `sid`, `ns_pids`, a socket's `pid`, a
    container's `pid`) follows the same map. A pid that is not in that table is
    null rather than a value that would drift between runs. `start_ticks` is
    null and `boot_time_unix` is 0 for the same reason: how long the container
    has been up is the run's fact, not the image's.
  - container ids: a 64-hex run in any string (a cgroup scope, a container id)
    becomes `<id>`, because the id is generated per run.
  - the probe's own build information: it is a running process, so `provenance`
    publishes its path, and `paths[].go` would carry the toolchain and VCS stamp
    of the machine that built the *instrument* — not a fact about the image, and
    different on a laptop and on a CI runner. That one row's `go` block is
    dropped. A Go binary *in* an image keeps its build information, which is the
    image's, and a golden would notice it changing.

Everything else — package sets, unit files, accounts, vhosts, supervisors,
provenance, the envelope's shape and every status — is compared verbatim, and
the images themselves are pinned by digest so two machines pull the same bytes.

Every case runs on *both* architectures by default: a gate that only ran the
host's one was "tested on arm64" and meant "only on arm64", which is how the
amd64 half stopped being checked at all on an arm64 machine. The foreign
architecture is compared through binfmt_misc emulation (`qemu-user` or Apple's Rosetta on an
Apple-silicon host). Emulation is a *transport*, not a different machine, but it
does rewrite a few facts that belong to the translator: `/proc/<pid>/exe` is the
interpreter rather than the guest, `provenance`'s surface — which is those exe
paths — collapses to that one unresolvable path, and `auditd`'s netlink exchange
never reaches the kernel. Those are dropped from both sides of the comparison
and named in the run's summary (`EMULATED`); everything else is compared as on a
native run. `--update` still refuses to *write* a baseline from an emulated run:
a baseline is a fact about an architecture, and the translator is not one.


    python3 scripts/golden.py                # every case, both architectures
    python3 scripts/golden.py --update       # regenerate them (review the diff)
    python3 scripts/golden.py --case debian-12,alpine-3.22
    python3 scripts/golden.py --native-only  # this host's architecture only (CI)
    GOLDEN_CASES=debian-12 make golden       # same, for a bounded CI job

The harness needs docker and pulls its images; nothing else.
"""
from __future__ import annotations

import argparse
import dataclasses
import difflib
import json
import os
import re
import subprocess
import sys
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Goldens are per architecture: fedora's amd64 and arm64 images do not carry the
# same package set (checked: the two `rpm -qa` tallies differ), so one baseline
# cannot answer for both. A baseline is generated where it runs, by the
# maintainer on that architecture.
GOLDEN_DIR = ROOT / "testdata" / "golden"
BIN_DIR = ROOT / "bin"

@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    image: str
    distro: str
    # Some images publish no manifest for every architecture: archlinux has no
    # arm64 tag at all, so the case pins the platform and runs under emulation on
    # an arm64 host. The facts are the image's either way; only the wall clock
    # changes, and the audit's own `arch` is normalised out of the golden.
    platform: str | None = None
    # The manifest-list digest of the image, pinned in code.
    #
    # A tag is a moving reference: debian:bookworm-slim changed under us between
    # two machines a day apart (`/etc/debian_version` 12.13 vs 12.15, thirteen
    # package versions), and the golden failed on that alone. A digest is the
    # same bytes on every machine, so a baseline means what it says and an image
    # update is a reviewed change (`--print-pins` then `--update`), never a red
    # build somebody regenerates without reading.
    digest: str = ""

    @property
    def goarch(self) -> str:
        return (self.platform or "linux/" + NATIVE_ARCH).split("/")[1]

    @property
    def ref(self) -> str:
        return f"{self.image}@{self.digest}" if self.digest else self.image


@dataclasses.dataclass(frozen=True)
class Mode:
    name: str
    user: str


# The §11 matrix: five real distributions plus one old one. Every image is
# pinned by its manifest-list digest (Case.digest), because a tag moves: an
# updated image must then be a reviewed change (`--print-pins`, then
# `--update`), never a green build that quietly changed its facts.
CASES = [
    Case("debian-12", "debian:bookworm-slim", "debian",
         digest="sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"),
    Case("ubuntu-24.04", "ubuntu:24.04", "ubuntu",
         digest="sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b"),
    Case("alpine-3.22", "alpine:3.22", "alpine",
         digest="sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"),
    Case("fedora-41", "fedora:41", "fedora",
         digest="sha256:f1a3fab47bcb3c3ddf3135d5ee7ba8b7b25f2e809a47440936212a3a50957f3d"),
    Case("arch", "archlinux:latest", "arch", platform="linux/amd64",
         digest="sha256:375a401bb3c6376b37f40b6dfa25067db37ec78d0b7af67ae6315f43a0184a9d"),
    # "an old distro" (§11): 18.04 is the oldest Ubuntu with an arm64 image,
    # which is what lets one golden set serve both architectures.
    Case("ubuntu-18.04", "ubuntu:18.04", "ubuntu",
         digest="sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98"),
]

MODES = [Mode("root", "0:0"), Mode("nobody", "65534:65534")]

# Filled in by main() from the daemon: the architecture the container runs as
# when a case does not pin one.
NATIVE_ARCH = "amd64"

# The two architectures this project ships (§8), and therefore the two a case is
# compared on. A gate that only ran the host's architecture was how the amd64
# half of this suite stopped being checked at all on an arm64 machine once the
# host was arm64: `--platform linux/amd64` skipped every case, and the pinned
# `arch` case was the only one that ever ran there.
ARCHES = ("amd64", "arm64")

# Collectors whose input is the host through a container (see the module
# docstring). Their *entire row* is replaced by a marker — data, status, error
# and notes — because all of them are the host's: kernelmodules is `ok` on one
# machine and `partial` on another (a kernel with no module support has no
# /proc/modules), ip is `ok` where the host has
# no erspan0 and `partial` where it has, apparmor reports the host's LSM. The
# status of a host-reader is a fact about the harness machine, and comparing it
# is comparing two machines that were never meant to agree.
STRIPPED = {
    "cpu": "the host's CPU model, topology and features",
    "load": "the host's uptime, load average and PSI",
    "machine": "the host's DMI and /sys entries",
    "ip": "the host's /sys/class/net",
    "kernelmodules": "the host's /proc/modules and /sys/module",
    "apparmor": "the host's LSM (/sys/module/apparmor, /sys/kernel/security, "
                "/proc/self/attr), not the image's confinement",
}

# Deliberately not a Status: a marker that cannot be mistaken for a real one,
# so a consumer validating a golden fails loudly instead of believing it.
STRIPPED_MARK = "_stripped"

# What an *emulated* run cannot answer for, and what is compared instead.
#
# A baseline is compared on the architecture it describes. Checking one from
# another architecture is possible — binfmt_misc execs a translator and runs the
# guest inside it — and the facts it costs are the translator's, not the image's.
# Measured on an Apple-silicon host (2026-12) with qemu-user as the handler:
#
#   - `/proc/<pid>/exe` names the interpreter (`/usr/bin/qemu-x86_64` here,
#     `/run/rosetta/rosetta` with Rosetta). The translator fakes `/proc/self/exe`
#     back to the guest path but not `/proc/1/exe`, so `init`'s `pid1_exe` and
#     every `processes[].exe` are the interpreter, and `processes[].cmdline` is
#     the translator's argv (the guest's is not there to publish).
#   - `provenance` takes its whole surface from those exe paths: one path, which
#     resolves to nothing inside the image, so no database is consulted,
#     `owned` is 0 and the coverage counters describe that single path. Its
#     repositories and install history are read from files and stay compared.
#   - `auditd`'s netlink never reaches the kernel: qemu-user answers `EINVAL` to
#     `sendto(AF_NETLINK)`, so §6.24's three refusals become a `failed` outcome
#     that no real kernel returns. Its configuration half stays compared, which
#     is the half the collector exists for.
#
# Each entry is dropped from *both* sides, so an emulated run still checks
# everything else — and the summary names what it did not compare. This is the
# second hole in this gate, and it is written here rather than discovered later.
EMULATED = [
    ("init.data.pid1_exe",
     "the interpreter binfmt_misc exec'd, not the probe"),
    ("processes[].exe",
     "the same interpreter, for every process"),
    ("processes[].cmdline",
     "the translator's argv; it does not carry the guest's"),
    ("auditd.data.kernel, auditd.error, auditd's netlink note",
     "the audit netlink is answered by the translator (EINVAL), never by the kernel"),
    (("provenance.data.paths, provenance.data.coverage.{paths,owned,unowned,"
      "container_overlay,managers}"),
     "derived from the process surface, which is the interpreter path"),
    ("provenance's 'no package database was consulted' note",
     "the note that surface produces; its repos and history stay compared"),
]


# The manager the image's own tally is asked from, by distribution id.
TALLY = {
    "debian": "dpkg-query -W -f='${Package}\\n' 2>/dev/null | wc -l",
    "ubuntu": "dpkg-query -W -f='${Package}\\n' 2>/dev/null | wc -l",
    "alpine": "apk info 2>/dev/null | wc -l",
    "fedora": "rpm -qa 2>/dev/null | wc -l",
    "arch": "pacman -Q 2>/dev/null | wc -l",
}

class Failure(Exception):
    pass


# Progress goes to STDERR and is flushed as it is written: the harness runs on
# slow machines (a pull over a thin link, an emulated container) and a command
# that prints nothing for four minutes is indistinguishable from a hung one.
VERBOSE = False


def say(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def sh(cmd: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    # check=False is the default, stated because every caller inspects
    # returncode itself: a non-zero exit becomes a Failure carrying stderr,
    # which a CalledProcessError raised from here would discard.
    return subprocess.run(
        cmd, capture_output=True, text=True, input=stdin, check=False
    )


def docker_arch() -> str:
    try:
        p = sh(["docker", "version", "--format", "{{.Server.Arch}}"])
    except FileNotFoundError as exc:
        raise Failure("docker is required (the audits run in containers)") from exc
    if p.returncode != 0:
        raise Failure("cannot reach the Docker daemon: " + p.stderr.strip())
    arch = p.stdout.strip()
    return {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, arch)


def build_binary(goarch: str) -> Path:
    """Build the static binary for the container's architecture.

    The goldens must not depend on a leftover `bin/`: a stale binary is a gate
    that measures the previous commit.
    """
    BIN_DIR.mkdir(exist_ok=True)
    out = BIN_DIR / f"perquisition-linux-{goarch}"
    say(f"  building linux/{goarch} — this is `go build`, and the first one is slow")
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=goarch)
    p = subprocess.run(
        ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w",
         "-o", str(out), "./cmd/perquisition"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=False,
    )
    if p.returncode != 0:
        raise Failure("go build failed:\n" + p.stderr)
    say(f"  built {out.relative_to(ROOT)} ({out.stat().st_size // 1024} KiB)")
    return out


def ensure_image(case: Case) -> None:
    """Pull the image if it is not local, with docker's own progress on STDERR.

    Without this, the first `docker run` of a cold case is a multi-minute silence
    — the exact shape of a hung command.
    """
    platform = case.platform or f"linux/{case.goarch}"
    if sh(["docker", "image", "inspect", "--format", "{{.Id}}", case.ref]).returncode == 0:
        return
    say(f"  pulling {case.ref} ({platform}) — docker's progress follows")
    try:
        p = subprocess.run(["docker", "pull", "--platform", platform, case.ref],
                           stdout=sys.stderr, stderr=sys.stderr, check=False)
    except FileNotFoundError as exc:
        raise Failure("docker is required (the audits run in containers)") from exc
    if p.returncode != 0:
        raise Failure(f"cannot pull {case.ref} for {platform}")


def run_audit(binary: Path, case: Case, mode: Mode) -> dict:
    """Run one audit inside the image and return the parsed envelope.

    `--network=none` states the probe's contract instead of asserting it later:
    an audit that needed a network would fail here, on every case. `--read-only`
    does the same for §1.2 at the container level.
    """
    cmd = ["docker", "run", "--rm", "--network=none", "--read-only",
           # Always explicit: a tag left behind by an earlier run of another
           # architecture is used as-is without it, and the run would then be a
           # different image than the baseline (ubuntu:18.04 spells its apt
           # sources differently on ports.ubuntu.com).
           "--platform", case.platform or f"linux/{case.goarch}"]
    cmd += [
        "-v", f"{binary}:/usr/local/bin/perquisition:ro",
        "--user", mode.user,
        case.ref,
        "/usr/local/bin/perquisition", "--sample", "0",
    ]
    if VERBOSE:
        # The probe's per-collector progress goes straight to our stderr: on a
        # slow host the question is "which collector is it on", and a captured
        # pipe answers it only after the fact.
        p = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=False)
    else:
        p = sh(cmd)
    if p.returncode != 0:
        tail = "\n".join((p.stderr or "").strip().splitlines()[-12:])
        raise Failure(f"audit failed in {case.ref} as {mode.name}:\n{tail}")
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise Failure(f"{case.ref}/{mode.name}: stdout is not JSON: {exc}")


def image_tally(case: Case) -> int | None:
    cmd = TALLY.get(case.distro)
    if not cmd:
        return None
    cmdline = ["docker", "run", "--rm", "--platform", case.platform or f"linux/{case.goarch}",
               "--entrypoint", "sh", case.ref, "-c", cmd]
    p = sh(cmdline)
    if p.returncode != 0:
        return None
    try:
        return int(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


# --- assertions -------------------------------------------------------------

def assert_matrix(env: dict, case: Case, mode: Mode, tally: int | None) -> list[str]:
    """The §7 matrix, and the two claims a golden diff cannot make.

    A golden proves *nothing changed*; these prove the run was the one the spec
    asked for. They are deliberately few: a second copy of §7 in code would
    drift from the table, so only the cells that are cheap and unambiguous are
    asserted here, and the rest lives in the golden file as a reviewed fact.
    """
    problems: list[str] = []
    a = env["audit"]
    results = env["results"]

    expected = set(a["requested"]) | set(a["implicit"])
    missing = expected - set(results)
    if missing:
        problems.append(f"collectors requested but not run: {sorted(missing)}")

    is_root = mode.user.startswith("0:")
    if a["privileges"]["is_root"] != is_root:
        problems.append(f"privileges.is_root = {a['privileges']['is_root']}, want {is_root}")

    dist = results.get("distribution", {})
    if dist.get("status") != "ok":
        problems.append(f"distribution is {dist.get('status')}, want ok")
    elif (dist.get("data") or {}).get("id") != case.distro:
        problems.append(
            f"distribution.id = {(dist.get('data') or {}).get('id')!r}, want {case.distro!r}")

    # A host-reader may be `error` here: its input is the harness machine's. Every
    # other collector failing is a finding about the image, not about the runner.
    for name, res in results.items():
        if res["status"] == "error" and name not in STRIPPED:
            detail = (res.get("error") or {}).get("message", "")
            problems.append(f"{name} is error: {detail}")

    pkg = results.get("packages", {})
    if pkg.get("status") != "ok":
        problems.append(f"packages is {pkg.get('status')}, want ok")
    if tally:
        got = len((pkg.get("data") or {}).get("packages") or [])
        if got != tally:
            problems.append(
                f"packages = {got} records, the image's own tally says {tally}")

    # The harness's own contract: --network=none takes the audit off the bridge.
    #
    # What it must NOT assert is the interface *count*: the kernel's fallback
    # tunnel devices (tunl0, gre0, gretap0, erspan0, sit0, ip6tnl0, …) exist in
    # every network namespace, and only where the host has their modules — a
    # container here sees ten, a GitHub runner sees one. That number is host
    # kernel state, which is why the golden nulls it, and only a real attachment
    # (eth0, a veth, a bridge) says the isolation did not hold.
    ifaces = (((results.get("ip") or {}).get("data") or {}).get("interfaces") or [])
    attached = sorted(i.get("name") or "" for i in ifaces
                      if (i.get("name") or "") == "eth0"
                      or (i.get("name") or "").startswith(("veth", "br-", "docker")))
    if attached:
        problems.append(
            f"--network=none did not isolate the audit: {', '.join(attached)} is attached")

    # §7: without root, sudo is skipped rather than wrongly complete.
    sudo = results.get("sudo", {})
    if not is_root and sudo.get("status") not in ("skipped", "ok", "partial"):
        problems.append(f"sudo is {sudo.get('status')} without root")

    return problems


# --- normalisation ----------------------------------------------------------

HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
HEX12 = re.compile(r"\b[0-9a-f]{12}\b")


def renumber_pids(env: dict) -> dict[int, int]:
    """Map every pid in the process table to its rank in ascending order.

    One map for the whole envelope: the point of the exercise is that the join
    survives renumbering, so a socket's pid and a container's pid are looked up
    in the same table as the process's own.
    """
    procs = ((env["results"].get("processes") or {}).get("data") or {}).get("processes") or []
    pids = sorted({p["pid"] for p in procs})
    return {pid: i + 1 for i, pid in enumerate(pids)}


def map_pid(value, table: dict[int, int]):
    if value is None:
        return None
    return table.get(value, None)


def sanitize(env: dict, case: Case, mode: Mode) -> dict:
    env = json.loads(json.dumps(env))  # deep copy: the caller keeps the raw run
    hostname = env["audit"].get("hostname")

    probe = env["probe"]
    probe["version"] = "golden"
    probe["commit"] = "golden"
    probe["built_at"] = None

    a = env["audit"]
    # A deterministic id per case and mode: stable across runs and machines, and
    # still distinct per golden, so two goldens are never mistaken for one.
    key = zlib.crc32(f"{case.name}/{mode.name}".encode()) % 10**12
    a["id"] = f"00000000-0000-4000-8000-{key:012d}"
    a["hostname"] = "container"
    a["machine_id"] = None
    a["boot_id"] = None
    a["started_at"] = "2000-01-01T00:00:00Z"
    a["finished_at"] = "2000-01-01T00:00:00Z"
    a["duration_ms"] = 0
    a["peak_rss_bytes"] = None
    a["sample_window_ms"] = 0
    a["kernel"] = "golden"
    a["arch"] = "<arch>"
    a["root"] = None

    table = renumber_pids(env)
    for name in list(env["results"]):
        res = env["results"][name]
        res["duration_ms"] = 0
        if name in STRIPPED:
            env["results"][name] = {
                "status": STRIPPED_MARK,
                "error": None,
                "notes": [{
                    "message": f"{name} is not part of this golden: {STRIPPED[name]}. "
                               f"See testdata/golden/README.md.",
                }],
                "duration_ms": 0,
                "data": None,
            }

    procs = ((env["results"].get("processes") or {}).get("data") or {})
    if procs:
        procs["boot_time_unix"] = 0
        for p in procs.get("processes") or []:
            p["pid"] = map_pid(p["pid"], table)
            p["ppid"] = map_pid(p["ppid"], table) if p["ppid"] else 0
            p["pgid"] = map_pid(p["pgid"], table)
            p["sid"] = map_pid(p["sid"], table)
            p["ns_pids"] = [map_pid(x, table) for x in p.get("ns_pids") or []]
            p["start_ticks"] = None
            p["state"] = None

    sockets = ((env["results"].get("network") or {}).get("data") or {}).get("sockets") or []
    for s in sockets:
        if "pid" in s:
            s["pid"] = map_pid(s["pid"], table)
        if "inode" in s:
            s["inode"] = None

    for c in ((env["results"].get("containers") or {}).get("data") or {}).get("containers") or []:
        if c.get("pid") is not None:
            c["pid"] = map_pid(c["pid"], table)

    # The probe audits itself. Its build is the instrument's, not the image's:
    # the toolchain that compiled it differs between a laptop and a CI runner,
    # and pinning it would make every Go release a golden failure. The whole
    # `go` block goes; a Go binary that belongs to the image keeps its own,
    # because that one is the image's fact.
    prov = ((env["results"].get("provenance") or {}).get("data") or {})
    for entry in prov.get("paths") or []:
        if entry.get("path") == "/usr/local/bin/perquisition":
            entry.pop("go", None)

    pkgs = ((env["results"].get("packages") or {}).get("data") or {}).get("packages") or []
    for rec in pkgs:
        if rec.get("arch") is not None:
            rec["arch"] = "<arch>"

    # vpn carries two facts about the *host* kernel: a `sys/module/*` source row
    # is this machine's module presence, and a product detected only that way
    # (installed, never configured) disappears on a host that does not ship it.
    # What stays — configuration, states read from files, instances — is the
    # image's.
    vpn_data = (env["results"].get("vpn") or {}).get("data")
    if vpn_data:
        vpn_data["sources"] = [s for s in (vpn_data.get("sources") or [])
                               if s.get("source") != "sysfs"]
        # proc/net/dev's count includes the kernel's fallback tunnel devices,
        # which every netns has and only a host with their modules shows: host
        # state again. The row (path read, outcome read) stays; the number goes.
        for src in vpn_data.get("sources") or []:
            if src.get("path") == "proc/net/dev":
                src["value"] = None
        vpn_data["technologies"] = [t for t in (vpn_data.get("technologies") or [])
                                    if t.get("configured")]

    return scrub_strings(env, hostname)


def unemulate(env: dict) -> None:
    """Drop the facts an emulated run cannot answer for (see `EMULATED`).

    Applied to *both* the fresh run and the loaded baseline, so the comparison
    simply does not cover them instead of comparing a translator's path with an
    image's. Mutates in place: every caller owns its copy.
    """
    results = env.get("results") or {}

    init_data = (results.get("init") or {}).get("data")
    if isinstance(init_data, dict):
        init_data["pid1_exe"] = None

    for p in ((results.get("processes") or {}).get("data") or {}).get("processes") or []:
        p["exe"] = None
        p["cmdline"] = None

    auditd = results.get("auditd")
    if auditd:
        data = auditd.get("data")
        if isinstance(data, dict):
            data["kernel"] = None
        # The error *is* the kernel verdict, and the netlink note names it. The
        # status stays: `partial` is the same on both sides, and it is the
        # claim worth keeping.
        auditd["error"] = None
        auditd["notes"] = [n for n in auditd.get("notes") or []
                           if "netlink" not in (n.get("message") or "")]

    prov = results.get("provenance")
    if prov:
        data = prov.get("data")
        if isinstance(data, dict):
            data["paths"] = None
            cov = data.get("coverage")
            if isinstance(cov, dict):
                # `surface`, `processes_scanned` and `processes_denied` stay:
                # the process tree is readable under a translator, it is only
                # its exe that lies.
                for key in ("paths", "owned", "unowned", "container_overlay", "managers"):
                    if key in cov:
                        cov[key] = None
        prov["notes"] = [n for n in prov.get("notes") or []
                         if "no package database was consulted"
                         not in (n.get("message") or "")]


def scrub_strings(value, hostname: str | None = None):
    """Replace the run's identifiers wherever they appear in a string.

    A cgroup scope carries the container id, a path can carry the hostname, and
    both are generated per run. Doing this over the whole tree, rather than at
    the fields that are known to carry them, is what keeps the next field from
    leaking a value that changes on every run.
    """
    if isinstance(value, dict):
        return {k: scrub_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_strings(v) for v in value]
    if isinstance(value, str):
        if hostname and hostname in value:
            value = value.replace(hostname, "container")
        value = HEX64.sub("<id>", value)
        value = HEX12.sub("<id>", value)
        return value
    return value


# --- comparison -------------------------------------------------------------

def walk_diff(fresh, golden, path: str, out: list[str], limit: int = 40) -> None:
    if len(out) >= limit:
        return
    if type(fresh) is not type(golden):
        out.append(f"{path}: type {type(fresh).__name__} != {type(golden).__name__}")
        return
    if isinstance(fresh, dict):
        for key in sorted(set(fresh) | set(golden)):
            if key not in fresh:
                out.append(f"{path}.{key}: missing in the new run")
            elif key not in golden:
                out.append(f"{path}.{key}: new field")
            else:
                walk_diff(fresh[key], golden[key], f"{path}.{key}", out, limit)
        return
    if isinstance(fresh, list):
        if len(fresh) != len(golden):
            out.append(f"{path}: {len(fresh)} entries != {len(golden)}")
            return
        for i, (a, b) in enumerate(zip(fresh, golden)):
            walk_diff(a, b, f"{path}[{i}]", out, limit)
        return
    if fresh != golden:
        out.append(f"{path}: {short(fresh)} != {short(golden)}")


def short(v) -> str:
    s = json.dumps(v, ensure_ascii=False)
    return s if len(s) <= 80 else s[:77] + "..."


def unified(fresh: dict, golden: dict, label: str, max_lines: int = 120) -> str:
    a = json.dumps(fresh, indent=1, sort_keys=True, ensure_ascii=False).splitlines()
    b = json.dumps(golden, indent=1, sort_keys=True, ensure_ascii=False).splitlines()
    diff = list(difflib.unified_diff(b, a, fromfile=f"{label} (golden)", tofile=f"{label} (run)", n=1))
    if len(diff) > max_lines:
        diff = diff[:max_lines] + [f"... {len(diff) - max_lines} more diff lines"]
    return "\n".join(diff)


# --- main -------------------------------------------------------------------

def parse_cases(arg: str | None) -> list[Case]:
    if not arg:
        return CASES
    wanted = {c.strip() for c in arg.split(",") if c.strip()}
    known = {c.name for c in CASES}
    unknown = wanted - known
    if unknown:
        raise Failure(f"unknown case(s): {sorted(unknown)}; known: {sorted(known)}")
    return [c for c in CASES if c.name in wanted]


def expand_arches(cases: list[Case], all_platforms: bool) -> list[Case]:
    """One run per architecture a case can run on.

    Every gate that iterates CASES had the same blind spot: `case.goarch` was
    the host's architecture, so an arm64 machine compared five distributions on
    arm64 and none on amd64, while CI compared them on amd64 and none on arm64.
    "Tested on arm64" meant "only on arm64".

    A case that pins a platform is left alone — `archlinux` publishes no arm64
    manifest, so the image decides, not the harness. Every other case runs on
    both, the foreign one under emulation, which is compared but never written:
    `--update` refuses it.
    """
    if not all_platforms:
        return cases
    out: list[Case] = []
    for case in cases:
        if case.platform:
            out.append(case)
            continue
        out.extend(dataclasses.replace(case, platform=f"linux/{arch}") for arch in ARCHES)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true",
                        help="rewrite the golden files instead of comparing")
    parser.add_argument("--case", default=os.environ.get("GOLDEN_CASES"),
                        help="comma-separated case names (default: all)")
    parser.add_argument("--mode", help="comma-separated modes: root,nobody")
    parser.add_argument("--keep", action="store_true", help="keep the raw runs in bin/golden-raw/")
    parser.add_argument("--print-pins", action="store_true",
                        help="print each case's current image digest as `digest=` values to "
                             "paste, then run --update")
    parser.add_argument("--verbose", action="store_true",
                        help="stream the probe's own per-collector progress on stderr")
    parser.add_argument("--native-only", action="store_true",
                        help="compare only this host's architecture; every case runs on both "
                             "by default, the foreign one under emulation")
    parser.add_argument("--strict", action="store_true",
                        help="a case with no baseline for its architecture fails instead of "
                             "being skipped (what CI should pass)")
    parser.add_argument("--platform", help="run every case on this platform "
                        "(e.g. linux/amd64, to check that the goldens are architecture-portable)")
    args = parser.parse_args()

    global VERBOSE
    VERBOSE = args.verbose

    if args.print_pins:
        for case in parse_cases(args.case):
            p = sh(["docker", "buildx", "imagetools", "inspect", case.image])
            digest = ""
            for line in p.stdout.splitlines():
                if line.startswith("Digest:"):
                    digest = line.split()[1]
            print(f'# {case.name}: {case.image}')
            print(f'         digest="{digest}",' if p.returncode == 0 and digest
                  else f'# {case.name}: cannot read the digest ({p.stderr.strip()[:80]})')
        return 0

    try:
        cases = parse_cases(args.case)
        if args.platform:
            cases = [dataclasses.replace(c, platform=args.platform) for c in cases]
        else:
            cases = expand_arches(cases, all_platforms=not args.native_only)
        modes = MODES
        if args.mode:
            wanted = {m.strip() for m in args.mode.split(",")}
            modes = [m for m in MODES if m.name in wanted]
            if not modes:
                raise Failure(f"no mode matches {args.mode!r}")

        global NATIVE_ARCH
        NATIVE_ARCH = docker_arch()
        binaries: dict[str, Path] = {}

        def binary_for(case: Case) -> Path:
            arch = case.goarch
            if arch not in binaries:
                binaries[arch] = build_binary(arch)
            return binaries[arch]

        emulated_arches = sorted({c.goarch for c in cases} - {NATIVE_ARCH})
        say(f"golden: host linux/{NATIVE_ARCH}, {len(cases)} run(s) x {len(modes)} mode(s)")
        if args.native_only:
            say("golden: --native-only: the other architecture is not compared here")
        if emulated_arches and not args.update:
            say(f"golden: linux/{', linux/'.join(emulated_arches)} will be compared under "
                f"emulation — {len(EMULATED)} emulator-mediated fact(s) are not compared "
                f"(named at the end and in testdata/golden/README.md)")

        # Comparing against nothing is not a gate, it is a green run that measured
        # nothing. Fail before pulling a single image, and name the fix — per
        # architecture, because a case whose baseline is missing is as unmeasured
        # as a run with none at all.
        wanted_arches = sorted({c.goarch for c in cases})
        if args.update:
            writable = sorted({c.goarch for c in cases if c.goarch == NATIVE_ARCH})
            if writable:
                say(f"golden: writing baselines under "
                    f"{', '.join('testdata/golden/' + a for a in writable)} — "
                    f"review the diff before committing")
            else:
                say(f"golden: nothing to write: every case here is linux/"
                    f"{'/linux/'.join(wanted_arches)}, and a baseline is written only by a "
                    f"linux/{NATIVE_ARCH} host")
        else:
            missing = [a for a in wanted_arches if not (GOLDEN_DIR / a).is_dir()]
            if missing:
                raise Failure(
                    f"no linux/{' or linux/'.join(missing)} baseline under "
                    f"{GOLDEN_DIR.relative_to(ROOT)}/: there is nothing to compare against.\n"
                    f"  Run `make golden-update` on a linux/{missing[0]} machine to create it, "
                    f"review the diff, and commit testdata/golden/{missing[0]}/.\n"
                    f"  (A baseline is generated on the architecture it describes: an emulated "
                    f"run is compared, never written, because the translator is not that host.)")

        GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
        raw_dir = BIN_DIR / "golden-raw"
        failures: list[str] = []
        diffs: list[tuple[str, str]] = []
        emulated_compared: set[str] = set()

        for case in cases:
            platform = case.platform or f"linux/{case.goarch}"
            emulated = case.goarch != NATIVE_ARCH

            # Decide the architecture before pulling or building anything: an
            # emulated run costs a translator's facts (see EMULATED), `--update`
            # will not write one, and making the operator wait through a pull to
            # learn it is hostile.
            if emulated and args.update:
                say(f"  {case.name:24} not written: a linux/{case.goarch} baseline "
                    f"must come from a linux/{case.goarch} host")
                continue
            if emulated and args.native_only:
                say(f"  {case.name:24} skipped: linux/{case.goarch} needs a "
                    f"linux/{case.goarch} host (drop --native-only to compare it "
                    f"under emulation)")
                continue

            say(f"  {case.name}: {case.ref} ({platform})"
                + (" — emulated" if emulated else ""))
            ensure_image(case)
            tally = image_tally(case)
            if tally is not None:
                say(f"  {case.name}: the image reports {tally} package(s) of its own")
            binary = binary_for(case)
            for mode in modes:
                # The architecture is in the label: a case runs on both now, so
                # "debian-12/root" alone would name two different runs.
                label = f"{case.name}/{case.goarch}/{mode.name}"
                say(f"  {label:30} running as {mode.user} …")
                started = time.monotonic()
                env = run_audit(binary, case, mode)
                elapsed = time.monotonic() - started
                if args.keep:
                    raw_dir.mkdir(parents=True, exist_ok=True)
                    (raw_dir / f"{case.name}-{mode.name}.json").write_text(
                        json.dumps(env, indent=1, sort_keys=True))

                for problem in assert_matrix(env, case, mode, tally):
                    failures.append(f"{label}: {problem}")

                fresh = sanitize(env, case, mode)
                path = GOLDEN_DIR / case.goarch / f"{case.name}-{mode.name}.json"

                if args.update:
                    # git tracks no empty directory, so the architecture's
                    # baseline directory does not exist on a machine that has
                    # never generated one — and Path.write_text does not create
                    # parents. A missing directory is an ordinary condition here
                    # and must not reach the user as a Python traceback.
                    try:
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(json.dumps(fresh, indent=1, sort_keys=True) + "\n")
                    except OSError as exc:
                        raise Failure(f"cannot write {path.relative_to(ROOT)}: {exc}") from exc
                    say(f"  {label:30} updated in {elapsed:.1f}s")
                    continue

                if not path.exists():
                    if args.strict:
                        failures.append(
                            f"{label}: no baseline at {path.relative_to(ROOT)} "
                            f"(run `make golden-update` on a linux/{case.goarch} machine)")
                    else:
                        say(f"  {label:30} skipped in {elapsed:.1f}s: "
                            f"no linux/{case.goarch} baseline")
                    continue
                try:
                    golden = json.loads(path.read_text())
                except OSError as exc:
                    raise Failure(f"cannot read {path.relative_to(ROOT)}: {exc}") from exc
                except json.JSONDecodeError as exc:
                    raise Failure(f"{path.relative_to(ROOT)} is not valid JSON: {exc}; "
                                  f"regenerate it with `make golden-update`") from exc

                # One sentence instead of forty paths when the baseline simply
                # predates the normalisation it is being compared with: that is
                # what a `make golden-update` run with an older checkout looks
                # like from the other side, and no reviewer should have to read
                # a diff to find out.
                stale = [n for n in sorted(STRIPPED)
                         if n in (golden.get("results") or {})
                         and (golden["results"][n] or {}).get("status") != STRIPPED_MARK]
                if stale:
                    failures.append(
                        f"{label}: baseline predates the current normalisation "
                        f"({' '.join(stale)} are not {STRIPPED_MARK} rows): regenerate with "
                        f"`make golden-update` on a linux/{case.goarch} host")
                    continue

                # An emulated run is compared on everything the translator does
                # not mediate. Removing the rest from both sides is what makes
                # the comparison mean "the image, not the transport".
                if emulated:
                    unemulate(fresh)
                    unemulate(golden)
                    emulated_compared.add(case.goarch)

                if fresh == golden:
                    say(f"  {label:30} ok in {elapsed:.1f}s")
                    continue

                found: list[str] = []
                walk_diff(fresh, golden, "envelope", found)
                failures.append(f"{label}: {len(found)} difference(s)")
                diffs.append((label, "\n".join(found) + "\n\n" + unified(fresh, golden, label)))

        if diffs:
            for label, text in diffs:
                print(f"\n=== {label} ===", file=sys.stderr)
                print(text, file=sys.stderr)

        # An emulated `ok` must never read as "the whole baseline was compared":
        # name every fact the translator took out, on both outcomes.
        if emulated_compared:
            arches = ", linux/".join(sorted(emulated_compared))
            print(f"\nemulated: linux/{arches} compared on a linux/{NATIVE_ARCH} host — "
                  f"{len(EMULATED)} emulator-mediated fact(s) not compared:",
                  file=sys.stderr)
            for what, why in EMULATED:
                print(f"  - {what}\n      {why}", file=sys.stderr)
            print("  Everything else is the image's and is compared. A native run of that "
                  "architecture (CI for amd64) covers the gap.", file=sys.stderr)

        if failures:
            print("\ngolden: FAILED", file=sys.stderr)
            for f in failures:
                print(f"  - {f}", file=sys.stderr)
            return 1

        print("golden: ok", file=sys.stderr)
        return 0
    except Failure as exc:
        print(f"golden: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
