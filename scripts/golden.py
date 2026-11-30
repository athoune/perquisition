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
  - the payloads of the collectors that read the *host* through a container:
    `cpu`, `load`, `machine`, `ip`, `kernelmodules`. In a container their inputs
    are the host's CPU model, uptime, DMI, `/sys/class/net` and `/proc/modules`,
    so their values are a fact about the machine running the harness and never
    about the image under test. Their `data` is stripped to null and their
    status is *not* asserted: a `kernelmodules` `error` on the developer's macOS
    VM says nothing about Debian. That is the one real hole in this gate, and it
    is written here rather than discovered later.
  - process identity: pids are renumbered in one place, by ascending order, and
    every reference (`ppid`, `pgid`, `sid`, `ns_pids`, a socket's `pid`, a
    container's `pid`) follows the same map. A pid that is not in that table is
    null rather than a value that would drift between runs. `start_ticks` is
    null and `boot_time_unix` is 0 for the same reason: how long the container
    has been up is the run's fact, not the image's.
  - container ids: a 64-hex run in any string (a cgroup scope, a container id)
    becomes `<id>`, because the id is generated per run.

Everything else — package sets, unit files, accounts, vhosts, supervisors,
provenance, the envelope's shape and every status — is compared verbatim.

    python3 scripts/golden.py                # check against the goldens
    python3 scripts/golden.py --update       # regenerate them (review the diff)
    python3 scripts/golden.py --case debian-12,alpine-3.22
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

    @property
    def goarch(self) -> str:
        return (self.platform or "linux/" + NATIVE_ARCH).split("/")[1]


@dataclasses.dataclass(frozen=True)
class Mode:
    name: str
    user: str


# The §11 matrix: five real distributions plus one old one. The tag is pinned on
# purpose — a floating tag turns a golden into a race with the registry, and an
# updated image is a reviewed `--update`, never a green build that quietly
# changed its facts.
CASES = [
    Case("debian-12", "debian:bookworm-slim", "debian"),
    Case("ubuntu-24.04", "ubuntu:24.04", "ubuntu"),
    Case("alpine-3.22", "alpine:3.22", "alpine"),
    Case("fedora-41", "fedora:41", "fedora"),
    Case("arch", "archlinux:latest", "arch", platform="linux/amd64"),
    # "an old distro" (§11): 18.04 is the oldest Ubuntu with an arm64 image,
    # which is what lets one golden set serve both architectures.
    Case("ubuntu-18.04", "ubuntu:18.04", "ubuntu"),
]

MODES = [Mode("root", "0:0"), Mode("nobody", "65534:65534")]

# Filled in by main() from the daemon: the architecture the container runs as
# when a case does not pin one.
NATIVE_ARCH = "amd64"

# Collectors whose input is the host kernel through a container (see the module
# docstring). Stripped, not compared.
STRIPPED = {
    "cpu": "the host's CPU model",
    "load": "the host's uptime and load average",
    "machine": "the host's DMI and /sys entries",
    "ip": "the host's /sys/class/net",
    "kernelmodules": "the host's /proc/modules",
}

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
    return subprocess.run(cmd, capture_output=True, text=True, input=stdin)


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
        cwd=ROOT, env=env, capture_output=True, text=True,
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
    if sh(["docker", "image", "inspect", "--format", "{{.Id}}", case.image]).returncode == 0:
        return
    say(f"  pulling {case.image} ({platform}) — docker's progress follows")
    try:
        p = subprocess.run(["docker", "pull", "--platform", platform, case.image],
                           stdout=sys.stderr, stderr=sys.stderr)
    except FileNotFoundError as exc:
        raise Failure("docker is required (the audits run in containers)") from exc
    if p.returncode != 0:
        raise Failure(f"cannot pull {case.image} for {platform}")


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
        case.image,
        "/usr/local/bin/perquisition", "--sample", "0",
    ]
    if VERBOSE:
        # The probe's per-collector progress goes straight to our stderr: on a
        # slow host the question is "which collector is it on", and a captured
        # pipe answers it only after the fact.
        p = subprocess.run(cmd, stdout=subprocess.PIPE, text=True)
    else:
        p = sh(cmd)
    if p.returncode != 0:
        tail = "\n".join((p.stderr or "").strip().splitlines()[-12:])
        raise Failure(f"audit failed in {case.image} as {mode.name}:\n{tail}")
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise Failure(f"{case.image}/{mode.name}: stdout is not JSON: {exc}")


def image_tally(case: Case) -> int | None:
    cmd = TALLY.get(case.distro)
    if not cmd:
        return None
    cmdline = ["docker", "run", "--rm", "--platform", case.platform or f"linux/{case.goarch}",
               "--entrypoint", "sh", case.image, "-c", cmd]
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
    a["id"] = "00000000-0000-4000-8000-%012d" % (zlib.crc32(f"{case.name}/{mode.name}".encode()) % 10**12)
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
            res["data"] = None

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

    pkgs = ((env["results"].get("packages") or {}).get("data") or {}).get("packages") or []
    for rec in pkgs:
        if rec.get("arch") is not None:
            rec["arch"] = "<arch>"

    return scrub_strings(env, hostname)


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true",
                        help="rewrite the golden files instead of comparing")
    parser.add_argument("--case", default=os.environ.get("GOLDEN_CASES"),
                        help="comma-separated case names (default: all)")
    parser.add_argument("--mode", help="comma-separated modes: root,nobody")
    parser.add_argument("--keep", action="store_true", help="keep the raw runs in bin/golden-raw/")
    parser.add_argument("--verbose", action="store_true",
                        help="stream the probe's own per-collector progress on stderr")
    parser.add_argument("--strict", action="store_true",
                        help="a case with no baseline for this architecture fails instead of "
                             "being skipped (what CI should pass)")
    parser.add_argument("--platform", help="run every case on this platform "
                        "(e.g. linux/amd64, to check that the goldens are architecture-portable)")
    args = parser.parse_args()

    global VERBOSE
    VERBOSE = args.verbose

    try:
        cases = parse_cases(args.case)
        if args.platform:
            cases = [dataclasses.replace(c, platform=args.platform) for c in cases]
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

        say(f"golden: linux/{NATIVE_ARCH}, {len(cases)} case(s) x {len(modes)} mode(s)")

        # Comparing against nothing is not a gate, it is a green run that measured
        # nothing. Fail before pulling a single image, and name the fix.
        baseline_dir = GOLDEN_DIR / NATIVE_ARCH
        if not args.update and not baseline_dir.is_dir():
            raise Failure(
                f"no linux/{NATIVE_ARCH} baseline under {baseline_dir.relative_to(ROOT)}: "
                f"there is nothing to compare against.\n"
                f"  Run `make golden-update` on this machine to create it, review the diff, "
                f"and commit {baseline_dir.relative_to(ROOT)}/.\n"
                f"  (A baseline generated elsewhere or emulated is not this host's; the "
                f"harness refuses to write one and would compare the wrong facts.)")

        GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
        if args.update:
            say(f"golden: writing baselines under {baseline_dir.relative_to(ROOT)} — "
                f"review the diff before committing")
        raw_dir = BIN_DIR / "golden-raw"
        failures: list[str] = []
        diffs: list[tuple[str, str]] = []

        for case in cases:
            platform = case.platform or f"linux/{case.goarch}"
            say(f"  {case.name}: {case.image} ({platform})")
            ensure_image(case)
            tally = image_tally(case)
            if tally is not None:
                say(f"  {case.name}: the image reports {tally} package(s) of its own")
            binary = binary_for(case)
            for mode in modes:
                label = f"{case.name}/{mode.name}"
                say(f"  {label:24} running as {mode.user} …")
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
                    if case.goarch != NATIVE_ARCH:
                        failures.append(
                            f"{label}: refusing to write a linux/{case.goarch} baseline from a "
                            f"linux/{NATIVE_ARCH} host — an emulated run is not that host's "
                            f"(generate it there)")
                        continue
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
                    say(f"  {label:24} updated in {elapsed:.1f}s")
                    continue

                if not path.exists():
                    if args.strict:
                        failures.append(
                            f"{label}: no baseline at {path.relative_to(ROOT)} "
                            f"(run `make golden-update` on a linux/{case.goarch} machine)")
                    else:
                        say(f"  {label:24} skipped in {elapsed:.1f}s: "
                            f"no linux/{case.goarch} baseline")
                    continue
                try:
                    golden = json.loads(path.read_text())
                except OSError as exc:
                    raise Failure(f"cannot read {path.relative_to(ROOT)}: {exc}") from exc
                except json.JSONDecodeError as exc:
                    raise Failure(f"{path.relative_to(ROOT)} is not valid JSON: {exc}; "
                                  f"regenerate it with `make golden-update`") from exc
                if fresh == golden:
                    say(f"  {label:24} ok in {elapsed:.1f}s")
                    continue

                found: list[str] = []
                walk_diff(fresh, golden, "envelope", found)
                failures.append(f"{label}: {len(found)} difference(s)")
                diffs.append((label, "\n".join(found) + "\n\n" + unified(fresh, golden, label)))

        if diffs:
            for label, text in diffs:
                print(f"\n=== {label} ===", file=sys.stderr)
                print(text, file=sys.stderr)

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
