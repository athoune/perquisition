#!/usr/bin/env python3
"""Offline equivalence: the same filesystem, audited twice (SPECS.md §11).

    live    one audit of the image, --root unset
    offline the same image exported, mounted read-only, audited with --root

The two runs must agree on every config-level collector, and every runtime
collector must report `offline_mode` on the second one. Nothing here is a
baseline: the gate compares two runs of the same machine, so it has no golden
file to maintain and nothing to re-generate when an image moves.

The classification below was **measured**, not assumed — a run of this gate on
debian:bookworm-slim, and each entry says why the spec allows the difference:

  - EQUIVALENT  answers byte-identical between the two runs;
  - EQUIVALENT ...EXCEPT  identical apart from a path that counts *our own*
    scan of a tree that is not byte-identical to the live one (see below);
  - DIFFERS     legitimately different, with the section that says so. A
    collector missing from all three lists fails the gate: an unclassified
    collector is a hole in the claim, and a new collector must be classified
    here before this gate can speak for it.

    python3 scripts/equivalence.py                     # every case, both modes
    python3 scripts/equivalence.py --case debian-12
    python3 scripts/equivalence.py --verbose
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

import golden as g

# Config-level collectors whose payload must be identical in both runs.
EQUIVALENT = {
    "accounts",
    "ansible",
    "distribution",
    "openrc",
    "packages",
    # `pam` reads files through ctx.Root only — no exec, no /proc, no socket —
    # so the live run and the --root run read the same bytes; this gate is what
    # measures that claim on every run.
    "pam",
    # `ssh` is the same shape: sshd_config and its includes, a stat of the
    # host keys and the one .pub line, never the private bytes, never an
    # exec — §6.25's "one of the few questions this tool can ask of an image
    # that never booted". A host key's owner is a stat, and the same tree
    # answers it identically both ways.
    "ssh",
    # `etcd` and `consul` are the same shape: the ladder, the declaration files
    # and the data-directory Stats all go through ctx.Root, with no exec, no
    # /proc and no socket — §6.26 publishes a declaration and the *shape* of a
    # member directory, §6.27 a declaration and the service catalogue the files
    # register. The live and the exported tree answer the same bytes.
    "etcd",
    "consul",
    # `vault` too: the config files, the listener TLS material (a Stat) and the
    # data directory's shape all go through ctx.Root, and §6.29 refuses to run
    # the binary at all — `vault status` is the API under another name. §6.29's
    # own sentence: "an image answers it completely, including a data directory
    # captured with the image".
    "vault",
    # `nomad` is the same shape again: the one-directory ladder, the named blocks
    # and the data directory's Stats and one bounded count all go through
    # ctx.Root, with no exec, no /proc and no socket (§6.28: "RuntimeOnly: false —
    # the whole answer is file reads"). An exported image answers it completely.
    "nomad",
    "selinux",
    "sudo",
    "systemd",
    "vhosts",
    # `observability` is the same shape again, and the collector with the most
    # to lose from the claim: every field it publishes is a declaration read
    # through ctx.Root — the ladder, the seven grammar packages, the Stat behind
    # `inputs[].exists`, the glob count behind `inputs[].matches` — with no exec,
    # no /proc and no socket (§6.30's `RuntimeOnly: false`). What an agent is
    # doing right now is not this collector's question, and §6.30 says so in its
    # own words: "In `--root` mode it answers completely, `exists` included
    # wherever the image carries the path." That is the claim this gate measures
    # on every run.
    "observability",
}

# One path inside an otherwise-equivalent collector: `ansible.scan_budget`
# counts *our* walk of the tree, and the exported rootfs is not byte-identical
# to the live one. Measured on debian:12 — `/etc/mtab -> /proc/mounts` resolves
# on a host and dangles in an exported image, so the live run scans one file
# more (111 vs 110) and prunes one fewer (2 vs 3). The answer itself
# (confidence, signals, markers) is unchanged, which is what "equivalent" means.
EQUIVALENT_EXCEPT = {
    "ansible": ("scan_budget",
                ("/etc/mtab -> /proc/mounts resolves live and dangles in an exported "
                "image: our own scan counter, not the collector's answer")),
}

# Non-runtime collectors that are expected to differ, each with the section
# that authorises the difference.
DIFFERS = {
    "auditd": "§6.24: the declared policy is /etc/audit's and answers identically; "
              "the kernel state is the host's — /proc/cmdline describes the boot the "
              "image never had, and offline the block publishes outcome=offline "
              "with the note instead of a value",
    "containers": "§6.18: an image carries no running container — the live run "
                  "inventories this host's, --root reports an empty list with a note",
    "init": "§5/§4: --root has no /proc, so pid1 and pid1_exe are null and the "
            "verdict degrades to partial with offline_mode",
    "provenance": "§6.21: the live surface is the process tree, the offline one is "
                  "a walk of the out-of-distro roots",
    "supervisors": "§6.19: presence markers are runtime state — offline, observed is "
                   "unknown on every row and no tmux or screen row is published",
    "vpn": "§6.15: the configuration answers and the state does not; the kernel "
           "module and the interface table are the host's",
}


class Failure(Exception):
    pass


def say(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    # check=False is explicit, as in golden.py: every caller inspects
    # returncode itself, and a CalledProcessError raised here would discard
    # the stderr this gate builds its failure message from.
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


# --- runs ------------------------------------------------------------------

def runtime_only(binary, case: g.Case) -> dict[str, str]:
    """Parse --list-collectors: which collectors the engine skips offline.

    The binary is the source of truth — the AGENTS table and the engine could
    drift from each other, and this gate must not. It is a *linux* binary: the
    question is asked in a container like every other run, never on the host
    (where the harness runs on macOS too).
    """
    p = run([
        "docker", "run", "--rm", "--network=none", "--read-only",
        "--platform", case.platform or f"linux/{case.goarch}",
        "-v", f"{binary}:/usr/local/bin/perquisition:ro",
        case.ref,
        "/usr/local/bin/perquisition", "--list-collectors",
    ])
    if p.returncode != 0:
        raise Failure("--list-collectors failed:\n" + p.stderr.strip()[:400])
    out: dict[str, str] = {}
    for line in p.stdout.splitlines()[1:]:
        fields = line.split(None, 4)
        if len(fields) >= 4:
            out[fields[0]] = fields[3]
    if not out:
        raise Failure("--list-collectors printed no collector")
    return out


def run_live(binary, case: g.Case, mode: g.Mode) -> dict:
    return g.run_audit(binary, case, mode)


def offline_container(case: g.Case, binary) -> str:
    """One container whose filesystem we audit with --root, built like a real image.

    Why not a host-side `docker export | tar -x` and a bind mount (the obvious
    design, and what a first attempt did): Docker Desktop maps the ownership of
    a bind-mounted file *onto the reader*, so a 0640 `/etc/shadow` extracted as
    the host user shows up as `nobody:nogroup` inside a container running as
    65534 — and the non-root audit reads a file a real image would refuse. That
    is not the offline mode lying; it is the fixture.

    So nothing ever leaves the container: `docker export` of this same
    container's own (image) filesystem, piped back in through `docker exec`, and
    untarred by root inside its uid namespace — root-owned, image modes, no
    host file, no ownership mapping. The container stays up so both modes audit
    the *same* bytes.
    """
    created = run([
        "docker", "run", "-d", "--network=none",
        "--platform", case.platform or f"linux/{case.goarch}",
        "-v", f"{binary}:/usr/local/bin/perquisition:ro",
        case.ref, "sleep", "3600",
    ])
    if created.returncode != 0:
        raise Failure(f"cannot start the inspection container: {created.stderr.strip()[:300]}")
    cid = created.stdout.strip()
    export = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
    assert export.stdout is not None
    untar = subprocess.run(
        ["docker", "exec", "-i", cid, "sh", "-c",
         "mkdir -p /mnt/image && tar -x -C /mnt/image"],
        stdin=export.stdout, capture_output=True, check=False)
    export.stdout.close()
    if export.wait() != 0 or untar.returncode != 0:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)
        raise Failure(f"building /mnt/image in {case.name}: "
                      f"{untar.stderr.decode().strip()[:400]}")
    probe = run(["docker", "exec", cid, "sh", "-c", "test -d /mnt/image/etc"])
    if probe.returncode != 0:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)
        raise Failure(f"{case.name}: /mnt/image has no etc/, the export is not a root filesystem")
    return cid


def run_offline(cid: str, case: g.Case, mode: g.Mode) -> dict:
    """Audit /mnt/image inside the container, as root and as the unprivileged
    user — the same tree, the same image, two verdicts."""
    cmd = ["docker", "exec"]
    if not mode.user.startswith("0:"):
        cmd += ["--user", mode.user]
    cmd += [cid, "/usr/local/bin/perquisition", "--root", "/mnt/image", "--sample", "0"]
    if g.VERBOSE:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=False)
    else:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if p.returncode != 0:
        tail = "\n".join((p.stderr or "").strip().splitlines()[-10:])
        raise Failure(f"offline audit ({mode.name}) in {case.name}:\n{tail}")
    return json.loads(p.stdout)


# --- comparison ------------------------------------------------------------

def without_exceptions(env: dict) -> dict:
    out = json.loads(json.dumps(env))
    for name, (path, _reason) in EQUIVALENT_EXCEPT.items():
        node = (out.get("results", {}).get(name) or {}).get("data")
        if isinstance(node, dict):
            node.pop(path, None)
    return out


def first_diff(a, b, path: str) -> str | None:
    if type(a) is not type(b):
        return f"{path}: {type(a).__name__} != {type(b).__name__}"
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                return f"{path}.{k}: absent from the live run"
            if k not in b:
                return f"{path}.{k}: absent from the offline run"
            d = first_diff(a[k], b[k], f"{path}.{k}")
            if d:
                return d
        return None
    if isinstance(a, list):
        if len(a) != len(b):
            return f"{path}: {len(a)} vs {len(b)} entries"
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_diff(x, y, f"{path}[{i}]")
            if d:
                return d
        return None
    if a != b:
        return f"{path}: {a!r} != {b!r}"
    return None


def check(case, mode, live: dict, offline: dict, cols: dict[str, str]) -> list[str]:
    problems: list[str] = []
    label = f"{case.name}/{case.goarch}/{mode.name}"
    results, off = live["results"], offline["results"]

    runtime = {name for name, column in cols.items() if column == "skipped"}
    if not runtime:
        problems.append(f"{label}: --list-collectors reports no offline-skipped collector")
        return problems

    # 1. what is a "runtime" collector here? The binary says it in two places,
    # and they do not always agree: the engine skips what Meta marks
    # RuntimeOnly, while a collector may refuse --root itself (apparmor says
    # `runs` in --list-collectors and answers offline_mode; init says `runs`
    # and degrades to partial with the same code). Both are runtime answers, and
    # neither carries a payload this gate may compare.
    self_skipped = {name for name, r in off.items()
                    if (r.get("error") or {}).get("code") == "offline_mode"}
    runtime_set = runtime | self_skipped

    for name in sorted(runtime):
        # The engine's own set: a collector declared skipped must say so.
        r = off.get(name)
        if r is None:
            problems.append(f"{label}: {name} missing from the offline run")
            continue
        code = (r.get("error") or {}).get("code")
        if r.get("status") != "skipped" or code != "offline_mode":
            problems.append(
                f"{label}: {name} is {r.get('status')}/{code} offline, want "
                f"skipped/offline_mode — a runtime collector must say what it did not do")

    for name in sorted(runtime_set):
        lres = results.get(name) or {}
        if (lres.get("error") or {}).get("code") == "offline_mode":
            problems.append(f"{label}: {name} reported offline_mode in the *live* run")

    # 2. classification coverage: an unclassified collector is a hole
    classified = EQUIVALENT | set(DIFFERS)
    for name in sorted(results):
        if name in runtime_set:
            continue
        if name not in classified:
            problems.append(
                f"{label}: {name} is not classified — add it to EQUIVALENT (must agree) "
                f"or to DIFFERS (with the section that allows the difference)")
            continue

        if name in DIFFERS:
            continue

        # 3. equivalence: the answer must be the same answer
        a, b = without_exceptions(live), without_exceptions(offline)
        la, lb = a["results"][name], b["results"][name]
        if la.get("status") != lb.get("status") or \
                (la.get("error") or {}).get("code") != (lb.get("error") or {}).get("code"):
            problems.append(
                f"{label}: {name} is {la.get('status')}/{(la.get('error') or {}).get('code')} live "
                f"and {lb.get('status')}/{(lb.get('error') or {}).get('code')} offline: "
                f"the two runs must report the same verdict")
            continue
        d = first_diff(la.get("data"), lb.get("data"), name)
        if d:
            problems.append(
                f"{label}: {name} disagrees between live and --root: {d}\n"
                f"    (if the difference is the spec's doing, move {name} to DIFFERS "
                f"and quote the section; if it is our own scan, name the path in "
                f"EQUIVALENT_EXCEPT)")
    return problems


# --- main ------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--case", default=os.environ.get("GOLDEN_CASES"),
                        help="comma-separated case names (default: all)")
    parser.add_argument("--verbose", action="store_true",
                        help="stream the probe's own per-collector progress")
    parser.add_argument("--native-only", action="store_true",
                        help="compare only this host's architecture; every case runs on both "
                             "by default, the foreign one under emulation")
    parser.add_argument("--keep", action="store_true",
                        help="keep the inspection container alive after the run — kept "
                             "anyway after a failure, for looking at")
    args = parser.parse_args()
    g.VERBOSE = args.verbose

    try:
        g.NATIVE_ARCH = g.docker_arch()
        cases = g.expand_arches(g.parse_cases(args.case),
                                all_platforms=not args.native_only)
        binaries: dict[str, object] = {}

        def binary_for(case: g.Case):
            arch = case.goarch
            if arch not in binaries:
                say(f"  building linux/{arch}")
                binaries[arch] = g.build_binary(arch)
            return binaries[arch]

        g.ensure_image(cases[0])
        cols = runtime_only(binary_for(cases[0]), cases[0])
        say(f"equivalence: {len(cases)} case(s) x {len(g.MODES)} mode(s), "
            f"{len(EQUIVALENT)} equivalent, {len(DIFFERS)} expected to differ, "
            f"{sum(1 for v in cols.values() if v == 'skipped')} runtime collectors")

        failures: list[str] = []
        for case in cases:
            binary = binary_for(case)
            g.ensure_image(case)
            say(f"  {case.name}: building /mnt/image inside a container")
            cid = offline_container(case, binary)
            case_failed = False
            try:
                for mode in g.MODES:
                    label = f"{case.name}/{case.goarch}/{mode.name}"
                    started = time.monotonic()
                    live = run_live(binary, case, mode)
                    offline = run_offline(cid, case, mode)
                    problems = check(case, mode, live, offline, cols)
                    failures.extend(problems)
                    case_failed = case_failed or bool(problems)
                    say(f"  {label:24} {'FAILED' if problems else 'ok'} "
                        f"in {time.monotonic() - started:.1f}s")
            except Exception:
                case_failed = True  # an exception keeps the container: it is the evidence
                raise
            finally:
                if case_failed or args.keep:
                    say(f"  {case.name}: container kept for inspection — "
                        f"`docker exec {cid[:12]} sh` (docker rm -f {cid[:12]} to drop)")
                else:
                    run(["docker", "rm", "-f", cid])

        if failures:
            say("\nequivalence: FAILED")
            for f in failures:
                say(f"  - {f}")
            return 1
        say("equivalence: ok")
        return 0
    except Failure as exc:
        say(f"equivalence: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
