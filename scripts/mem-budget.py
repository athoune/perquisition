#!/usr/bin/env python3
"""Memory budget: the full audit inside `docker run --memory=256m` (§11, §4).

Three claims, and the middle one is the reason this gate exists:

  1. the process is never OOM-killed (the container's own verdict, read from
     `docker inspect .State.OOMKilled` rather than inferred from an exit code);
  2. `audit.peak_rss_bytes` **exists** — a null is not "within budget". It was
     null on every Linux host until 2026-11-27, because `VmHWM` is printed as
     `12345 kB` and the unit suffix made the parse fail: a gate that would have
     passed by measuring nothing;
  3. that peak is under the limit the container was given.

The measurement is taken on the raw envelope (the golden harness normalises
`peak_rss_bytes` away — there it is the run's fact, here it is the point).

    python3 scripts/mem-budget.py                 # every case, both modes
    python3 scripts/mem-budget.py --case alpine-3.22
    python3 scripts/mem-budget.py --limit 128     # try a tighter ceiling
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

import golden as g

LIMIT = 256 * 1024 * 1024


class Failure(Exception):
    pass


def say(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    # check=False stated: every caller inspects returncode and keeps stderr.
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def audit_under_limit(binary, case: g.Case, mode: g.Mode, limit: int, seq: int):
    """Run one audit under a hard memory ceiling.

    Detached, because the container's own verdict is the evidence: with `--rm`
    an OOM kill destroys the only witness, and 137 is an exit code we would be
    *interpreting*. `docker inspect .State.OOMKilled` is what the daemon says.
    """
    name = f"pq-mem-{os.getpid()}-{seq}"
    cmd = [
        "docker", "run", "-d", "--name", name,
        f"--memory={limit}", f"--memory-swap={limit}",
        "--network=none", "--read-only",
        "--platform", case.platform or f"linux/{case.goarch}",
        "-v", f"{binary}:/usr/local/bin/perquisition:ro",
        "--user", mode.user,
        case.ref,
        "/usr/local/bin/perquisition", "--sample", "0",
    ]
    started = run(cmd)
    if started.returncode != 0:
        # `--memory-swap` is refused on a daemon without swap accounting; the
        # limit itself still applies, and saying why beats a traceback.
        if "--memory-swap" in started.stderr:
            say(f"  note: daemon refused --memory-swap ({started.stderr.strip()[:80]}), "
                f"relying on --memory alone")
            cmd = [c for c in cmd if not c.startswith("--memory-swap")]
            started = run(cmd)
        if started.returncode != 0:
            raise Failure(f"docker run for {case.name}: {started.stderr.strip()[:300]}")

    try:
        run(["docker", "wait", name])                      # blocks until exit
        logs = run(["docker", "logs", name])
        info = run(["docker", "inspect",
                    "-f", "{{.State.OOMKilled}} {{.State.ExitCode}}", name])
        fields = info.stdout.split()
        oom = fields and fields[0].lower() == "true"
        exit_code = int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else -1
    finally:
        run(["docker", "rm", "-f", name])

    if oom:
        raise Failure(f"{case.name}/{mode.name}: OOM-killed under a {limit}-byte limit")
    if exit_code != 0:
        raise Failure(
            f"{case.name}/{mode.name}: the probe exited {exit_code}\n"
            + "\n".join(logs.stderr.strip().splitlines()[-6:]))
    if not logs.stdout.strip():
        raise Failure(f"{case.name}/{mode.name}: no JSON on stdout")
    return json.loads(logs.stdout), oom


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--case", default=os.environ.get("GOLDEN_CASES"),
                        help="comma-separated case names (default: all)")
    parser.add_argument("--limit", type=int, default=256,
                        help="memory ceiling in MiB (default: 256, the §4 number)")
    parser.add_argument("--native-only", action="store_true",
                        help="measure only this host's architecture; every case runs on both "
                             "by default, the foreign one under emulation")
    parser.add_argument("--verbose", action="store_true",
                        help="stream the probe's own per-collector progress")
    args = parser.parse_args()
    g.VERBOSE = args.verbose
    limit = args.limit * 1024 * 1024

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

        say(f"mem-budget: {len(cases)} case(s) x {len(g.MODES)} mode(s) under "
            f"{args.limit} MiB")

        failures: list[str] = []
        seq = 0
        for case in cases:
            binary = binary_for(case)
            g.ensure_image(case)
            for mode in g.MODES:
                label = f"{case.name}/{case.goarch}/{mode.name}"
                started = time.monotonic()
                env, oom = audit_under_limit(binary, case, mode, limit, seq)
                seq += 1
                problems: list[str] = []

                if oom:
                    problems.append("the container was OOM-killed inside the limit")

                peak = (env.get("audit") or {}).get("peak_rss_bytes")
                if peak is None:
                    problems.append(
                        "audit.peak_rss_bytes is null: the gate would be passing "
                        "without having measured anything (§11's own rule)")
                elif peak >= limit:
                    problems.append(
                        f"peak_rss_bytes {peak} is not below the {limit}-byte limit")

                # The other half of the ceiling: the probe's own insurance policy
                # (§4 sets a 200 MiB soft limit) must be visible in the number.
                elif peak == 0:
                    problems.append("peak_rss_bytes is 0: a process with no RSS is not a run")

                failures.extend(f"{label}: {p}" for p in problems)
                detail = "" if peak is None else f"peak={peak / (1024 * 1024):.1f} MiB"
                say(f"  {label:24} {'FAILED' if problems else 'ok'} "
                    f"in {time.monotonic() - started:.1f}s {detail}")

        if failures:
            say("\nmem-budget: FAILED")
            for f in failures:
                say(f"  - {f}")
            return 1
        say("mem-budget: ok")
        return 0
    except Failure as exc:
        say(f"mem-budget: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
