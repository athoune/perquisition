#!/usr/bin/env python3
"""The systemd contract of §11: the rule, the exceptions, the inventory cells.

A systemd container (privileged, cgroup writable), four fixture units that
exist to be judged one way or another, and assertions on the cells §11 names:

    pq-failed.service   enabled, Type=simple, /bin/false → in failed[] AND a
                        should_run violation (the "deliberately failed unit"
                        the rule exists for)
    pq-crash.service    Restart=always, no rate limit → a violation, because
                        §6.1 says a unit the manager is restarting is the most
                        common real failure (§13 finding 1: `auto-restart` is
                        a violation whatever its unit-file state says). The
                        harness waits for `SubState=auto-restart` before it
                        runs the probe, so the sample cannot miss the state
    pq-tick.service     enabled, inactive, its .timer active and never firing →
                        NOT a violation (§13 finding 2: activation, not a
                        stopped daemon)
    pq-echo.service     disabled (never enabled) and active with main_pid null →
                        the socket-activated cell, plus its `triggers[]` row:
                        the socket that starts it, with its decoded listeners
    pq-tick.timer       in `triggers[]` with no `listens` key at all — a timer
                        that listens is not a fact about a timer
    pq-long.service     active, so it owns a pid and a cgroup: control_group is
                        its own slice path and not the service file's

Two of these cells are also the regression test of `parseShow`'s attribution:
systemd prints MainPID and ControlGroup *before* Id= (systemd 252), and the
parser used to credit them to the previous unit — pq-long published null while
pq-failed published pq-long's pid.

    python3 scripts/systemd-contract.py
    python3 scripts/systemd-contract.py --verbose
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

import golden as g

# The image: the pinned debian of the golden cases, plus systemd. The base is
# shared with every other gate so a digest bump moves all of them together.
DOCKERFILE = """FROM {base}
RUN apt-get update -qq \\
    && apt-get install -y --no-install-recommends systemd dbus >/dev/null \\
    && rm -rf /var/lib/apt/lists/* \\
    && test -x /lib/systemd/systemd
"""

UNITS = {
    # §6.1's rule: enabled + not running + not excused.
    "pq-failed.service": """[Unit]
Description=deliberately failing unit
[Service]
Type=simple
ExecStart=/bin/false
[Install]
WantedBy=multi-user.target
""",
    # §13 finding 1: a unit the manager is restarting. RestartSec is 30, not 1:
    # the unit spends that long in activating/auto-restart — the substate the
    # assertion is about — so the probe cannot sample the microsecond it spends
    # `active` between two attempts. The wait below turns that into a stated
    # precondition rather than a window to be lucky about.
    "pq-crash.service": """[Unit]
Description=crash looping unit
[Service]
Type=simple
ExecStart=/bin/false
Restart=always
RestartSec=30
StartLimitIntervalSec=0
[Install]
WantedBy=multi-user.target
""",
    # §13 finding 2: enabled and inactive, but its timer is the excuse.
    "pq-tick.service": """[Unit]
Description=oneshot with an active timer
[Service]
Type=oneshot
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
""",
    "pq-tick.timer": """[Unit]
Description=never fires
[Timer]
OnCalendar=2099-01-01 00:00:00
[Install]
WantedBy=timers.target
""",
    # Disabled (never enabled) + active + no process: §11's socket cell.
    # Two details the gate itself caught when they were missing: a plain oneshot
    # falls back to `inactive (dead)` the moment it finishes — RemainAfterExit
    # is what leaves it `active (exited)` with MainPID 0 — and
    # StandardInput=socket would need a client on the socket to reach that state
    # at all, which is not what the cell asserts.
    "pq-echo.service": """[Unit]
Description=socket activated service
[Service]
Type=oneshot
ExecStart=/bin/true
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
""",
    "pq-echo.socket": """[Unit]
Description=listens on a unix socket
[Socket]
ListenStream=/tmp/pq-echo.sock
[Install]
WantedBy=sockets.target
""",
    # The unit that runs: the only one with a pid and a slice to publish.
    "pq-long.service": """[Unit]
Description=long running inventory example
[Service]
Type=simple
ExecStart=/bin/sleep 600
[Install]
WantedBy=multi-user.target
""",
}

SETUP = """
set -e
cd /etc/systemd/system
systemctl daemon-reload
systemctl enable pq-failed.service pq-crash.service pq-tick.service >/dev/null
systemctl enable --now pq-tick.timer pq-echo.socket pq-long.service >/dev/null
systemctl start pq-failed.service pq-crash.service pq-echo.service >/dev/null || true
sleep 2
"""


class Failure(Exception):
    pass


def say(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run(cmd: list[str], input: str | None = None) -> subprocess.CompletedProcess:
    # check=False stated: every caller inspects returncode (see golden.py).
    return subprocess.run(cmd, capture_output=True, text=True, check=False,
                          input=input)


def build_image(base: str) -> None:
    # The Dockerfile goes to a temporary directory: `docker build` refuses stdin
    # for both the file and the context, and the context (an empty directory)
    # costs nothing to transfer.
    # The image is a cache, not an input: rebuilding it costs an apt
    # transaction, and the pinned base digest already decides when it changes.
    tag = f"pq-systemd:{base.split('@')[-1][-12:]}"
    for candidate in (tag, "pq-systemd:test"):
        if run(["docker", "image", "inspect", candidate]).returncode == 0:
            say(f"  {candidate} already built")
            ensure_tag(tag)
            return
    with tempfile.TemporaryDirectory() as tmp:
        dockerfile = os.path.join(tmp, "Dockerfile")
        with open(dockerfile, "w") as fh:
            fh.write(DOCKERFILE.format(base=base))
        p = run(["docker", "build", "-q", "-t", tag, "-f", dockerfile, tmp])
    if p.returncode != 0:
        raise Failure(f"building the systemd image: {p.stderr.strip()[:400]}")
    ensure_tag(tag)


def ensure_tag(tag: str) -> None:
    """Both names for the same image: the run refers to the stable one."""
    if run(["docker", "image", "inspect", "pq-systemd:test"]).returncode != 0:
        run(["docker", "tag", tag, "pq-systemd:test"])


def boot(binary) -> str:
    """Start systemd as PID 1 and wait for the manager to answer.

    Two flags matter and only one of them works everywhere:

      - `--cgroupns=host` is what lets systemd *see* a cgroup tree on cgroup v2.
        Without it the manager starts but never reaches running/degraded on a
        Docker Engine host (the CI runner did exactly that for 90s); Docker
        Desktop happens to boot without it, which is why a local green run is
        not evidence. A daemon that refuses the flag gets a retry without it,
        reported — the old-daemon case, not the normal one.
      - `--tmpfs /run` and `/run/lock` are how a real boot sees those
        directories: systemd writes its manager socket there, and the image's
        /run is an empty directory it would otherwise share with everything
        else the container does.
      - `container=docker` is the environment variable systemd reads to know it
        is in a container rather than a chroot. Omitted, a Docker Engine host
        can stay in `starting` until the timeout while a Docker Desktop boot
        succeeds — the local green run that hid the CI failure.
    """
    name = f"pq-sysd-{os.getpid()}"
    common = [
        "docker", "run", "-d", "--name", name, "--privileged",
        "--cgroupns=host",
        "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
        "--tmpfs", "/run", "--tmpfs", "/run/lock",
        # systemd reads this to know it is a container rather than a chroot:
        # without it a Docker Engine host can sit in `starting` forever, while
        # Docker Desktop boots anyway (which is how a local green run lied).
        "-e", "container=docker",
        "--network=none",
        "-v", f"{binary}:/usr/local/bin/perquisition:ro",
        "pq-systemd:test", "/lib/systemd/systemd",
    ]
    p = run(common)
    if p.returncode != 0 and "--cgroupns" in p.stderr:
        say("  note: the daemon refused --cgroupns=host, booting without it")
        common[4:5] = []
        p = run(common)
    if p.returncode != 0:
        raise Failure(f"starting systemd: {p.stderr.strip()[:400]}")

    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        st = run(["docker", "exec", name, "systemctl", "is-system-running"]).stdout.strip()
        if st in ("running", "degraded"):
            say(f"  systemd is-system-running: {st}")
            return name
        time.sleep(2)
    raise Failure("systemd never reached running/degraded in 90s:\n" + diagnose(name))


def diagnose(name: str) -> str:
    """Why the manager is stuck — the answer has to be in the CI log, because
    a container that never boots leaves no other trace."""
    out = []
    state = run(["docker", "inspect", "-f",
                 "state={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}",
                 name]).stdout.strip()
    out.append(f"  {state or '(inspect failed)'}")
    for label, cmd in [
        ("pid 1", ["docker", "exec", name, "cat", "/proc/1/comm"]),
        ("is-system-running", ["docker", "exec", name, "systemctl", "is-system-running"]),
        ("failed units", ["docker", "exec", name, "systemctl", "failed", "--no-legend",
                          "--no-pager"]),
        ("journal", ["docker", "exec", name, "journalctl", "-b", "-n", "20", "--no-pager"]),
        ("logs", ["docker", "logs", "--tail", "20", name]),
    ]:
        p = run(cmd)
        body = (p.stdout or p.stderr).strip()
        if body:
            out.append(f"  {label}:\n    " + "\n    ".join(body.splitlines()[-12:]))
    run(["docker", "rm", "-f", name])
    return "\n".join(out)


def setup_units(cid: str) -> None:
    script = "set -e\nmkdir -p /etc/systemd/system\n"
    for name, body in UNITS.items():
        # The unit text travels as a here-document; it is our own fixture, and
        # the container is the harness's, not the probe's world.
        script += f"cat > /etc/systemd/system/{name} <<'UNITEOF'\n{body}UNITEOF\n"
    script += SETUP
    p = run(["docker", "exec", cid, "sh", "-c", script])
    if p.returncode != 0:
        raise Failure(f"installing the fixture units: {p.stderr.strip()[:500]}")


def wait_crash_loop(cid: str) -> None:
    """Wait until the crash unit is in the substate the assertion judges.

    `pq-crash` is `Restart=always` with a long `RestartSec`, so between attempts
    it sits in `activating/auto-restart` — exactly what §13 finding 1 is about.
    Waiting makes that a precondition the gate states: when the fixture is wrong
    the message names it, instead of an unrelated assertion failing later for a
    reason nobody can see in the diff.
    """
    deadline = time.monotonic() + 30
    last = ""
    while time.monotonic() < deadline:
        last = run(["docker", "exec", cid, "systemctl", "show", "pq-crash.service",
                    "-p", "SubState", "--value"]).stdout.strip()
        if last == "auto-restart":
            return
        time.sleep(0.2)
    raise Failure(f"pq-crash.service never reached SubState=auto-restart "
                  f"(last observed: {last!r}) — the fixture, not the collector")


def verify_setup(cid: str) -> list[str]:
    """The setup must be the one the assertions assume, or they prove nothing."""
    problems: list[str] = []

    def is_enabled(unit: str) -> str:
        return run(["docker", "exec", cid, "systemctl", "is-enabled", unit]).stdout.strip()

    def is_active(unit: str) -> str:
        return run(["docker", "exec", cid, "systemctl", "is-active", unit]).stdout.strip()

    for unit, want in [("pq-failed.service", "enabled"), ("pq-crash.service", "enabled"),
                       ("pq-tick.service", "enabled"), ("pq-long.service", "enabled"),
                       ("pq-echo.service", "disabled"), ("pq-echo.socket", "enabled"),
                       ("pq-tick.timer", "enabled")]:
        got = is_enabled(unit)
        if got != want:
            problems.append(f"setup: systemctl is-enabled {unit} = {got!r}, want {want!r} "
                            f"— the assertions below assume it")
    for unit, want in [("pq-long.service", "active"), ("pq-echo.service", "active"),
                       ("pq-tick.timer", "active")]:
        got = is_active(unit)
        if got != want:
            problems.append(f"setup: systemctl is-active {unit} = {got!r}, want {want!r}")
    return problems


def probe(cid: str) -> dict:
    p = run(["docker", "exec", cid, "/usr/local/bin/perquisition", "--only",
             "systemd", "--sample", "0"])
    if p.returncode != 0:
        raise Failure(f"the probe failed inside systemd: {p.stderr.strip()[:500]}")
    return json.loads(p.stdout)


def service(data: dict, name: str) -> dict | None:
    for s in data.get("services") or []:
        if s.get("name") == name:
            return s
    return None


def check(env: dict) -> list[str]:
    problems: list[str] = []
    res = env["results"].get("systemd") or {}
    data = res.get("data") or {}
    if res.get("status") in ("error", "skipped"):
        return [(f"systemd collector is {res.get('status')}: "
                f"{(res.get('error') or {}).get('message')}")]

    def names(key: str) -> set[str]:
        return {f.get("name") for f in data.get(key) or []}

    violations, failed = names("should_run_violations"), names("failed")

    # The rule, positively: an enabled unit that is running-less and unexcused.
    if "pq-failed.service" not in violations:
        problems.append("pq-failed.service (enabled, failed, Type=simple) is not in "
                        "should_run_violations — §6.1's rule did not fire")
    if "pq-failed.service" not in failed:
        problems.append("pq-failed.service is not in failed[] — every failed unit is "
                        "reported with its cause, enabled or not (§6.1)")
    else:
        for f in data.get("failed") or []:
            if f.get("name") == "pq-failed.service" and not f.get("reason"):
                problems.append("pq-failed.service carries no reason in failed[]")

    # A unit the manager is restarting is the most common real failure (§13
    # finding 1). NOTE §11's bullet says the opposite for a crash loop — §6.1
    # and §13 are the newer decision, and this gate follows them.
    if "pq-crash.service" not in violations:
        problems.append("pq-crash.service (Restart=always) is not in should_run_violations; "
                        "§6.1: a unit the manager is restarting is a violation")

    # The exception: activation, not a stopped daemon (§13 finding 2).
    if "pq-tick.service" in violations:
        problems.append("pq-tick.service is reported as a violation although its "
                        "timer is active — §13 finding 2's exception must excuse it")

    # The socket-activated cell; its triggers[] row is asserted below, with the
    # timer that must carry no listeners.
    echo = service(data, "pq-echo.service")
    if echo is None:
        problems.append("pq-echo.service missing from services[]")
    else:
        if echo.get("unit_file_state") != "disabled":
            problems.append(f"pq-echo.service unit_file_state = "
                            f"{echo.get('unit_file_state')!r}, want 'disabled'")
        if echo.get("active_state") != "active":
            problems.append(f"pq-echo.service active_state = {echo.get('active_state')!r}, "
                            f"want 'active'")
        if echo.get("main_pid") is not None:
            problems.append(f"pq-echo.service main_pid = {echo.get('main_pid')}, want null "
                            f"(a oneshot holds no process between two connections)")

    # §6.1's inventory half for the activation units: the socket that starts a
    # `disabled` service, with the listeners decoded from its own `Listen`
    # property, and a timer that carries none.
    trig = {t.get("name"): t for t in data.get("triggers") or []}
    sock = trig.get("pq-echo.socket")
    if sock is None:
        problems.append("pq-echo.socket missing from triggers[]: §6.1's inventory half "
                        "does not cover the activation units")
    else:
        if sock.get("kind") != "socket":
            problems.append(f"pq-echo.socket kind = {sock.get('kind')!r}, want 'socket'")
        if sock.get("active_state") != "active":
            problems.append(f"pq-echo.socket active_state = {sock.get('active_state')!r}, "
                            f"want 'active'")
        listens = sock.get("listens") or []
        if not any(l.get("address") == "/tmp/pq-echo.sock" for l in listens):
            problems.append(f"pq-echo.socket listens = {listens}, want the /tmp/pq-echo.sock "
                            f"entry decoded from its Listen property")
        for l in listens:
            if l.get("proto") not in ("stream", "dgram", "seqpacket"):
                problems.append(f"pq-echo.socket listen {l.get('address')!r}: proto = "
                                f"{l.get('proto')!r}, want one of stream/dgram/seqpacket")
    tick = trig.get("pq-tick.timer")
    if tick is None:
        problems.append("pq-tick.timer missing from triggers[]: a timer is an activation unit")
    else:
        if tick.get("kind") != "timer":
            problems.append(f"pq-tick.timer kind = {tick.get('kind')!r}, want 'timer'")
        if "listens" in tick:
            problems.append("pq-tick.timer carries a listens key: an empty list on a timer "
                            "reads as 'it listens to nothing', which is not a fact about it")

    # The inventory half — and the parseShow attribution regression: each unit
    # keeps its own pid and cgroup, and control_group is a slice, not a file.
    long = service(data, "pq-long.service")
    if long is None:
        problems.append("pq-long.service missing from services[]")
    else:
        if not long.get("main_pid"):
            problems.append(f"pq-long.service main_pid = {long.get('main_pid')!r}, "
                            f"want the pid of its running process")
        cg = long.get("control_group") or ""
        if not cg.endswith("/pq-long.service") or "slice" not in cg:
            problems.append(f"pq-long.service control_group = {cg!r}, want its own "
                            f"slice path (§11: not the service file's)")
    failed_row = service(data, "pq-failed.service")
    if failed_row is not None:
        if failed_row.get("main_pid") is not None:
            problems.append(
                f"pq-failed.service main_pid = {failed_row['main_pid']}: it holds no "
                f"process — that is pq-long's pid, which is the parseShow attribution "
                f"regression")
        if failed_row.get("control_group"):
            problems.append(
                f"pq-failed.service control_group = {failed_row['control_group']!r}, "
                f"want null — that would be pq-long's slice on a unit with no cgroup")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verbose", action="store_true",
                        help="stream the probe's own per-collector progress")
    args = parser.parse_args()
    g.VERBOSE = args.verbose

    base = next((c.ref for c in g.CASES if c.name == "debian-12"), g.CASES[0].ref)
    cid: str | None = None
    keep = False
    try:
        say(f"systemd-contract: building the test image from {base.split('@')[0]}")
        build_image(base)
        g.NATIVE_ARCH = g.docker_arch()
        # The image is built for this host's architecture, so the binary must be
        # too — a pinned case with another platform would not run in it.
        binary = g.build_binary(g.NATIVE_ARCH)
        say("systemd-contract: booting systemd as PID 1")
        cid = boot(binary)
        say("systemd-contract: installing the fixture units")
        setup_units(cid)
        say("systemd-contract: waiting for pq-crash to enter auto-restart")
        wait_crash_loop(cid)

        problems = verify_setup(cid)
        if not problems:
            say("systemd-contract: running the probe")
            env = probe(cid)
            problems = check(env)

        if problems:
            say("\nsystemd-contract: FAILED")
            for p in problems:
                say(f"  - {p}")
            keep = True
            return 1
        say("systemd-contract: ok")
        return 0
    except Failure as exc:
        say(f"systemd-contract: {exc}")
        keep = True
        return 2
    finally:
        # A container whose assertions failed is the evidence: it is kept, and
        # this says so — a message that promises a container a later rm removes
        # would be a message nobody can act on.
        if cid and keep:
            say(f"  kept for inspection: docker rm -f {cid[:12]}")
        elif cid and not os.environ.get("PQ_KEEP"):
            run(["docker", "rm", "-f", cid])


if __name__ == "__main__":
    sys.exit(main())
