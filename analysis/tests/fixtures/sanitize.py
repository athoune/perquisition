"""Sanitize a raw perquisition audit on STDIN for use as a committed fixture.

The envelope of SPECS.md §3 carries host identity (hostname, machine_id,
boot_id) and the audited root path, which on a workstation leaks the operator's
username. A committed fixture must leak neither, so the regeneration pipeline
is `probe | sanitize > audit-offline.json`: the shapes stay real, only the
identity is replaced.

Run from the repository root (see regenerate.sh).
"""
import json
import sys

FIXTURE_ID = "00000000-0000-4000-8000-000000000001"
FIXTURE_HOSTNAME = "fixture"
FIXTURE_ROOT = "analysis/tests/fixtures/root"


def sanitize(env: dict) -> dict:
    audit = env["audit"]
    audit["id"] = FIXTURE_ID
    audit["hostname"] = FIXTURE_HOSTNAME
    audit["machine_id"] = None
    audit["boot_id"] = None
    # The probe resolves --root to an absolute path; the committed fixture
    # records the repository-relative one so it reads the same everywhere.
    if audit.get("root"):
        audit["root"] = FIXTURE_ROOT
    return env


def main() -> int:
    env = json.load(sys.stdin)
    json.dump(sanitize(env), sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
