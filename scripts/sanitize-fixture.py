#!/usr/bin/env python3
"""Sanitise the raw audit of `make fixture` into schema/fixtures/audit-offline.json.

The envelope carries host identity (hostname, machine_id, boot_id) and the
resolved --root path — which on a workstation names the operator's username. A
committed artifact must leak neither, so the pipeline is
`probe | sanitize-fixture.py > schema/fixtures/audit-offline.json`: the shapes
stay real, only the identity is replaced.

What is deliberately NOT touched is the `probe` block. It is the whole reason
this file exists: the fixture is what consumers vendor and gate against, so it
must say which release and which commit produced these facts. A previous
generation of this fixture went through `go run`, whose buildinfo placeholders
(`0.0.0-dev` / `unknown` / `unknown`) are what `internal/buildinfo` ships as
defaults — `TestFixturesCarryAReleaseIdentity` now refuses that.

The audit id stays fixed so a fixture can be recognised (and so two fixtures
never share one id: one database is how successive audits are compared).
Sanitising is the probe's job here, not a consumer's: an artifact published in
this repository must be safe to publish from this repository alone.

Run from the repository root — `make fixture` does.
"""
from __future__ import annotations

import argparse
import json
import sys

FIXTURE_ID = "00000000-0000-4000-8000-000000000001"
FIXTURE_HOSTNAME = "fixture"
# The tree committed beside the fixture. The probe resolves --root to an
# absolute path; the fixture records the repository-relative one so it reads
# the same everywhere, and so `TestFixturesCarryAReleaseIdentity` can stat it.
FIXTURE_ROOT = "schema/fixtures/root"


def sanitize(env: dict, audit_id: str = FIXTURE_ID) -> dict:
    audit = env["audit"]
    audit["id"] = audit_id
    audit["hostname"] = FIXTURE_HOSTNAME
    audit["machine_id"] = None
    audit["boot_id"] = None
    if audit.get("root"):
        audit["root"] = FIXTURE_ROOT
    return env


def main() -> int:
    parser = argparse.ArgumentParser(
        description="sanitise a perquisition audit on STDIN for schema/fixtures/"
    )
    parser.add_argument(
        "--id",
        default=FIXTURE_ID,
        help="audit id to write (default: the offline fixture's)",
    )
    args = parser.parse_args()
    env = json.load(sys.stdin)
    json.dump(sanitize(env, args.id), sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    raise SystemExit(main())
