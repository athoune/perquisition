"""Shared fixtures: a loaded audit and a fake grype executable.

The fake grype follows the same idea as the probe's fake-exec tests: every
argv, exit code and stdout shape this tool depends on is exercised without
grype installed, without network, and without a vulnerability database. The
real tool gets its own integration test, skipped when it is absent.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from perquisition_analysis.db import connect, load_file

FIXTURE = Path(__file__).parent / "fixtures" / "audit-offline.json"
REPORT_FIXTURE = Path(__file__).parent / "fixtures" / "grype-report-debian12.json"
AUDIT_ID = "00000000-0000-4000-8000-000000000001"

# Behaviours are selected with FAKE_GRYPE_MODE so one script covers the happy
# path, both failure points (status and scan), a hang for the timeout, and two
# malformed outputs. FAKE_GRYPE_DB / FAKE_GRYPE_REPORT swap in other documents.
FAKE_GRYPE = r'''#!/usr/bin/env python3
import json, os, sys, time

argv = sys.argv[1:]
log = os.environ.get("FAKE_GRYPE_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(argv) + "\n")

mode = os.environ.get("FAKE_GRYPE_MODE", "ok")
is_status = argv[:2] == ["db", "status"]
is_scan = bool(argv) and argv[0].startswith("sbom:")

if mode == "hang":
    time.sleep(120)
if mode == "fail-status" and is_status:
    sys.stderr.write("fake: status refused\n"); sys.exit(3)
if mode == "fail-scan" and is_scan:
    sys.stderr.write("fake: scan refused\n"); sys.exit(3)
if mode == "badjson-status" and is_status:
    print("this is not json"); sys.exit(0)
if mode == "badreport" and is_scan:
    print("{}"); sys.exit(0)

if is_status:
    doc = {
        "schemaVersion": "v6.1.10-fake",
        "built": "2026-11-27T06:22:11Z",
        "valid": True,
        "path": "/fake/vulnerability.db",
        "from": "https://example.invalid/db",
    }
    override = os.environ.get("FAKE_GRYPE_DB")
    if override:
        doc = json.load(open(override))
    print(json.dumps(doc)); sys.exit(0)

if is_scan:
    override = os.environ.get("FAKE_GRYPE_REPORT")
    if override:
        doc = json.load(open(override))
    else:
        doc = {
            "matches": [{
                "vulnerability": {
                    "id": "CVE-FAKE-1", "severity": "High",
                    "namespace": "debian:distro:debian:12",
                    "dataSource": "https://example.invalid/CVE-FAKE-1",
                    "risk": 7.5,
                    "fix": {"state": "fixed", "versions": ["1.2.4-1"]},
                },
                "artifact": {
                    "name": "openssl", "version": "3.0.11-1~deb12u2",
                    "type": "deb", "purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2",
                },
                "matchDetails": [{"type": "exact-indirect-match"}],
            }],
            "distro": {"name": "debian", "version": "12", "idLike": ["debian"]},
            "descriptor": {
                "name": "grype", "version": "0.0.0-fake",
                "configuration": {"marker": "fake"},
            },
        }
    print(json.dumps(doc)); sys.exit(0)

if argv[:1] == ["version"]:
    print(json.dumps({"application": "grype", "version": "0.0.0-fake"}))
    sys.exit(0)

sys.stderr.write("fake grype: unexpected argv %r\n" % (argv,))
sys.exit(4)
'''


@pytest.fixture
def conn(tmp_path: Path):
    """A database holding the committed fixture audit."""
    c = connect(tmp_path / "audit.sqlite")
    load_file(c, FIXTURE)
    yield c
    c.close()


@pytest.fixture
def fake_grype(tmp_path: Path, monkeypatch) -> Path:
    """A fake `grype` first on PATH, logging every argv it is given."""
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    script = bin_dir / "grype"
    script.write_text(FAKE_GRYPE)
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log = tmp_path / "grype-argv.log"
    monkeypatch.setenv("FAKE_GRYPE_LOG", str(log))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return script


@pytest.fixture
def grype_argv(tmp_path: Path):
    """Read back what the fake grype was asked to do."""
    log = tmp_path / "grype-argv.log"

    def read() -> list[list[str]]:
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    return read
