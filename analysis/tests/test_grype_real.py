"""Integration with the real grype: skipped where grype or its database is absent.

CI has no grype and no vulnerability database by design (a network-dependent
gate would be a flaky gate); the committed report fixture carries the ground
truth for the parser tests. This module is what runs on a machine that has
grype — and it still refuses to pretend a stale database is a result.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from conftest import AUDIT_ID, FIXTURE
from perquisition_analysis import grype as grype_tool
from perquisition_analysis.cli import main

pytestmark = pytest.mark.skipif(
    shutil.which("grype") is None, reason="grype is not installed"
)


def test_real_database_is_usable_or_the_test_says_why() -> None:
    status = grype_tool.db_status(grype_tool.locate())
    if not status.get("valid"):
        pytest.skip(f"grype DB not usable: {status.get('error')} — run `grype db update`")
    assert status.get("built")


def test_real_scan_finds_the_fixture_openssl(tmp_path, capsys) -> None:
    status = grype_tool.db_status(grype_tool.locate())
    if not status.get("valid"):
        pytest.skip(f"grype DB not usable: {status.get('error')} — run `grype db update`")

    db = tmp_path / "audit.sqlite"
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["grype", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert "vs debian:12" in out

    report_path = db.parent / "audit-grype" / f"report-{AUDIT_ID}.json"
    report = json.loads(report_path.read_text())
    assert report["distro"] == {"name": "debian", "version": "12", "idLike": ["debian"]}
    # openssl 3.0.11-1~deb12u2 is years behind debian 12's current package: a
    # scan that finds nothing here would mean the chain is broken somewhere.
    packages_with_matches = {m["artifact"]["name"] for m in report["matches"]}
    assert "openssl" in packages_with_matches

    conn = sqlite3.connect(db)
    try:
        stored = conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0]
        grype_version = conn.execute("SELECT grype_version FROM grype_run").fetchone()[0]
        db_built = conn.execute("SELECT db_built FROM grype_run").fetchone()[0]
    finally:
        conn.close()
    assert stored == len(report["matches"]) > 0
    assert grype_version and db_built
