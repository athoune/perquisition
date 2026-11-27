"""Storing a real grype report: a projection of grype's document, not a rewrite."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from perquisition_analysis.db import DatabaseError, record_grype_run
from conftest import AUDIT_ID, REPORT_FIXTURE

META = dict(
    distro="debian:12",
    report_distro="debian:12",
    grype_version="0.122.1",
    db_schema="v6.1.10",
    db_built="2026-11-27T06:22:11Z",
    config_sha256="a" * 64,
    sbom_path="fixtures/sbom.json",
    sbom_sha256="b" * 64,
    report_path="fixtures/report.json",
    report_sha256="c" * 64,
)


def _report() -> dict:
    return json.loads(REPORT_FIXTURE.read_text())


def test_every_match_becomes_a_row(conn) -> None:
    report = _report()
    run = record_grype_run(conn, AUDIT_ID, report=report, **META)
    assert run == 1
    stored = conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0]
    assert stored == len(report["matches"]) > 0
    run_row = conn.execute("SELECT * FROM grype_run").fetchone()
    assert run_row["matches"] == stored
    assert run_row["grype_version"] == "0.122.1"
    assert run_row["distro"] == "debian:12"
    assert run_row["db_built"] == "2026-11-27T06:22:11Z"


def test_severities_and_fixes_are_queryable(conn) -> None:
    report = _report()
    record_grype_run(conn, AUDIT_ID, report=report, **META)
    expected = {}
    for match in report["matches"]:
        sev = match["vulnerability"].get("severity")
        expected[sev] = expected.get(sev, 0) + 1
    rows = conn.execute(
        "SELECT severity, COUNT(*) AS n FROM vulnerability GROUP BY severity"
    ).fetchall()
    assert {r["severity"]: r["n"] for r in rows} == expected

    # fix_versions is JSON on purpose: the report's own array, queryable.
    sample = next(
        m for m in report["matches"] if m["vulnerability"].get("fix", {}).get("versions")
    )
    row = conn.execute(
        "SELECT fix_versions FROM vulnerability WHERE vuln_id = ? AND package_name = ?",
        (sample["vulnerability"]["id"], sample["artifact"]["name"]),
    ).fetchone()
    assert json.loads(row["fix_versions"]) == sample["vulnerability"]["fix"]["versions"]


def test_a_malformed_match_stores_nothing(conn) -> None:
    report = _report()
    del report["matches"][0]["vulnerability"]["id"]
    with pytest.raises(DatabaseError, match=r"matches\[0\]"):
        record_grype_run(conn, AUDIT_ID, report=report, **META)
    # One transaction: neither the run row nor the matches that parsed.
    assert conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == 0


def test_replays_keep_their_history(conn) -> None:
    report = _report()
    assert record_grype_run(conn, AUDIT_ID, report=report, **META) == 1
    assert record_grype_run(conn, AUDIT_ID, report=report, **META) == 2
    runs = conn.execute(
        "SELECT run, matches FROM grype_run ORDER BY run"
    ).fetchall()
    assert [r["run"] for r in runs] == [1, 2]
    assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == (
        2 * len(report["matches"])
    )


def test_run_rows_cascade_with_the_audit(conn) -> None:
    record_grype_run(conn, AUDIT_ID, report=_report(), **META)
    conn.execute("DELETE FROM audit WHERE audit_id = ?", (AUDIT_ID,))
    assert conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == 0
