"""The `grype` subcommand, end to end, against the fake binary."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from conftest import AUDIT_ID, FIXTURE, REPORT_FIXTURE
from perquisition_analysis.cli import main


def _loaded_db(tmp_path: Path, capsys) -> Path:
    db = tmp_path / "audit.sqlite"
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 0
    capsys.readouterr()
    return db


def _second_audit(tmp_path: Path) -> Path:
    env = json.loads(FIXTURE.read_text())
    env["audit"]["id"] = "00000000-0000-4000-8000-000000000002"
    path = tmp_path / "second.json"
    path.write_text(json.dumps(env))
    return path


def test_grype_end_to_end(
    fake_grype, tmp_path, capsys, monkeypatch
) -> None:
    # The fake scans with the real committed report, so the echo (debian:12),
    # the descriptor and the matches are all genuine grype output.
    monkeypatch.setenv("FAKE_GRYPE_REPORT", str(REPORT_FIXTURE))
    db = _loaded_db(tmp_path, capsys)
    expected_matches = len(json.loads(REPORT_FIXTURE.read_text())["matches"])

    assert main(["grype", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert f"{expected_matches} matches" in out
    assert "Critical=" in out
    assert "vs debian:12" in out

    out_dir = db.parent / "audit-grype"
    assert (out_dir / f"sbom-{AUDIT_ID}.json").exists()
    report_file = out_dir / f"report-{AUDIT_ID}.json"
    assert report_file.exists()

    conn = sqlite3.connect(db)
    try:
        stored = conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0]
        version = conn.execute("SELECT grype_version FROM grype_run").fetchone()[0]
    finally:
        conn.close()
    assert stored == expected_matches
    assert version == "0.122.1"  # from the real report's descriptor
    # The stored report is grype's document, not a rewrite.
    assert json.loads(report_file.read_text())["matches"]


def test_replay_increments_the_run(fake_grype, tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_GRYPE_REPORT", str(REPORT_FIXTURE))
    db = _loaded_db(tmp_path, capsys)
    assert main(["grype", "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["grype", "--db", str(db)]) == 0
    assert "run 2" in capsys.readouterr().out
    conn = sqlite3.connect(db)
    try:
        runs = conn.execute("SELECT run FROM grype_run ORDER BY run").fetchall()
    finally:
        conn.close()
    assert [r[0] for r in runs] == [1, 2]


def test_two_audits_need_an_explicit_choice(fake_grype, tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_GRYPE_REPORT", str(REPORT_FIXTURE))
    db = _loaded_db(tmp_path, capsys)
    assert main(["load", str(_second_audit(tmp_path)), "--db", str(db)]) == 0
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 1
    err = capsys.readouterr().err
    assert "--audit" in err and AUDIT_ID in err and "00000000-0000-4000-8000-000000000002" in err

    assert main(["grype", "--db", str(db), "--audit", AUDIT_ID]) == 0
    capsys.readouterr()


def test_invalid_db_stops_before_the_scan(
    fake_grype, tmp_path, capsys, monkeypatch, grype_argv
) -> None:
    bad = tmp_path / "db-status.json"
    bad.write_text(json.dumps({"valid": False, "error": "built 2 weeks ago"}))
    monkeypatch.setenv("FAKE_GRYPE_DB", str(bad))
    db = _loaded_db(tmp_path, capsys)

    assert main(["grype", "--db", str(db)]) == 1
    assert "grype db update" in capsys.readouterr().err
    # The scan never started: only the status call was made, and no report
    # exists (the SBOM was already written — harmless and useful to re-send).
    (argv,) = grype_argv()
    assert argv[:2] == ["db", "status"]
    out_dir = db.parent / "audit-grype"
    assert (out_dir / f"sbom-{AUDIT_ID}.json").exists()
    assert not (out_dir / f"report-{AUDIT_ID}.json").exists()


def test_scan_failure_stores_nothing_but_keeps_the_sbom(
    fake_grype, tmp_path, capsys, monkeypatch, grype_argv
) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "fail-scan")
    db = _loaded_db(tmp_path, capsys)

    assert main(["grype", "--db", str(db)]) == 1
    assert "exit 3" in capsys.readouterr().err
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == 0
    finally:
        conn.close()
    # The SBOM survives: it is what the failing run would need to be re-sent.
    assert (db.parent / "audit-grype" / f"sbom-{AUDIT_ID}.json").exists()


def test_malformed_distro_flag_is_usage_shaped(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    capsys.readouterr()
    assert main(["grype", "--db", str(db), "--distro", "debian12"]) == 1
    assert "id:version" in capsys.readouterr().err


def test_missing_distribution_facts_need_an_override(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            "UPDATE collector_result SET data = NULL WHERE collector = 'distribution'"
        )
        conn.commit()
    finally:
        conn.close()
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 1
    assert "no distribution facts" in capsys.readouterr().err

    assert main(["grype", "--db", str(db), "--distro", "debian:12"]) == 0
    assert "matches" in capsys.readouterr().out


def test_audit_without_packages_has_nothing_to_scan(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    conn = sqlite3.connect(db)
    try:
        conn.execute("DELETE FROM package")
        conn.commit()
    finally:
        conn.close()
    capsys.readouterr()
    assert main(["grype", "--db", str(db)]) == 1
    assert "no packages" in capsys.readouterr().err
