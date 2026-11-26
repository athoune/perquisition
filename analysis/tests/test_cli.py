"""End-to-end CLI runs: a real file in, a real database out."""

from __future__ import annotations

from pathlib import Path

from perquisition_analysis.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "audit-offline.json"


def test_load_writes_a_database(tmp_path: Path, capsys) -> None:
    db = tmp_path / "audit.sqlite"
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 0
    assert db.exists()
    out = capsys.readouterr().out
    assert "00000000-0000-4000-8000-000000000001" in out
    assert "packages=3" in out
    assert "ok=" in out and "skipped=" in out


def test_default_db_sits_next_to_the_audit(tmp_path: Path) -> None:
    audit = tmp_path / "kitten-2026-11-26.json"
    audit.write_bytes(FIXTURE.read_bytes())
    assert main(["load", str(audit)]) == 0
    assert (tmp_path / "kitten-2026-11-26.sqlite").exists()


def test_reload_needs_force(tmp_path: Path, capsys) -> None:
    db = tmp_path / "audit.sqlite"
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 1
    assert "--force" in capsys.readouterr().err
    assert main(["load", str(FIXTURE), "--db", str(db), "--force"]) == 0


def test_malformed_json_fails_loudly(tmp_path: Path, capsys) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema_version": "9.0.0"}')
    db = tmp_path / "x.sqlite"
    assert main(["load", str(bad), "--db", str(db)]) == 1
    assert "major" in capsys.readouterr().err
    # Refused before any write: an audit rejected by the gate leaves nothing.
    if db.exists():
        import sqlite3

        conn = sqlite3.connect(db)
        try:
            tables = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'audit'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert tables == 0


def test_missing_file_is_an_error(tmp_path: Path, capsys) -> None:
    assert main(["load", str(tmp_path / "nope.json")]) == 1
    assert "cannot read audit" in capsys.readouterr().err


def test_summary_prints_the_inventory(tmp_path: Path, capsys) -> None:
    db = tmp_path / "audit.sqlite"
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["summary", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert "host='fixture'" in out
    assert "distribution" in out
    assert "offline_mode" in out
    assert "3 records, 1 managers" in out


def test_summary_on_empty_database(tmp_path: Path, capsys) -> None:
    assert main(["summary", "--db", str(tmp_path / "empty.sqlite")]) == 0
    assert "no audit loaded" in capsys.readouterr().out
