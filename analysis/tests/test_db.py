"""The SQLite projection must be lossless and honest about what it refuses."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from perquisition_analysis.db import DatabaseError, connect, load, load_file
from perquisition_analysis.envelope import load_envelope

FIXTURE = Path(__file__).parent / "fixtures" / "audit-offline.json"
AUDIT_ID = "00000000-0000-4000-8000-000000000001"


@pytest.fixture
def envelope() -> dict:
    return load_envelope(FIXTURE)


@pytest.fixture
def conn(tmp_path: Path) -> sqlite3.Connection:
    c = connect(tmp_path / "audit.sqlite")
    yield c
    c.close()


def test_audit_row_carries_identity(conn: sqlite3.Connection, envelope: dict) -> None:
    load(conn, envelope)
    row = conn.execute("SELECT * FROM audit").fetchone()
    assert row["audit_id"] == AUDIT_ID
    assert row["hostname"] == "fixture"
    assert row["machine_id"] is None
    assert row["mode"] == "offline"
    assert row["schema_version"] == "1.0.0"
    assert row["root"] == "analysis/tests/fixtures/root"
    assert row["probe_name"] == "perquisition"
    assert json.loads(row["requested"])  # JSON arrays survive as text
    assert row["loaded_at"]


def test_every_collector_gets_exactly_one_row(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    load(conn, envelope)
    rows = conn.execute(
        "SELECT collector, status FROM collector_result ORDER BY collector"
    ).fetchall()
    assert len(rows) == len(envelope["results"]) == 13
    expected = {name: r["status"] for name, r in envelope["results"].items()}
    assert {r["collector"]: r["status"] for r in rows} == expected


def test_skipped_results_keep_their_reason_and_null_data(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    load(conn, envelope)
    row = conn.execute(
        "SELECT * FROM collector_result WHERE collector = 'cpu'"
    ).fetchone()
    assert row["status"] == "skipped"
    assert row["error_code"] == "offline_mode"
    assert row["data"] is None


def test_notes_are_rows(conn: sqlite3.Connection, envelope: dict) -> None:
    load(conn, envelope)
    notes = conn.execute(
        "SELECT message FROM note WHERE collector = 'apparmor' ORDER BY position"
    ).fetchall()
    assert len(notes) == len(envelope["results"]["apparmor"]["notes"])
    assert "offline mode" in notes[0]["message"]


def test_packages_are_projected_sorted(conn: sqlite3.Connection) -> None:
    load_file(conn, FIXTURE)
    rows = conn.execute(
        "SELECT manager, name, version, arch FROM package ORDER BY name"
    ).fetchall()
    # docker-buildx is the entry dpkg keeps without a version (never
    # unpacked): sorted by name like every other record, stored as NULL.
    assert [r["name"] for r in rows] == [
        "base-files",
        "bash",
        "docker-buildx",
        "openssl",
    ]
    assert all(r["manager"] == "dpkg" for r in rows)
    assert rows[2]["version"] is None
    openssl = rows[3]
    assert openssl["version"] == "3.0.11-1~deb12u2"
    assert openssl["arch"] == "amd64"


def test_raw_data_stays_queryable(conn: sqlite3.Connection) -> None:
    # The package table is a convenience; collector_result.data remains the
    # complete copy, reachable with json_extract.
    load_file(conn, FIXTURE)
    manager = conn.execute(
        "SELECT json_extract(data, '$.sources[0].manager') AS m"
        " FROM collector_result WHERE collector = 'packages'"
    ).fetchone()["m"]
    assert manager == "dpkg"
    distro = conn.execute(
        "SELECT json_extract(data, '$.id') AS id FROM collector_result"
        " WHERE collector = 'distribution'"
    ).fetchone()["id"]
    assert distro == "debian"


def test_duplicate_audit_is_refused_then_forced(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    load(conn, envelope)
    with pytest.raises(DatabaseError, match="--force"):
        load(conn, envelope)
    load(conn, envelope, force=True)
    # The replacement must not have doubled anything.
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM package").fetchone()[0] == 4


def test_two_audits_live_side_by_side(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    load(conn, envelope)
    second = json.loads(json.dumps(envelope))
    second["audit"]["id"] = "00000000-0000-4000-8000-000000000002"
    load(conn, second)
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM package").fetchone()[0] == 8
    per_audit = conn.execute(
        "SELECT audit_id, COUNT(*) AS n FROM package GROUP BY audit_id"
        " ORDER BY audit_id"
    ).fetchall()
    assert [r["n"] for r in per_audit] == [4, 4]


def test_a_versionless_package_stores_null(conn: sqlite3.Connection) -> None:
    # dpkg keeps entries it never unpacked (`install ok not-installed`,
    # typically a foreign architecture) and writes no `Version:` for them.
    # The probe reports `"version": null` rather than dropping the entry and
    # disagreeing with the database's own tally; the loader must store NULL.
    load_file(conn, FIXTURE)
    row = conn.execute(
        "SELECT version, status FROM package WHERE name = 'docker-buildx'"
    ).fetchone()
    assert row["version"] is None
    assert row["status"] == "install ok not-installed"


def test_an_empty_version_is_refused(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    # Null is a fact; "" is a value-shaped hole. Same field, two meanings.
    broken = json.loads(json.dumps(envelope))
    broken["results"]["packages"]["data"]["packages"][1]["version"] = ""
    with pytest.raises(DatabaseError, match=r"packages\[1\]\.version"):
        load(conn, broken)
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0


def test_a_bad_package_record_loads_nothing(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    # All-or-nothing: a half-loaded audit would read as a complete one.
    broken = json.loads(json.dumps(envelope))
    broken["results"]["packages"]["data"]["packages"][1].pop("version")
    with pytest.raises(DatabaseError, match=r"packages\[1\]\.version"):
        load(conn, broken)
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM collector_result").fetchone()[0] == 0


def test_foreign_keys_cascade(conn: sqlite3.Connection, envelope: dict) -> None:
    load(conn, envelope)
    # Exercises the ON DELETE CASCADE of collector_result/package: deleting an
    # audit must not orphan rows behind it.
    conn.execute("DELETE FROM audit WHERE audit_id = ?", (AUDIT_ID,))
    assert conn.execute("SELECT COUNT(*) FROM collector_result").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM package").fetchone()[0] == 0
