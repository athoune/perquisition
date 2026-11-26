"""Load a validated envelope into SQLite.

Shape decisions, all in service of one rule: the SQLite must be a lossless,
re-queryable projection of the JSON — if the two ever disagree, the analysis
lies.

- **One row per audit, keyed by `audit.id`.** The envelope correlates successive
  audits of a machine on `audit.id`, so the database holds as many audits as
  are loaded into it; every other table carries the same `audit_id`.
- **`collector_result.data` keeps the raw JSON.** Only `packages` gets its own
  table (it is the analysis flagship and the input of the SBOM branch); every
  other collector stays queryable through `json_extract(data, '$.…')`. A
  projection that drops a field is a bug found only after it is trusted.
- **The envelope's own validation runs first** (see envelope.py) and the whole
  load is one transaction: a rejected audit leaves no half-loaded state.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .envelope import load_envelope, validate_envelope

SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS audit (
    audit_id           TEXT PRIMARY KEY,
    schema_version     TEXT NOT NULL,
    mode               TEXT NOT NULL CHECK (mode IN ('live', 'offline')),
    started_at         TEXT,
    finished_at        TEXT,
    duration_ms        INTEGER,
    hostname           TEXT,
    machine_id         TEXT,
    boot_id            TEXT,
    kernel             TEXT,
    arch               TEXT,
    container          INTEGER,            -- 0/1/NULL: unknown is a fact too
    init_system        TEXT,
    uid                INTEGER,
    euid               INTEGER,
    gid                INTEGER,
    egid               INTEGER,
    is_root            INTEGER,
    cap_eff            TEXT,
    groups             TEXT,               -- JSON array
    cap_eff_names      TEXT,               -- JSON array
    sample_window_ms   INTEGER,
    peak_rss_bytes     INTEGER,
    root               TEXT,
    requested          TEXT NOT NULL,      -- JSON array
    implicit           TEXT NOT NULL,      -- JSON array
    excluded           TEXT NOT NULL,      -- JSON array
    loaded_at          TEXT NOT NULL,      -- when *this* database ingested it
    probe_name         TEXT NOT NULL,
    probe_version      TEXT,
    probe_commit       TEXT,
    probe_built_at     TEXT,
    probe_config_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS collector_result (
    audit_id      TEXT NOT NULL REFERENCES audit(audit_id) ON DELETE CASCADE,
    collector     TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('ok', 'partial', 'error', 'skipped')),
    error_code    TEXT,
    error_message TEXT,
    error_detail  TEXT,                    -- JSON object
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    data          TEXT,                    -- JSON, NULL when the probe sent null
    PRIMARY KEY (audit_id, collector)
);

CREATE TABLE IF NOT EXISTS note (
    audit_id  TEXT NOT NULL REFERENCES audit(audit_id) ON DELETE CASCADE,
    collector TEXT NOT NULL,
    position  INTEGER NOT NULL,
    message   TEXT NOT NULL,
    path      TEXT,
    PRIMARY KEY (audit_id, collector, position)
);

-- Projection of results['packages'].data.packages (SPECS.md §6.10). The raw
-- payload also stays in collector_result.data: the table is a convenience,
-- never the only copy.
CREATE TABLE IF NOT EXISTS package (
    audit_id       TEXT NOT NULL REFERENCES audit(audit_id) ON DELETE CASCADE,
    position       INTEGER NOT NULL,
    manager        TEXT NOT NULL,
    name           TEXT NOT NULL,
    -- NULL is a fact here, not a gap: dpkg keeps entries it never unpacked
    -- (`install ok not-installed`, typically a foreign architecture) and
    -- records no version for them (SPECS.md §6.10: absent is null, never "").
    -- An unqueryable NULL would be worse than the honest one, which is why
    -- the loader still refuses an empty string.
    version        TEXT,
    arch           TEXT,
    source         TEXT,
    source_version TEXT,
    status         TEXT,
    epoch          INTEGER,
    release        TEXT,
    db             TEXT,
    container      TEXT,
    PRIMARY KEY (audit_id, position)
);

CREATE INDEX IF NOT EXISTS idx_package_name ON package (audit_id, name);
CREATE INDEX IF NOT EXISTS idx_result_status ON collector_result (audit_id, status);
CREATE INDEX IF NOT EXISTS idx_note_collector ON note (audit_id, collector);
"""


class DatabaseError(RuntimeError):
    """The envelope is valid but could not be stored as it stands."""


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database with foreign keys enforced and rows as dicts."""
    conn = sqlite3.connect(Path(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_DDL)


def load_file(
    conn: sqlite3.Connection,
    path: str | Path,
    *,
    force: bool = False,
    loaded_at: str | None = None,
) -> str:
    """Validate an audit file and load it; returns the audit id."""
    return load(conn, load_envelope(path), force=force, loaded_at=loaded_at)


def load(
    conn: sqlite3.Connection,
    env: dict[str, Any],
    *,
    force: bool = False,
    loaded_at: str | None = None,
) -> str:
    """Insert one validated envelope; returns the audit id.

    Loading the same audit twice is refused unless force=True, which replaces
    the previous rows for that audit id (the audit tables are keyed by it).
    """
    # Re-validate: the dictionary may have been edited between parse and load,
    # and the cost is one function call against a file that costs minutes to
    # produce on the remote host.
    validate_envelope(env)

    audit_id = env["audit"]["id"]
    create_schema(conn)
    try:
        with conn:  # one transaction: all of the audit or none of it
            existing = conn.execute(
                "SELECT 1 FROM audit WHERE audit_id = ?", (audit_id,)
            ).fetchone()
            if existing:
                if not force:
                    raise DatabaseError(
                        f"audit {audit_id} is already loaded; pass --force to replace it"
                    )
                conn.execute("DELETE FROM audit WHERE audit_id = ?", (audit_id,))

            _insert_audit(conn, audit_id, env, loaded_at or _now())
            for name in sorted(env["results"]):
                _insert_result(conn, audit_id, name, env["results"][name])
    except sqlite3.IntegrityError as exc:
        raise DatabaseError(f"cannot store audit {audit_id}: {exc}") from exc
    return audit_id


def _insert_audit(
    conn: sqlite3.Connection, audit_id: str, env: dict[str, Any], loaded_at: str
) -> None:
    audit, probe, priv = env["audit"], env["probe"], env.get("privileges") or {}
    container = audit.get("container")
    conn.execute(
        """
        INSERT INTO audit (
            audit_id, schema_version, mode, started_at, finished_at, duration_ms,
            hostname, machine_id, boot_id, kernel, arch, container, init_system,
            uid, euid, gid, egid, is_root, cap_eff, groups, cap_eff_names,
            sample_window_ms, peak_rss_bytes, root,
            requested, implicit, excluded, loaded_at,
            probe_name, probe_version, probe_commit, probe_built_at,
            probe_config_sha256
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                  ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_id,
            env["schema_version"],
            audit["mode"],
            audit.get("started_at"),
            audit.get("finished_at"),
            audit.get("duration_ms"),
            audit.get("hostname"),
            audit.get("machine_id"),
            audit.get("boot_id"),
            audit.get("kernel"),
            audit.get("arch"),
            None if container is None else int(container),
            audit.get("init_system"),
            priv.get("uid"),
            priv.get("euid"),
            priv.get("gid"),
            priv.get("egid"),
            None if "is_root" not in priv else int(priv["is_root"]),
            priv.get("cap_eff"),
            _dump(priv.get("groups")),
            _dump(priv.get("cap_eff_names")),
            audit.get("sample_window_ms"),
            audit.get("peak_rss_bytes"),
            audit.get("root"),
            _dump(audit.get("requested", [])),
            _dump(audit.get("implicit", [])),
            _dump(audit.get("excluded", [])),
            # loaded_at is provenance of *this* database row (when the local
            # analysis ingested the audit), not of the probe run.
            loaded_at,
            probe["name"],
            probe.get("version"),
            probe.get("commit"),
            probe.get("built_at"),
            probe.get("config_sha256"),
        ),
    )


def _insert_result(
    conn: sqlite3.Connection, audit_id: str, name: str, result: dict[str, Any]
) -> None:
    error = result.get("error")
    data = result.get("data")
    conn.execute(
        """
        INSERT INTO collector_result
            (audit_id, collector, status, error_code, error_message,
             error_detail, duration_ms, data)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_id,
            name,
            result["status"],
            error.get("code") if error else None,
            error.get("message") if error else None,
            _dump(error.get("detail")) if error and error.get("detail") else None,
            result.get("duration_ms", 0),
            None if data is None else _dump(data),
        ),
    )
    for position, note in enumerate(result.get("notes") or []):
        conn.execute(
            "INSERT INTO note (audit_id, collector, position, message, path)"
            " VALUES (?, ?, ?, ?, ?)",
            (audit_id, name, position, note["message"], note.get("path")),
        )
    if isinstance(data, dict) and isinstance(data.get("packages"), list):
        _insert_packages(conn, audit_id, data["packages"])


def _insert_packages(
    conn: sqlite3.Connection, audit_id: str, packages: list[Any]
) -> None:
    for position, record in enumerate(packages):
        where = f"packages[{position}]"
        if not isinstance(record, dict):
            raise DatabaseError(f"{where} must be an object, got {type(record).__name__}")
        # §6.10: manager and name are always present. `version` may be null —
        # dpkg keeps entries it never unpacked and records no version for them,
        # so the probe reports `"version": null` rather than dropping the entry
        # and disagreeing with the database's own tally. A *missing* field and
        # an empty string are still violations: loud here, not a NULL quietly
        # unqueryable in the report.
        for key in ("manager", "name"):
            if not isinstance(record.get(key), str) or not record[key]:
                raise DatabaseError(f"{where}.{key} is missing or empty")
        if "version" not in record:
            raise DatabaseError(f"{where}.version is missing")
        version = record["version"]
        if version is not None and (not isinstance(version, str) or not version):
            raise DatabaseError(
                f"{where}.version must be a non-empty string or null, got {version!r}"
            )
        epoch = record.get("epoch")
        conn.execute(
            """
            INSERT INTO package
                (audit_id, position, manager, name, version, arch, source,
                 source_version, status, epoch, release, db, container)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                position,
                record["manager"],
                record["name"],
                record["version"],
                record.get("arch"),
                record.get("source"),
                record.get("source_version"),
                record.get("status"),
                None if epoch is None else int(epoch),
                record.get("release"),
                record.get("db"),
                record.get("container"),
            ),
        )


def _dump(value: Any) -> str | None:
    if value is None:
        return None
    return json.dumps(value, ensure_ascii=False)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
