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

-- One row per grype execution. Replays of the same audit keep their history
-- (run numbers up), so yesterday's report stays queryable after today's DB
-- refresh. The SBOM and the report themselves live as files next to the
-- database — paths and sha256 here, bytes there: the SQLite is a projection
-- of grype's document, never its only copy.
CREATE TABLE IF NOT EXISTS grype_run (
    audit_id       TEXT NOT NULL REFERENCES audit(audit_id) ON DELETE CASCADE,
    run            INTEGER NOT NULL,
    ran_at         TEXT NOT NULL,
    grype_version  TEXT NOT NULL,
    distro         TEXT NOT NULL,         -- exactly what was passed: debian:12
    report_distro  TEXT NOT NULL,         -- what grype echoed; cross-checked
    db_schema      TEXT,
    db_built       TEXT,                  -- freshness of the DB that answered
    config_sha256  TEXT NOT NULL,         -- sha256 of descriptor.configuration
    sbom_path      TEXT,
    sbom_sha256    TEXT,
    report_path    TEXT,
    report_sha256  TEXT,
    matches        INTEGER NOT NULL,
    PRIMARY KEY (audit_id, run)
);

CREATE TABLE IF NOT EXISTS vulnerability (
    audit_id       TEXT NOT NULL,
    run            INTEGER NOT NULL,
    position       INTEGER NOT NULL,
    vuln_id        TEXT NOT NULL,
    severity       TEXT,
    namespace      TEXT,
    data_source    TEXT,
    risk           REAL,
    fix_state      TEXT,
    fix_versions   TEXT,                  -- JSON array, query with json_each
    package_name   TEXT,
    package_version TEXT,
    package_type   TEXT,
    package_purl   TEXT,
    match_types    TEXT,                  -- JSON array from matchDetails
    FOREIGN KEY (audit_id, run) REFERENCES grype_run(audit_id, run) ON DELETE CASCADE,
    PRIMARY KEY (audit_id, run, position)
);

CREATE INDEX IF NOT EXISTS idx_vuln_id ON vulnerability (audit_id, vuln_id);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerability (audit_id, severity);
CREATE INDEX IF NOT EXISTS idx_vuln_package ON vulnerability (audit_id, package_name);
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


def record_grype_run(
    conn: sqlite3.Connection,
    audit_id: str,
    *,
    report: dict[str, Any],
    distro: str,
    report_distro: str,
    grype_version: str,
    db_schema: str | None,
    db_built: str | None,
    config_sha256: str,
    sbom_path: str | None = None,
    sbom_sha256: str | None = None,
    report_path: str | None = None,
    report_sha256: str | None = None,
    ran_at: str | None = None,
) -> int:
    """Store one grype run and every match of its report; returns the run number.

    The caller has already validated the report shape and cross-checked the
    echoed distro; this function projects `matches[]` into rows and keeps the
    numbers that make the run auditable (grype version, DB build date,
    configuration fingerprint, artifact hashes).
    """
    matches = report["matches"]
    create_schema(conn)
    try:
        with conn:  # one transaction: the run row and its matches or neither
            previous = conn.execute(
                "SELECT COALESCE(MAX(run), 0) FROM grype_run WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()[0]
            run = previous + 1
            conn.execute(
                """
                INSERT INTO grype_run
                    (audit_id, run, ran_at, grype_version, distro, report_distro,
                     db_schema, db_built, config_sha256, sbom_path, sbom_sha256,
                     report_path, report_sha256, matches)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    run,
                    ran_at or _now(),
                    grype_version,
                    distro,
                    report_distro,
                    db_schema,
                    db_built,
                    config_sha256,
                    sbom_path,
                    sbom_sha256,
                    report_path,
                    report_sha256,
                    len(matches),
                ),
            )
            for position, match in enumerate(matches):
                conn.execute(
                    """
                    INSERT INTO vulnerability
                        (audit_id, run, position, vuln_id, severity, namespace,
                         data_source, risk, fix_state, fix_versions,
                         package_name, package_version, package_type,
                         package_purl, match_types)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    _match_row(audit_id, run, position, match),
                )
    except sqlite3.IntegrityError as exc:
        raise DatabaseError(f"cannot store grype run for {audit_id}: {exc}") from exc
    return run


def _match_row(
    audit_id: str, run: int, position: int, match: Any
) -> tuple[Any, ...]:
    """Flatten one `matches[]` entry of a grype report into a row."""
    if not isinstance(match, dict):
        raise DatabaseError(f"matches[{position}] is not an object")
    vuln = match.get("vulnerability") or {}
    artifact = match.get("artifact") or {}
    # The two fields every grype match carries by construction; a report
    # without them is not a report this loader pretends to understand.
    if not vuln.get("id") or not artifact.get("name"):
        raise DatabaseError(
            f"matches[{position}] lacks vulnerability.id or artifact.name"
        )
    fix = vuln.get("fix") or {}
    match_types = [
        d.get("type")
        for d in match.get("matchDetails") or []
        if isinstance(d, dict) and d.get("type")
    ]
    return (
        audit_id,
        run,
        position,
        str(vuln["id"]),
        vuln.get("severity"),
        vuln.get("namespace"),
        vuln.get("dataSource"),
        _as_float(vuln.get("risk")),
        fix.get("state"),
        _dump([str(v) for v in fix.get("versions") or []]),
        str(artifact["name"]),
        artifact.get("version"),
        artifact.get("type"),
        artifact.get("purl"),
        _dump(match_types),
    )


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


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
