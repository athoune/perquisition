#!/usr/bin/env python3
"""Load a perquisition audit into SQLite, then ask it questions.

Phase 2 of the project (SPECS.md, "Phase 2 is out of scope for this spec"): the
probe runs on someone else's server and emits one JSON envelope; this runs on
your machine, where a database and a query planner are free.

The load is deliberately dumb and total:

  * every collector's `data` is stored verbatim, so a projection added later is
    a new table plus a backfill, never a re-run of the audit on a server that
    may no longer exist;
  * `package` is the one typed projection, because SQL is the only sane way to
    ask "which of these 2 000 packages is behind on its security updates";
  * nothing is invented: a field the probe left null stays NULL. An absent
    version and an empty string are different facts (SPECS.md §1.3).

Only the standard library is used: `sqlite3` ships with Python, so Phase 2 adds
no dependency to a project whose closure is deliberately two modules
(DEPENDENCIES.md).
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

#: Envelope schema major this loader understands. A newer envelope may carry
#: fields whose meaning changed; refusing is cheaper than guessing, and the
#: message says which side to upgrade.
SUPPORTED_SCHEMA_MAJOR = 1

#: `PRAGMA user_version` of the shipped schema (`analysis/schema.sql`).
SCHEMA_VERSION = 1

SCHEMA_FILE = Path(__file__).with_name("schema.sql")
QUERIES_DIR = Path(__file__).with_name("queries")

EXIT_REFUSED = 2


class AuditError(Exception):
    """A refusal the operator can act on: bad input, unknown audit, version."""


# --------------------------------------------------------------------------
# Reading and validating the envelope
# --------------------------------------------------------------------------


def read_envelope(path: str) -> dict[str, Any]:
    """Read one audit envelope from a path, or from stdin for '-'."""
    try:
        if path == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(path).read_text(encoding="utf-8")
    except OSError as err:
        raise AuditError(f"{path}: {err.strerror or err}") from err
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError as err:
        raise AuditError(f"{path}: not JSON: {err}") from err
    if not isinstance(envelope, dict):
        raise AuditError(f"{path}: expected one envelope object, got {type(envelope).__name__}")
    return envelope


def check_envelope(where: str, envelope: dict[str, Any]) -> None:
    """Refuse what cannot be stored, before any row is written."""
    missing = [key for key in ("schema_version", "probe", "audit", "results") if key not in envelope]
    if missing:
        raise AuditError(f"{where}: not an audit envelope, missing {', '.join(missing)}")

    version = envelope["schema_version"]
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise AuditError(f"{where}: schema_version {version!r} is not a semver string")
    major = int(version.split(".")[0])
    if major != SUPPORTED_SCHEMA_MAJOR:
        raise AuditError(
            f"{where}: envelope schema_version {version} is not readable by this loader "
            f"(it understands {SUPPORTED_SCHEMA_MAJOR}.x); upgrade the analysis, "
            f"not the database"
        )

    audit = envelope["audit"]
    if not isinstance(audit, dict):
        raise AuditError(f"{where}: audit is not an object")
    audit_id = audit.get("id")
    if not isinstance(audit_id, str) or not audit_id:
        raise AuditError(f"{where}: audit.id is missing or empty")
    if audit.get("mode") not in ("live", "offline"):
        raise AuditError(f"{where}: audit.mode {audit.get('mode')!r} is neither live nor offline")
    if not isinstance(envelope["results"], dict):
        raise AuditError(f"{where}: results is not an object")


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------


def connect(path: str | Path, readonly: bool = False) -> sqlite3.Connection:
    """Open the database. Foreign keys are on: the schema cascades."""
    target = str(path)
    if readonly:
        if not Path(target).exists():
            raise AuditError(f"{target}: no such database")
        uri = f"file:{target}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    else:
        conn = sqlite3.connect(target)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Apply `schema.sql` to an empty database, and record its version."""
    present = conn.execute(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit'"
    ).fetchone()[0]
    if not present:
        conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version == 0:
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    elif version != SCHEMA_VERSION:
        raise AuditError(
            f"database is at schema version {version}, this tool speaks {SCHEMA_VERSION}; "
            f"migrate it rather than loading into it"
        )
    conn.commit()


def json_text(value: Any) -> str:
    """Stable JSON for a column: same input, same bytes, sortable keys."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def flag(value: Any) -> int | None:
    """A JSON boolean as 0/1/NULL. Unknown is not false."""
    if value is None:
        return None
    return 1 if value else 0


def load(conn: sqlite3.Connection, where: str, envelope: dict[str, Any], replace: bool) -> dict[str, int]:
    """Insert one envelope and its projections. Returns counts for the report."""
    check_envelope(where, envelope)

    audit = envelope["audit"]
    probe = envelope["probe"]
    privileges = audit.get("privileges") or {}
    audit_id = audit["id"]

    exists = conn.execute("SELECT 1 FROM audit WHERE audit_id = ?", (audit_id,)).fetchone()
    if exists and not replace:
        raise AuditError(
            f"{audit_id}: already loaded — pass --replace to re-load it "
            f"(that also drops its grype runs, which reference the audit)"
        )
    if exists:
        # CASCADE takes collector_result, note, package, grype_run, vulnerability.
        conn.execute("DELETE FROM audit WHERE audit_id = ?", (audit_id,))

    loaded_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    with conn:
        conn.execute(
            """
            INSERT INTO audit (
                audit_id, schema_version, mode, started_at, finished_at, duration_ms,
                hostname, machine_id, boot_id, kernel, arch, container, init_system,
                uid, euid, gid, egid, is_root, cap_eff, groups, cap_eff_names,
                sample_window_ms, peak_rss_bytes, root, requested, implicit, excluded,
                loaded_at, probe_name, probe_version, probe_commit, probe_built_at,
                probe_config_sha256
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                audit_id,
                envelope["schema_version"],
                audit["mode"],
                audit.get("started_at"),
                audit.get("finished_at"),
                audit.get("duration_ms"),
                audit.get("hostname"),
                audit.get("machine_id"),
                audit.get("boot_id"),
                audit.get("kernel"),
                audit.get("arch"),
                flag(audit.get("container")),
                audit.get("init_system"),
                privileges.get("uid"),
                privileges.get("euid"),
                privileges.get("gid"),
                privileges.get("egid"),
                flag(privileges.get("is_root")),
                privileges.get("cap_eff"),
                json_text(privileges.get("groups", [])),
                json_text(privileges["cap_eff_names"]) if "cap_eff_names" in privileges else None,
                audit.get("sample_window_ms"),
                audit.get("peak_rss_bytes"),
                audit.get("root"),
                json_text(audit.get("requested", [])),
                json_text(audit.get("implicit", [])),
                json_text(audit.get("excluded", [])),
                loaded_at,
                probe.get("name"),
                probe.get("version"),
                probe.get("commit"),
                probe.get("built_at"),
                probe.get("config_sha256"),
            ),
        )

        results = 0
        notes = 0
        packages = 0
        for collector, result in sorted(envelope["results"].items()):
            error = result.get("error") or {}
            data = result.get("data")
            conn.execute(
                """
                INSERT INTO collector_result (
                    audit_id, collector, status, error_code, error_message,
                    error_detail, duration_ms, data
                ) VALUES (?,?,?,?,?,?,?,?)
                """,
                (
                    audit_id,
                    collector,
                    result.get("status"),
                    error.get("code"),
                    error.get("message"),
                    json_text(error["detail"]) if error.get("detail") is not None else None,
                    result.get("duration_ms") or 0,
                    # NULL means the probe sent null; "null" would be a string
                    # that reads like a value.
                    None if data is None else json_text(data),
                ),
            )
            results += 1

            for position, note in enumerate(result.get("notes") or []):
                conn.execute(
                    "INSERT INTO note (audit_id, collector, position, message, path) VALUES (?,?,?,?,?)",
                    (audit_id, collector, position, note.get("message", ""), note.get("path")),
                )
                notes += 1

            packages += insert_packages(conn, audit_id, collector, data)

    return {"collectors": results, "notes": notes, "packages": packages}


def insert_packages(conn: sqlite3.Connection, audit_id: str, collector: str, data: Any) -> int:
    """Project `packages` into its typed table.

    The one projection of this cut. It reads the normalized record of SPECS.md
    §6.10 and nothing else: the per-manager `sources[]` and the container
    metadata stay in `collector_result.data` until something needs to join on
    them.
    """
    if collector != "packages" or not isinstance(data, dict):
        return 0
    rows = data.get("packages")
    if not isinstance(rows, list):
        return 0

    written = 0
    for position, record in enumerate(rows):
        if not isinstance(record, dict):
            continue
        conn.execute(
            """
            INSERT INTO package (
                audit_id, position, manager, name, version, arch, source,
                source_version, status, epoch, release, db, container
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                audit_id,
                position,
                record.get("manager") or "",
                record.get("name") or "",
                # NULL is a fact: dpkg keeps stanzas it never unpacked and
                # writes no Version: for them (schema.sql, `package.version`).
                record.get("version"),
                record.get("arch"),
                record.get("source"),
                record.get("source_version"),
                record.get("status"),
                record.get("epoch"),
                record.get("release"),
                record.get("db"),
                record.get("container"),
            ),
        )
        written += 1
    return written


# --------------------------------------------------------------------------
# Asking
# --------------------------------------------------------------------------


def parse_params(pairs: Iterable[str]) -> dict[str, Any]:
    """Turn ['pattern=openssl'] into {'pattern': 'openssl'} for :placeholders."""
    params: dict[str, Any] = {}
    for pair in pairs:
        name, sep, value = pair.partition("=")
        if not sep or not name:
            raise AuditError(f"--param {pair!r}: expected NAME=VALUE")
        params[name.lstrip(":")] = value
    return params


def run_sql(
    conn: sqlite3.Connection,
    statement: str,
    params: dict[str, Any],
    limit: int,
    max_width: int = 0,
) -> int:
    """Run one statement and print the rows. Returns the row count."""
    try:
        cursor = conn.execute(statement, params)
    except sqlite3.ProgrammingError as err:
        if "binding parameter" in str(err):
            raise AuditError(f"{err} — pass it with --param NAME=VALUE") from err
        raise
    if cursor.description is None:
        # A statement that returns no rows is a mistake in this subcommand:
        # the connection is read-only, so DDL and DML cannot reach the file.
        print(f"{cursor.rowcount} row(s) affected")
        return cursor.rowcount

    headers = [column[0] for column in cursor.description]
    rows = cursor.fetchmany(limit) if limit > 0 else cursor.fetchall()
    cells = [[clip(render(value), max_width) for value in row] for row in rows]
    widths = [len(head) for head in headers]
    for row in cells:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))

    print("  ".join(head.ljust(widths[i]) for i, head in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in cells:
        print("  ".join(value.ljust(widths[i]) for i, value in enumerate(row)))
    if limit > 0 and len(rows) == limit:
        print(f"\n{limit} rows shown; --limit 0 for everything")
    return len(rows)


def clip(value: str, max_width: int) -> str:
    """Cut a cell at max_width, visibly. A silently shortened fact is a lie."""
    if max_width <= 0 or len(value) <= max_width:
        return value
    return value[: max_width - 3] + "..."


def render(value: Any) -> str:
    """A cell. NULL says so: an empty cell would read as an empty string."""
    if value is None:
        return "NULL"
    return str(value)


def query_description(path: Path) -> str:
    """The first comment line of a .sql file, for the listing."""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("--"):
            return line[2:].strip()
        if line:
            return ""
    return ""


def list_queries() -> list[tuple[str, str]]:
    if not QUERIES_DIR.is_dir():
        return []
    return [(path.stem, query_description(path)) for path in sorted(QUERIES_DIR.glob("*.sql"))]


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditdb",
        description="Load perquisition audits into SQLite and query them (Phase 2).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    load_cmd = sub.add_parser("load", help="load one or more audit envelopes")
    load_cmd.add_argument("--db", default="audit.sqlite", help="database (created if absent)")
    load_cmd.add_argument("--replace", action="store_true", help="re-load an audit that is already there")
    load_cmd.add_argument("files", nargs="+", metavar="AUDIT.json", help="envelope file, or - for stdin")

    sql_cmd = sub.add_parser("sql", help="run one read-only SQL statement")
    sql_cmd.add_argument("--db", default="audit.sqlite")
    sql_cmd.add_argument("--limit", type=int, default=200, help="rows to show; 0 for all")
    sql_cmd.add_argument("--max-width", type=int, default=80, help="cut long cells at this width; 0 for none")
    sql_cmd.add_argument("--param", action="append", default=[], metavar="NAME=VALUE")
    sql_cmd.add_argument("statement")

    run_cmd = sub.add_parser("run", help="run a named query from analysis/queries/")
    run_cmd.add_argument("--db", default="audit.sqlite")
    run_cmd.add_argument("--limit", type=int, default=200)
    run_cmd.add_argument("--max-width", type=int, default=80)
    run_cmd.add_argument("--param", action="append", default=[], metavar="NAME=VALUE")
    run_cmd.add_argument("name")

    sub.add_parser("queries", help="list the named queries")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.command == "queries":
            rows = list_queries()
            if not rows:
                print(f"no queries in {QUERIES_DIR}")
                return 0
            width = max(len(name) for name, _ in rows)
            for name, description in rows:
                print(f"{name.ljust(width)}  {description}")
            return 0

        if args.command == "load":
            conn = connect(args.db)
            ensure_schema(conn)
            for path in args.files:
                where = "stdin" if path == "-" else path
                counts = load(conn, where, read_envelope(path), args.replace)
                print(
                    f"{where}: loaded {counts['collectors']} collectors, "
                    f"{counts['packages']} packages, {counts['notes']} notes"
                )
            conn.close()
            return 0

        if args.command == "sql":
            conn = connect(args.db, readonly=True)
            run_sql(conn, args.statement, parse_params(args.param), args.limit, args.max_width)
            return 0

        if args.command == "run":
            path = QUERIES_DIR / f"{args.name}.sql"
            if not path.is_file():
                known = ", ".join(name for name, _ in list_queries()) or "none"
                raise AuditError(f"unknown query {args.name!r} (known: {known})")
            conn = connect(args.db, readonly=True)
            run_sql(conn, path.read_text(encoding="utf-8"), parse_params(args.param), args.limit, args.max_width)
            return 0

        raise AuditError(f"unknown command {args.command!r}")
    except AuditError as err:
        print(f"auditdb: {err}", file=sys.stderr)
        return EXIT_REFUSED
    except sqlite3.Error as err:
        print(f"auditdb: {err}", file=sys.stderr)
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
