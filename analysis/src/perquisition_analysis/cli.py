"""Command line entry point: `perquisition-analysis <command>`.

Deliberately small. This is the local side of the fence, where scripts are
ephemeral — the CLI only does the two things every analysis needs: put an audit
into SQLite, and show what is in there.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from . import __version__
from .db import DatabaseError, connect, load_file
from .envelope import EnvelopeError


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (EnvelopeError, DatabaseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        print(f"error: sqlite: {exc}", file=sys.stderr)
        return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="perquisition-analysis",
        description="Load perquisition audits into SQLite and look at them.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    load = sub.add_parser("load", help="load an audit JSON into a SQLite database")
    load.add_argument("audit", help="audit file as emitted on the probe's STDOUT")
    load.add_argument(
        "--db",
        help="destination database (default: the audit file with a .sqlite suffix)",
    )
    load.add_argument(
        "--force",
        action="store_true",
        help="replace the rows of an audit id already present",
    )
    load.set_defaults(func=_cmd_load)

    summary = sub.add_parser("summary", help="print what the database holds")
    summary.add_argument("--db", required=True, help="database to summarize")
    summary.set_defaults(func=_cmd_summary)
    return parser


def _cmd_load(args: argparse.Namespace) -> int:
    audit_path = Path(args.audit)
    db_path = Path(args.db) if args.db else audit_path.with_suffix(".sqlite")
    conn = connect(db_path)
    try:
        audit_id = load_file(conn, audit_path, force=args.force)
        counts = {
            status: n
            for status, n in conn.execute(
                "SELECT status, COUNT(*) FROM collector_result"
                " WHERE audit_id = ? GROUP BY status ORDER BY status",
                (audit_id,),
            )
        }
        total_packages = conn.execute(
            "SELECT COUNT(*) FROM package WHERE audit_id = ?", (audit_id,)
        ).fetchone()[0]
    finally:
        conn.close()
    breakdown = ", ".join(f"{status}={n}" for status, n in counts.items())
    print(f"loaded {audit_id} -> {db_path} ({breakdown}; packages={total_packages})")
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    try:
        has_schema = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit'"
        ).fetchone()
        if has_schema is None:
            print("no audit loaded")
            return 0
        audits = conn.execute(
            "SELECT audit_id, hostname, mode, schema_version, probe_version,"
            " started_at FROM audit ORDER BY loaded_at, audit_id"
        ).fetchall()
        if not audits:
            print("no audit loaded")
            return 0
        for audit in audits:
            print(
                f"audit {audit['audit_id']}  host={audit['hostname']!r}"
                f"  mode={audit['mode']}  envelope={audit['schema_version']}"
                f"  probe={audit['probe_version']}  started={audit['started_at']}"
            )
            for row in conn.execute(
                "SELECT collector, status, error_code, duration_ms"
                " FROM collector_result WHERE audit_id = ?"
                " ORDER BY collector",
                (audit["audit_id"],),
            ):
                reason = f"  ({row['error_code']})" if row["error_code"] else ""
                print(
                    f"  {row['collector']:<16} {row['status']:<8}"
                    f" {row['duration_ms']:>6} ms{reason}"
                )
            packages = conn.execute(
                "SELECT COUNT(DISTINCT manager), COUNT(*) FROM package"
                " WHERE audit_id = ?",
                (audit["audit_id"],),
            ).fetchone()
            print(f"  packages: {packages[1]} records, {packages[0]} managers")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
