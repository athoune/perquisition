"""Tests for the Phase 2 loader. Standard library only: `python3 -m unittest`.

Run from the repository root:

    python3 -m unittest discover -s analysis/tests -v
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import auditdb  # noqa: E402

FIXTURE = Path(__file__).resolve().parents[2] / "schema" / "fixtures" / "audit-offline.json"


def envelope_with(packages):
    """A minimal valid envelope, for the cases the big fixture cannot express."""
    return {
        "schema_version": "1.0.0",
        "probe": {"name": "perquisition", "version": "0.4.0"},
        "audit": {"id": "test-audit", "mode": "live", "started_at": "2026-11-29T10:00:00Z"},
        "results": {
            "packages": {
                "status": "ok",
                "error": None,
                "duration_ms": 1,
                "data": {"packages": packages},
            }
        },
    }


class DatabaseCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "audit.sqlite"
        self.conn = auditdb.connect(self.db)
        self.addCleanup(self.conn.close)
        auditdb.ensure_schema(self.conn)

    def load(self, envelope, replace=False):
        return auditdb.load(self.conn, "test", envelope, replace)

    def rows(self, statement, params=()):
        return self.conn.execute(statement, params).fetchall()


class TestLoad(DatabaseCase):
    def test_loads_the_fixture(self):
        counts = auditdb.load(self.conn, "fixture", auditdb.read_envelope(str(FIXTURE)), False)

        self.assertGreater(counts["collectors"], 0)
        self.assertGreater(counts["packages"], 0)

        audit = self.rows("SELECT mode, container, is_root, probe_version, loaded_at FROM audit")[0]
        self.assertEqual(audit[0], "offline")
        # A JSON false is 0, not NULL: "not a container" is an answer.
        self.assertEqual(audit[1], 0)
        self.assertEqual(audit[2], 0)
        self.assertTrue(audit[4], "loaded_at must be stamped by this database")

        self.assertEqual(
            len(self.rows("SELECT 1 FROM collector_result")), counts["collectors"]
        )
        self.assertEqual(len(self.rows("SELECT 1 FROM package")), counts["packages"])

    def test_keeps_each_collector_payload_verbatim(self):
        envelope = auditdb.read_envelope(str(FIXTURE))
        self.load(envelope)

        stored = self.rows("SELECT data FROM collector_result WHERE collector = 'packages'")[0][0]
        self.assertEqual(json.loads(stored), envelope["results"]["packages"]["data"])

    def test_a_null_payload_is_null_not_the_string_null(self):
        envelope = envelope_with([])
        envelope["results"]["sudo"] = {"status": "skipped", "error": {"code": "offline_mode", "message": "offline"}, "duration_ms": 0, "data": None}
        self.load(envelope)

        stored = self.rows("SELECT data FROM collector_result WHERE collector = 'sudo'")[0][0]
        self.assertIsNone(stored)

    def test_refuses_a_second_load_until_replace(self):
        envelope = auditdb.read_envelope(str(FIXTURE))
        counts = self.load(envelope)

        with self.assertRaises(auditdb.AuditError) as caught:
            self.load(envelope)
        self.assertIn("--replace", str(caught.exception))

        self.load(envelope, replace=True)
        # Replace, not append: the cascade took the children with the parent,
        # and the counts come back identical rather than doubled.
        self.assertEqual(len(self.rows("SELECT 1 FROM audit")), 1)
        self.assertEqual(len(self.rows("SELECT 1 FROM package")), counts["packages"])
        self.assertEqual(len(self.rows("SELECT 1 FROM collector_result")), counts["collectors"])

    def test_refuses_another_envelope_major(self):
        envelope = envelope_with([])
        envelope["schema_version"] = "2.0.0"
        with self.assertRaises(auditdb.AuditError) as caught:
            self.load(envelope)
        self.assertIn("2.0.0", str(caught.exception))

    def test_refuses_something_that_is_not_an_envelope(self):
        with self.assertRaises(auditdb.AuditError) as caught:
            self.load({"schema_version": "1.0.0"})
        self.assertIn("missing", str(caught.exception))


class TestEnvelopeValidation(DatabaseCase):
    """A malformed envelope is a refusal, not a traceback.

    Each of these used to reach a `.get` on a string deep inside the load, which
    is an `AttributeError`: exit 1, a Python stack on the operator's terminal,
    and — worse — an `audit` row already written when it happened later than the
    first insert. The loader's contract is the other one: `AuditError`, exit 2,
    one sentence, nothing stored.
    """

    def refused(self, mutate) -> str:
        envelope = envelope_with([])
        mutate(envelope)
        with self.assertRaises(auditdb.AuditError) as caught:
            self.load(envelope)
        # Refused before the first INSERT: a half-loaded audit is worse than
        # none, because the next attempt says "already loaded".
        self.assertEqual(self.rows("SELECT count(*) FROM audit")[0][0], 0)
        return str(caught.exception)

    def test_refuses_a_probe_that_is_not_an_object(self):
        def mutate(envelope):
            envelope["probe"] = "perquisition"

        self.assertIn("probe", self.refused(mutate))

    def test_refuses_a_probe_with_no_name(self):
        def mutate(envelope):
            envelope["probe"] = {"version": "0.4.0"}

        self.assertIn("probe.name", self.refused(mutate))

    def test_refuses_a_result_that_is_not_an_object(self):
        def mutate(envelope):
            envelope["results"]["packages"] = "boom"

        self.assertIn("results.packages", self.refused(mutate))

    def test_refuses_privileges_that_are_not_an_object(self):
        def mutate(envelope):
            envelope["audit"]["privileges"] = "root"

        self.assertIn("privileges", self.refused(mutate))

    def test_refuses_a_status_outside_the_closed_list(self):
        def mutate(envelope):
            envelope["results"]["packages"]["status"] = "fine"

        self.assertIn("not one of", self.refused(mutate))

    def test_refuses_a_missing_duration(self):
        def mutate(envelope):
            envelope["results"]["packages"]["duration_ms"] = None

        self.assertIn("duration_ms", self.refused(mutate))

    def test_refuses_a_boolean_duration(self):
        # `True` is an `int` in Python and would load as one millisecond.
        def mutate(envelope):
            envelope["results"]["packages"]["duration_ms"] = True

        self.assertIn("duration_ms", self.refused(mutate))

    def test_refuses_a_negative_duration(self):
        def mutate(envelope):
            envelope["results"]["packages"]["duration_ms"] = -1

        self.assertIn("duration_ms", self.refused(mutate))

    def test_refuses_an_error_that_is_not_an_object(self):
        def mutate(envelope):
            envelope["results"]["packages"]["error"] = "offline"

        self.assertIn("error", self.refused(mutate))

    def test_refuses_a_note_without_a_message(self):
        def mutate(envelope):
            envelope["results"]["packages"]["notes"] = [{"path": "var/lib/dpkg/status"}]

        self.assertIn("notes[0]", self.refused(mutate))

    def test_refuses_an_empty_note_message(self):
        def mutate(envelope):
            envelope["results"]["packages"]["notes"] = [{"message": ""}]

        self.assertIn("notes[0]", self.refused(mutate))


class TestPackageProjection(DatabaseCase):
    def test_a_null_version_stays_null(self):
        self.load(
            envelope_with(
                [
                    {
                        "manager": "dpkg",
                        "name": "libfoo:i386",
                        "version": None,
                        "status": "install ok not-installed",
                        "db": "/var/lib/dpkg/status",
                    }
                ]
            )
        )
        row = self.rows("SELECT version, status FROM package")[0]
        self.assertIsNone(row[0], "an absent version must not become '' or 'unknown'")
        self.assertEqual(row[1], "install ok not-installed")

    def test_ignores_collectors_that_are_not_packages(self):
        envelope = envelope_with([])
        envelope["results"]["network"] = {
            "status": "ok",
            "error": None,
            "duration_ms": 0,
            "data": {"sockets": [{"proto": "tcp"}]},
        }
        counts = self.load(envelope)
        self.assertEqual(counts["packages"], 0)

    def test_a_record_without_a_name_is_skipped_and_counted(self):
        # `package.manager`/`name` are NOT NULL, so an unidentifiable record
        # cannot be a row — and `{"manager": "dpkg", "name": ""}` would be a
        # package called "", which `no-version.sql` would then show as fact.
        counts = self.load(
            envelope_with(
                [
                    {"manager": "dpkg", "name": "coreutils", "version": "9.1-1"},
                    {"manager": "dpkg"},
                    "not a record",
                    {"name": "orphan"},
                ]
            )
        )
        self.assertEqual(counts["packages"], 1)
        self.assertEqual(counts["unprojected_packages"], 3)
        self.assertEqual(len(self.rows("SELECT 1 FROM package")), 1)
        self.assertEqual(self.rows("SELECT name FROM package"), [("coreutils",)])

    def test_a_skipped_record_leaves_its_position_empty(self):
        # Positions are not renumbered: the hole in `package.position` is the
        # evidence that `data.packages[position]` did not become a row.
        self.load(
            envelope_with(
                [
                    {"manager": "dpkg", "name": "coreutils", "version": "9.1-1"},
                    {"manager": "dpkg"},
                    {"manager": "dpkg", "name": "bash", "version": "5.2"},
                ]
            )
        )
        positions = [row[0] for row in self.rows("SELECT position FROM package ORDER BY position")]
        self.assertEqual(positions, [0, 2])


class TestQueries(DatabaseCase):
    def test_every_named_query_runs(self):
        self.load(auditdb.read_envelope(str(FIXTURE)))
        params = {"pattern": "%openssl%"}

        names = auditdb.list_queries()
        self.assertGreaterEqual(len(names), 4)
        for name, description in names:
            self.assertTrue(description, f"{name}.sql has no leading comment")
            statement = (auditdb.QUERIES_DIR / f"{name}.sql").read_text(encoding="utf-8")
            # Raises on a typo, a missing column or a bad join.
            self.conn.execute(statement, params).fetchall()

    def test_the_read_only_connection_refuses_a_write(self):
        self.load(auditdb.read_envelope(str(FIXTURE)))
        ro = auditdb.connect(self.db, readonly=True)
        self.addCleanup(ro.close)
        with self.assertRaises(sqlite3.Error):
            ro.execute("DELETE FROM audit")

    def test_null_is_rendered_as_a_word(self):
        self.assertEqual(auditdb.render(None), "NULL")
        self.assertEqual(auditdb.render(0), "0")


if __name__ == "__main__":
    unittest.main()
