# Phase 2 — the local database

Phase 1 is the probe: one static binary, pushed onto a host, printing one JSON
envelope. Phase 2 is what you do with that envelope **on your own machine**,
where a database, a query planner and a package manager are free and nothing has
to be an optimization.

`auditdb.py` is that: `audit.json` → SQLite → SQL. Python and the standard
library only (`sqlite3` ships with Python), so Phase 2 adds no dependency to a
project whose closure is deliberately two modules (`DEPENDENCIES.md`).

## Use

```sh
# load one or more audits (the envelope is the only input)
python3 analysis/auditdb.py load --db audit.sqlite audit-2026-11-27.json
ssh host ./perquisition | python3 analysis/auditdb.py load --db audit.sqlite -

# what is in there
python3 analysis/auditdb.py run --db audit.sqlite audits
python3 analysis/auditdb.py run --db audit.sqlite status
python3 analysis/auditdb.py run --db audit.sqlite --param 'pattern=%openssl%' package-search

# anything else: one read-only statement, printed as a table
python3 analysis/auditdb.py sql --db audit.sqlite \
  "select manager, count(*) from package group by 1 order by 2 desc"

# the named queries, with their one-line description
python3 analysis/auditdb.py queries
```

`sql` and `run` open the database with `mode=ro`: they cannot write, whatever
the statement says. `load` is the only writer, and it refuses to re-load an
audit that is already there unless you pass `--replace` (which also drops the
grype runs attached to it, because the schema cascades — re-run grype after).

## The two rules

**1. Everything the probe said is kept.** Each collector's `data` is stored
verbatim in `collector_result.data`. A projection added later is a new table
plus a backfill from that JSON — never a re-run of the audit on a server that
may no longer exist, and never a schema change on the probe side.

**2. A typed table exists only where SQL has to join.** `package` is the first
projection (`SPECS.md` §6.10's normalized record, including the `container`
column that keeps five Alpine containers' packages apart from the host's). The
rest — sockets, units, VPN instances, and the `processes`/`containers` the
service graph will need — stays JSON until a query needs it. Adding one is:

```sql
CREATE TABLE path (audit_id TEXT NOT NULL, position INTEGER NOT NULL, ...);
```

plus a function shaped like `insert_packages()` and a line in `load()`. Two
hundred lines of Python, and the join is then a `SELECT` instead of a paragraph.

## NULL is a fact

The loader never substitutes `''`, `0` or `'unknown'` for a missing value:

- a dpkg stanza `dpkg` kept but never unpacked has `version = NULL` (that is a
  real state, `install ok not-installed`, not a damaged file);
- `container = 0` means "not a container"; `NULL` means the probe did not say;
- `data = NULL` means the probe sent `null`; the string `'null'` would be a
  value, and it would be a lie;
- a package record with no `manager` or no `name` is **not a row**: it is
  dropped and counted, and `load` prints the count next to the totals
  (`2 package record(s) not projected: no manager or name`). An empty string
  would be a package called `""`, and the next query would report it as fact.
  The row is not renumbered either — the hole in `package.position` says which
  `data.packages[position]` did not become a row.

The same rule governs the envelope: a malformed one is refused as one sentence
and exit code 2, never coerced. A missing `duration_ms` is not "instant", an
unknown `status` is not "ok", and a note with no message is not a note.

`--max-width` cuts long cells, visibly (`...`): a silently shortened fact reads
like the whole fact.

## Files

| File | Role |
|---|---|
| `auditdb.py` | the loader and the read-only query CLI |
| `schema.sql` | the database: `audit`, `collector_result`, `note`, `package`, `grype_run`, `vulnerability` |
| `queries/*.sql` | named queries; the first `--` line is their description |
| `tests/` | `python3 -m unittest discover -s analysis/tests` (also `make analysis-test`) |

`PRAGMA user_version` records the schema version the tool speaks; loading into a
database that carries another one is refused rather than guessed at.

## Confidentiality

An audit is confidential by `SPECS.md` §3 (hostnames, users, ports, package
versions), and so is everything derived from it. `audit*.json`, `audit.sqlite`
and `/audit*-grype/` are gitignored for that reason — keep the database and any
query output out of the repository, and out of a bug report.

## Not here yet

- **grype ingestion** — `grype_run` and `vulnerability` exist in the schema and
  the loader does not fill them; the workflow is still `packages` → SBOM
  (`syft`) → `grype sbom:` on the operator's machine, as `TODO.md` describes.
- **the service-graph projections** — `processes` (§6.17), `containers`
  (§6.18) and `supervisors` (§6.19) are specified and not yet written; their
  tables land with them, and `§3.1`'s join is what they exist to make possible.
- **the provenance projection** — it waits on the `provenance` collector being
  merged; the table is `path(audit_id, path, owner_*, location, ...)` and the
  join to `package` is by `(manager, name, version)`.
