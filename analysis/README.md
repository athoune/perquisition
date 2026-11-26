# perquisition-analysis — Phase 2

Local analysis for audits produced by the `perquisition` probe. The probe runs
on the remote host and prints one JSON envelope on its STDOUT (SPECS.md §3);
this project puts that envelope into SQLite, on the operator's machine, where
scripts are cheap and ephemeral.

Phase 1 stays what it is: collection only, facts, not standards. Everything
here is the *consumer* side — no write contract, no dependency allowlist, no
vendoring of Go modules. The one thing treated with the same care is the
boundary: **an audit loaded with the wrong assumptions is worse than an audit
refused**, because the report it feeds will say "no problem" with confidence.

## Use it

```sh
uv sync                                  # once; commits to uv.lock
uv run perquisition-analysis load audit-2026-11-26.json
# -> audit-2026-11-26.sqlite next to the audit; --db chooses, --force replaces

uv run perquisition-analysis summary --db audit-2026-11-26.sqlite
uv run pytest                           # tests
```

`load` refuses an envelope it cannot honestly interpret:

- `schema_version` major ≠ 1 → refused (the probe and the analysis are
  upgraded together);
- an unknown **status** or a malformed structured error → refused;
- `ok` carrying an error, `skipped`/`error` carrying neither error nor note →
  refused (the invariants `Result.Validate()` guarantees probe-side);
- an unknown **error code** → accepted and recorded as-is: the closed list of
  `internal/engine/status.go` grows with a minor bump, and the loader records
  what the probe said rather than guessing it away.

A load is one transaction: a rejected audit leaves no half-loaded database.

## The schema

| Table | Row | Content |
|---|---|---|
| `audit` | one per `audit.id` | run context: identity, mode, privileges, probe version, `loaded_at` (ingestion provenance) |
| `collector_result` | one per audit × collector | status, structured error, and the raw `data` as JSON |
| `note` | one per audit × collector × note | human context the probe attached |
| `package` | one per audit × record | projection of `results['packages'].data.packages` (SPECS.md §6.10) |

Decisions worth knowing:

- **A database holds many audits.** The envelope correlates successive audits
  of a machine on `audit.id`, so every table carries `audit_id`; load a week of
  audits into one file and compare them with plain SQL.
- **Only `packages` gets a table.** It is the analysis flagship and the input
  of the SBOM/Grype branch to come. Every other collector stays reachable
  through `json_extract(collector_result.data, '$.…')` — a projection that
  drops a field is a bug found only after it is trusted. Adding a table means
  the projection became the thing you query every day.
- **`package.version` can be NULL, and the NULL is a fact.** dpkg keeps
  entries it never unpacked (`install ok not-installed`, typically a foreign
  architecture) and records no `Version:` for them; the probe reports
  `"version": null` rather than dropping the entry and disagreeing with the
  database's own tally (SPECS.md §1.3 — `null` plus a note beats a confident
  wrong value). So `WHERE version IS NULL` is a real query, and `version = ''`
  never happens: an empty string is refused at load time, like a missing field.
- **`data` keeps the JSON.** The SQLite is a lossless projection of the JSON,
  never a replacement for it; the raw audit file remains the source of truth.

```sql
-- What did the two audits disagree about?
SELECT a.hostname, c.collector, c.status
FROM collector_result c JOIN audit a USING (audit_id)
ORDER BY a.started_at;

-- Dpkg inventory across every loaded audit
SELECT DISTINCT name, version FROM package WHERE manager = 'dpkg' ORDER BY name;

-- Collector failures worth a look, by the probe's own reason codes
SELECT error_code, COUNT(*) FROM collector_result
WHERE status IN ('partial', 'error') GROUP BY error_code ORDER BY 2 DESC;
```

## Fixtures

`tests/fixtures/audit-offline.json` is produced by the **real probe**, never
hand-written — a hand-written envelope drifts from SPECS.md §3 the day the
schema moves:

```sh
analysis/tests/fixtures/regenerate.sh   # go run --root fixtures/root | sanitize
```

The fixture root is a miniature Debian tree (os-release + dpkg status), so the
envelope carries real `distribution` and `packages` data alongside the offline
degradations (`offline_mode`, `not_found`, partial `init`). The sanitizer
strips host identity (hostname, machine_id, boot_id, absolute root path) — an
audit is confidential by SPECS.md §3, fixture or not. Regenerate and commit
the diff after any envelope change.

## Scope

- **Now**: envelope → SQLite, faithful and loud about disagreement.
- **Next branch**: the SBOM/Grype path — `packages` facts → CycloneDX with
  `--distro` from `distribution`, `grype sbom:… -o json`, raw report stored
  beside the load.
