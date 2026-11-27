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

## Grype

```sh
uv run perquisition-analysis grype --db audit-2026-11-26.sqlite
# --audit ID      when the database holds several audits
# --distro x:y    override the distro context (default: the audit's facts)
# --out DIR       where the SBOM and the report files go (default: <db>-grype/)
```

The command builds a CycloneDX SBOM from the `package` table, runs the local
`grype` binary on it (`sbom:` input), stores the report's matches in SQLite,
and writes **both documents untouched beside the database** — `sbom-<id>.json`
and `report-<id>.json`, with their sha256 in the `grype_run` row. The SQLite
is a projection of grype's answer, never its only copy.

What the pipeline refuses rather than reports:

| Refused | Why |
|---|---|
| no distribution facts, or a null `VERSION_ID` | Grype's OS matching is namespaced (`debian:12`); scanning blind answers "no vulnerabilities" for every OS package |
| a DB grype itself calls `valid: false` | "0 findings" from a database grype rejected is a lie — run `grype db update` |
| a report echoing another distro than requested | the matches were namespaced against the wrong distribution |
| an unknown report shape, a missing `descriptor.version` or `configuration` | the run must be attributable to a tool and a configuration |

Decisions worth knowing:

- **`--config` replaces grype's config discovery.** A `~/.grype.yaml` or a
  `.grype.yaml` in the working directory carries `ignore:` rules that
  silently delete matches (verified on 0.122.1: a cwd ignore drops the
  fixture from 54 matches to 53). Every run therefore uses the packaged
  `data/grype.yaml`, and grype's *effective* configuration is echoed inside
  the report itself (`descriptor.configuration`), whose sha256 is stored.
- **Runs are history, not overwrites.** Re-scanning after a DB refresh
  appends `run 2`, `run 3`…: yesterday's matches stay queryable next to
  today's.
- **`--fail-on` is never passed.** Exit codes belong to a threshold policy
  this tool does not have; it reads the report instead.
- **`package` rows without an honest purl get no purl.** `dpkg`/`apk`/`rpm`
  map to a scheme; `pacman`/`gentoo` records and versionless entries carry a
  `perquisition:purl_omitted` property instead of a guess — they will not be
  matched, and the SBOM says so out loud.

Useful queries:

```sql
-- Current findings for one audit, worst first
SELECT severity, vuln_id, package_name, fix_versions
FROM vulnerability v JOIN grype_run r USING (audit_id, run)
WHERE r.audit_id = ? ORDER BY r.run DESC, severity;

-- Did a DB refresh change the answer?
SELECT run, db_built, matches FROM grype_run WHERE audit_id = ? ORDER BY run;

-- What is still unfixed?
SELECT vuln_id, package_name FROM vulnerability
WHERE fix_state != 'fixed' ORDER BY severity;
```

## Fixtures

`tests/fixtures/audit-offline.json` is produced by the **real probe**, never
hand-written — a hand-written envelope drifts from SPECS.md §3 the day the
schema moves:

```sh
analysis/tests/fixtures/regenerate.sh        # probe --root fixtures/root | sanitize
analysis/tests/fixtures/regenerate-grype.sh  # real grype -> sbom + report fixtures
```

The fixture root is a miniature Debian tree (os-release + dpkg status), so the
envelope carries real `distribution` and `packages` data alongside the offline
degradations (`offline_mode`, `not_found`, partial `init`). The sanitizer
strips host identity (hostname, machine_id, boot_id, absolute root path) — an
audit is confidential by SPECS.md §3, fixture or not. Regenerate and commit
the diff after any envelope change.

`sbom-debian12.json` and `grype-report-debian12.json` are a real grype run
against that audit (needs grype + `grype db update`): the SBOM is
byte-deterministic, the report's matches are whatever the vulnerability
database said that day — refreshing the fixtures after a DB update is
expected, and the diff is the commit. Tests parse the committed report; only
`test_grype_real.py` touches a live grype, and it skips itself where grype or
its database is absent, so CI stays offline.

## Scope

- **Now**: envelope → SQLite (faithful and loud about disagreement), plus the
  SBOM/Grype path: CycloneDX from the package table, `--distro` from the
  distribution facts, raw report stored beside the load with its provenance.
- **Later**: EOL/lifecycle knowledge base, richer per-collector projections
  when a query earns one.
