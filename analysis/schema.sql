-- Schema of the local audit database (Phase 2).
--
-- This is not the envelope's schema: `schema/envelope.schema.json` describes
-- what the probe sends over the wire, and this file describes what the local
-- phase stores after reading it. The two move independently on purpose
-- (`DATA-CHANGELOG.md` versions the probe's `data` payloads, `probe.version`
-- gates capabilities, `audit.schema_version` versions this file).
--
-- Two rules, both of them the reason this is a schema and not just a dump:
--
--   1. Everything the probe said is kept. `collector_result.data` holds each
--      collector's payload verbatim, including the ones no typed table
--      projects: a projection added later is a new table plus a backfill from
--      JSON, never a re-run of the audit on someone else's server.
--   2. A typed table exists only where SQL needs to join on it. `package` is
--      the first projection, not the shape of the database: `note`,
--      `grype_run`/`vulnerability` and the process/path tables the service
--      graph will need are the same idea, one collector at a time.
--
-- NULL means "the probe said nothing", never "empty": a dpkg stanza with no
-- Version:, an audit whose privilege block `/proc` was unreadable, a container
-- whose runtime could not be asked. The loader never substitutes '' or 0 for a
-- missing fact (SPECS.md §1.3, and the comments in the columns below).
--
-- Applied by `analysis/auditdb.py load` when the database has no tables yet;
-- `PRAGMA user_version` records the version so a future migration has an
-- anchor.

CREATE TABLE audit (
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
CREATE TABLE collector_result (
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
CREATE TABLE grype_run (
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
CREATE TABLE note (
    audit_id  TEXT NOT NULL REFERENCES audit(audit_id) ON DELETE CASCADE,
    collector TEXT NOT NULL,
    position  INTEGER NOT NULL,
    message   TEXT NOT NULL,
    path      TEXT,
    PRIMARY KEY (audit_id, collector, position)
);
CREATE TABLE package (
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
CREATE TABLE vulnerability (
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
CREATE INDEX idx_note_collector ON note (audit_id, collector);
CREATE INDEX idx_package_name ON package (audit_id, name);
CREATE INDEX idx_result_status ON collector_result (audit_id, status);
CREATE INDEX idx_vuln_id ON vulnerability (audit_id, vuln_id);
CREATE INDEX idx_vuln_package ON vulnerability (audit_id, package_name);
CREATE INDEX idx_vuln_severity ON vulnerability (audit_id, severity);
