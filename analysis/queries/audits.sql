-- One row per audit in this database: what was run, where, and how big it was.
SELECT substr(a.audit_id, 1, 8)                      AS audit,
       a.hostname,
       a.mode,
       a.started_at,
       a.probe_version,
       a.init_system,
       a.container,
       (SELECT count(*) FROM collector_result r WHERE r.audit_id = a.audit_id) AS collectors,
       (SELECT count(*) FROM package p WHERE p.audit_id = a.audit_id)          AS packages,
       (SELECT count(*) FROM note n WHERE n.audit_id = a.audit_id)             AS notes
FROM audit a
ORDER BY a.started_at;
