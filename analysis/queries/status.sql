-- What the probe answered, and where it degraded: one row per audit and collector.
SELECT substr(r.audit_id, 1, 8) AS audit,
       r.collector,
       r.status,
       r.error_code,
       r.error_message,
       (SELECT count(*) FROM note n
         WHERE n.audit_id = r.audit_id AND n.collector = r.collector) AS notes
FROM collector_result r
ORDER BY r.audit_id, r.status = 'ok', r.collector;
