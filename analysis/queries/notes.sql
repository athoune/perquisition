-- Everything the probe wanted to say and did not put in a status.
SELECT substr(n.audit_id, 1, 8) AS audit, n.collector, n.position, n.message, n.path
FROM note n
ORDER BY n.audit_id, n.collector, n.position;
