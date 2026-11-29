-- The stanzas dpkg kept but never unpacked: NULL version is a fact, not a gap.
SELECT substr(p.audit_id, 1, 8) AS audit, p.manager, p.name, p.status, p.db
FROM package p
WHERE p.version IS NULL
ORDER BY p.audit_id, p.name;
