-- Find a package by name. Needs --param pattern=%openssl%.
SELECT substr(p.audit_id, 1, 8) AS audit, p.manager, p.name, p.version, p.arch, p.source
FROM package p
WHERE p.name LIKE :pattern
ORDER BY p.audit_id, p.name, p.version;
