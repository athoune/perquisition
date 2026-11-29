-- The inventory, counted: a manager with 0 rows is a manager that did not answer.
SELECT substr(p.audit_id, 1, 8) AS audit, p.manager,
       count(*) AS packages, count(DISTINCT p.name) AS names
FROM package p
GROUP BY p.audit_id, p.manager
ORDER BY p.audit_id, p.manager;
