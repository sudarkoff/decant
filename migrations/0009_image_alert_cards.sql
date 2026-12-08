-- Image vulnerabilities are now one dashboard card per image (`vuln:image:docker:<image>:<project>`)
-- instead of one per CVE (`vuln:<advisory>:docker:<image>:<project>`). Drop the per-CVE rows, open or
-- resolved, so the switch does not list every old CVE under "Recently resolved".
DELETE FROM alerts_state
WHERE key LIKE 'vuln:%'
  AND instr(key, ':docker:') > 0
  AND key NOT LIKE 'vuln:image:%';
