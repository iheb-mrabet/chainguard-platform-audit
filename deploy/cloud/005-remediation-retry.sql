-- Preserve every failed attempt and quota consumption; only explicitly consented retries.
BEGIN;
ALTER TABLE cg.remediations DROP CONSTRAINT remediations_scan_id_finding_index_key;
CREATE UNIQUE INDEX remediation_one_nonfailed ON cg.remediations(scan_id,finding_index)
    WHERE status<>'failed';
CREATE INDEX remediation_attempt_history ON cg.remediations(scan_id,finding_index,created_at DESC);
COMMIT;
