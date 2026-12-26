-- Explicit manual reassessments retain historical results and have their own bounded retry budget.
BEGIN;
ALTER TABLE cg.scan_jobs DROP CONSTRAINT scan_jobs_assessment_attempt_check;
ALTER TABLE cg.scan_jobs ADD CONSTRAINT scan_jobs_assessment_attempt_check
    CHECK(assessment_attempt BETWEEN 1 AND 5000);
-- NULL denotes a pre-migration assessment: its retry count is assessment_attempt - 1.
ALTER TABLE cg.scan_jobs ADD COLUMN retry_count smallint
    CHECK(retry_count BETWEEN 0 AND 2 AND retry_count < assessment_attempt);
GRANT INSERT(retry_count) ON cg.scan_jobs TO cg_runtime,cg_ingress,cg_discovery;
COMMIT;
