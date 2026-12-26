-- Preserve every assessment and permit bounded, explicit retries of incomplete evidence.
BEGIN;
ALTER TABLE cg.scan_jobs ADD COLUMN assessment_attempt smallint NOT NULL DEFAULT 1
    CHECK(assessment_attempt BETWEEN 1 AND 3);
ALTER TABLE cg.scan_jobs DROP CONSTRAINT scan_jobs_enrollment_id_commit_sha_key;
ALTER TABLE cg.scan_jobs ADD CONSTRAINT scan_attempt_unique
    UNIQUE(enrollment_id,commit_sha,assessment_attempt);
CREATE UNIQUE INDEX scan_one_active_commit ON cg.scan_jobs(enrollment_id,commit_sha)
    WHERE status IN ('queued','running');
GRANT INSERT(assessment_attempt) ON cg.scan_jobs TO cg_runtime,cg_ingress;
COMMIT;
