-- Efficient latest-default-branch posture and history queries over existing evidence.
BEGIN;
CREATE INDEX scan_repository_history ON cg.scan_jobs
    (enrollment_id,policy_revision,branch_ref,created_at DESC,id DESC)
    WHERE pull_request_number IS NULL;
COMMIT;
