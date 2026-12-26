-- Immutable per-assessment policy snapshots and append-only change evidence.
BEGIN;
ALTER TABLE cg.repositories ADD COLUMN policy_profile text NOT NULL DEFAULT 'standard'
    CHECK(policy_profile IN ('standard','strict'));
ALTER TABLE cg.repositories ADD COLUMN policy_revision integer NOT NULL DEFAULT 1
    CHECK(policy_revision BETWEEN 1 AND 1000000);
ALTER TABLE cg.scan_jobs ADD COLUMN policy_profile text NOT NULL DEFAULT 'standard'
    CHECK(policy_profile IN ('standard','strict'));
ALTER TABLE cg.scan_jobs ADD COLUMN policy_revision integer NOT NULL DEFAULT 1
    CHECK(policy_revision BETWEEN 1 AND 1000000);
ALTER TABLE cg.scan_jobs DROP CONSTRAINT scan_attempt_unique;
ALTER TABLE cg.scan_jobs ADD CONSTRAINT scan_policy_attempt_unique
    UNIQUE(enrollment_id,commit_sha,policy_revision,assessment_attempt);
ALTER TABLE cg.audit_events DROP CONSTRAINT audit_action;
ALTER TABLE cg.audit_events ADD CONSTRAINT audit_action CHECK(action IN
    ('repository.connected','repository.disconnected','repository.pr_checks_enabled','repository.pr_checks_disabled','repository.policy_changed'));
ALTER TABLE cg.audit_events ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(pg_column_size(details)<=2048);
GRANT INSERT(policy_profile,policy_revision) ON cg.scan_jobs TO cg_runtime,cg_ingress,cg_discovery;
GRANT SELECT(policy_revision) ON cg.scan_jobs TO cg_discovery;
DROP POLICY discovery_scan_insert ON cg.scan_jobs;
CREATE POLICY discovery_scan_insert ON cg.scan_jobs FOR INSERT TO cg_discovery WITH CHECK(
    trigger_type='pull_request' AND pull_request_number IS NOT NULL AND assessment_attempt=1
    AND EXISTS(SELECT 1 FROM cg.repositories r WHERE r.enrollment_id=scan_jobs.enrollment_id
      AND r.workspace_id=scan_jobs.workspace_id AND r.github_repository_id=scan_jobs.github_repository_id
      AND r.github_installation_id=scan_jobs.github_installation_id AND r.pr_checks_enabled
      AND r.policy_profile=scan_jobs.policy_profile AND r.policy_revision=scan_jobs.policy_revision));
COMMIT;
