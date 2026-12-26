-- Opt-in automatic pull-request assessment, scoped discovery service, optional checks.
BEGIN;
ALTER TABLE cg.repositories ADD COLUMN pr_checks_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE cg.scan_jobs DROP CONSTRAINT scan_jobs_trigger_type_check;
ALTER TABLE cg.scan_jobs ADD CONSTRAINT scan_trigger_type CHECK(trigger_type IN ('push','manual','pull_request'));
ALTER TABLE cg.scan_jobs ADD COLUMN pull_request_number bigint CHECK(pull_request_number>0);
ALTER TABLE cg.scan_jobs ADD COLUMN check_delivery_state text NOT NULL DEFAULT 'disabled'
    CHECK(check_delivery_state IN ('disabled','sent','failed'));
ALTER TABLE cg.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE cg.audit_events ADD CONSTRAINT audit_action CHECK(action IN
    ('repository.connected','repository.disconnected','repository.pr_checks_enabled','repository.pr_checks_disabled'));
GRANT INSERT(pull_request_number) ON cg.scan_jobs TO cg_runtime,cg_ingress;
GRANT UPDATE(check_delivery_state) ON cg.scan_jobs TO cg_worker;
GRANT USAGE ON SCHEMA cg TO cg_discovery;
CREATE POLICY discovery_repo ON cg.repositories FOR SELECT TO cg_discovery USING(pr_checks_enabled);
CREATE POLICY discovery_scan_metadata ON cg.scan_jobs FOR SELECT TO cg_discovery USING(true);
CREATE POLICY discovery_scan_insert ON cg.scan_jobs FOR INSERT TO cg_discovery WITH CHECK(
    trigger_type='pull_request' AND pull_request_number IS NOT NULL AND assessment_attempt=1
    AND EXISTS(SELECT 1 FROM cg.repositories r WHERE r.enrollment_id=scan_jobs.enrollment_id
      AND r.workspace_id=scan_jobs.workspace_id AND r.github_repository_id=scan_jobs.github_repository_id
      AND r.github_installation_id=scan_jobs.github_installation_id AND r.pr_checks_enabled));
GRANT SELECT ON cg.repositories TO cg_discovery;
GRANT SELECT(id,workspace_id,enrollment_id,commit_sha,status,assessment_attempt) ON cg.scan_jobs TO cg_discovery;
GRANT INSERT(id,workspace_id,github_repository_id,github_installation_id,enrollment_id,commit_sha,branch_ref,
    trigger_type,assessment_attempt,pull_request_number) ON cg.scan_jobs TO cg_discovery;
COMMIT;
