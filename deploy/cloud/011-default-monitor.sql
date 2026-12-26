-- Independently opt into default-branch monitoring. Existing repositories remain unchanged.
BEGIN;
ALTER TABLE cg.repositories ADD COLUMN default_monitor_enabled boolean NOT NULL DEFAULT false;
DROP POLICY discovery_repo ON cg.repositories;
CREATE POLICY discovery_repo ON cg.repositories FOR SELECT TO cg_discovery
    USING(pr_checks_enabled OR default_monitor_enabled);
GRANT SELECT(branch_ref,pull_request_number,delivery_state) ON cg.scan_jobs TO cg_discovery;
DROP POLICY discovery_scan_insert ON cg.scan_jobs;
CREATE POLICY discovery_scan_insert ON cg.scan_jobs FOR INSERT TO cg_discovery WITH CHECK(
    EXISTS(SELECT 1 FROM cg.repositories r WHERE r.enrollment_id=scan_jobs.enrollment_id
      AND r.workspace_id=scan_jobs.workspace_id AND r.github_repository_id=scan_jobs.github_repository_id
      AND r.github_installation_id=scan_jobs.github_installation_id
      AND r.policy_profile=scan_jobs.policy_profile AND r.policy_revision=scan_jobs.policy_revision
      AND ((trigger_type='pull_request' AND pull_request_number IS NOT NULL AND assessment_attempt=1 AND r.pr_checks_enabled)
        OR (trigger_type='push' AND pull_request_number IS NULL AND r.default_monitor_enabled
            AND branch_ref='refs/heads/'||r.default_branch))));
ALTER TABLE cg.audit_events DROP CONSTRAINT audit_action;
ALTER TABLE cg.audit_events ADD CONSTRAINT audit_action CHECK(action IN
    ('repository.connected','repository.disconnected','repository.pr_checks_enabled','repository.pr_checks_disabled',
     'repository.policy_changed','repository.default_monitor_enabled','repository.default_monitor_disabled'));
COMMIT;
