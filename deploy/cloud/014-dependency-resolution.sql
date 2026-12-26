BEGIN;
ALTER TABLE cg.scan_jobs ADD COLUMN resolve_python boolean NOT NULL DEFAULT false;
ALTER TABLE cg.scan_jobs ADD CONSTRAINT manual_resolution CHECK(NOT resolve_python OR trigger_type='manual');
GRANT INSERT(resolve_python) ON cg.scan_jobs TO cg_runtime;
DROP POLICY scan_insert ON cg.scan_jobs;
CREATE POLICY scan_insert ON cg.scan_jobs FOR INSERT TO cg_runtime WITH CHECK(
  cg.workspace_access(workspace_id,'scan') AND
  (NOT resolve_python OR cg.workspace_access(workspace_id,'manage')));
ALTER TABLE cg.audit_events DROP CONSTRAINT audit_action;
ALTER TABLE cg.audit_events ADD CONSTRAINT audit_action CHECK(action IN
    ('repository.connected','repository.disconnected','repository.pr_checks_enabled','repository.pr_checks_disabled',
     'repository.policy_changed','repository.default_monitor_enabled','repository.default_monitor_disabled',
     'repository.scan_requested','remediation.requested','remediation.approved','dependency.resolution_requested'));
COMMIT;
