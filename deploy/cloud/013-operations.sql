-- Service liveness and attribution, without exposing credentials or other tenant data.
BEGIN;
ALTER TABLE cg.audit_events ADD COLUMN actor_id uuid DEFAULT nullif(current_setting('cg.actor_id',true),'')::uuid REFERENCES cg.workspaces(id);
ALTER TABLE cg.audit_events DROP CONSTRAINT audit_action;
ALTER TABLE cg.audit_events ADD CONSTRAINT audit_action CHECK(action IN
    ('repository.connected','repository.disconnected','repository.pr_checks_enabled','repository.pr_checks_disabled',
     'repository.policy_changed','repository.default_monitor_enabled','repository.default_monitor_disabled',
     'repository.scan_requested','remediation.requested','remediation.approved'));
DROP POLICY audit_insert ON cg.audit_events;
CREATE POLICY audit_insert ON cg.audit_events FOR INSERT TO cg_runtime WITH CHECK(
  (action='repository.scan_requested' AND cg.workspace_access(workspace_id,'scan'))
  OR cg.workspace_access(workspace_id,'manage'));
CREATE TABLE cg.service_heartbeats (
  service text PRIMARY KEY CHECK(service IN ('cg_worker','cg_remediator','cg_discovery')),
  last_seen timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE cg.service_heartbeats ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.service_heartbeats FORCE ROW LEVEL SECURITY;
CREATE POLICY heartbeat_read ON cg.service_heartbeats FOR SELECT TO cg_runtime USING(true);
CREATE POLICY heartbeat_role ON cg.service_heartbeats TO cg_worker,cg_remediator,cg_discovery USING(service=current_user)
   WITH CHECK(service=current_user);
GRANT SELECT ON cg.service_heartbeats TO cg_runtime;
GRANT SELECT,INSERT,UPDATE(last_seen) ON cg.service_heartbeats TO cg_worker,cg_remediator,cg_discovery;
COMMIT;
