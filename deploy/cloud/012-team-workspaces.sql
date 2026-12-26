-- Existing identity rows remain personal workspaces; team rows are never login identities.
BEGIN;
ALTER TABLE cg.workspaces ADD COLUMN kind text NOT NULL DEFAULT 'personal' CHECK(kind IN ('personal','team'));
ALTER TABLE cg.workspaces ADD COLUMN created_by uuid REFERENCES cg.workspaces(id);
ALTER TABLE cg.workspaces ADD COLUMN display_name text CHECK(length(display_name) BETWEEN 1 AND 100);
ALTER TABLE cg.workspaces DROP CONSTRAINT workspace_identity;
ALTER TABLE cg.workspaces ADD CONSTRAINT workspace_identity CHECK(
    (kind='personal' AND (github_user_id IS NOT NULL OR google_subject IS NOT NULL) AND display_name IS NULL AND created_by IS NULL)
 OR (kind='team' AND github_user_id IS NULL AND github_login IS NULL AND google_subject IS NULL AND google_email IS NULL AND display_name IS NOT NULL AND created_by IS NOT NULL AND created_by<>id));

CREATE TABLE cg.workspace_members (
    workspace_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    member_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    role text NOT NULL CHECK(role IN ('owner','admin','analyst','viewer')),
    joined_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(workspace_id,member_id),
    CHECK(workspace_id<>member_id)
);
CREATE UNIQUE INDEX team_one_owner ON cg.workspace_members(workspace_id) WHERE role='owner';
CREATE INDEX memberships_by_member ON cg.workspace_members(member_id,workspace_id);
CREATE TABLE cg.team_invites (
    token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
    workspace_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    target_github_id bigint NOT NULL CHECK(target_github_id>0),
    target_login text NOT NULL CHECK(length(target_login) BETWEEN 1 AND 100),
    role text NOT NULL CHECK(role IN ('admin','analyst','viewer')),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(workspace_id,target_github_id)
);
CREATE TABLE cg.team_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    actor_id uuid NOT NULL REFERENCES cg.workspaces(id),
    action text NOT NULL CHECK(action IN ('team.created','member.invited','invite.revoked','member.joined','member.role_changed','member.removed')),
    target text CHECK(length(target)<=100),
    details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(pg_column_size(details)<=1024),
    occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX team_events_recent ON cg.team_events(workspace_id,id DESC);
ALTER TABLE cg.workspace_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.workspace_members FORCE ROW LEVEL SECURITY;
ALTER TABLE cg.team_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.team_invites FORCE ROW LEVEL SECURITY;
ALTER TABLE cg.team_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.team_events FORCE ROW LEVEL SECURITY;
CREATE POLICY member_read ON cg.workspace_members FOR SELECT TO cg_runtime USING(
    member_id=nullif(current_setting('cg.actor_id',true),'')::uuid OR
    (workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid AND EXISTS(
        SELECT 1 FROM cg.workspaces w WHERE w.id=workspace_members.workspace_id
          AND w.created_by=nullif(current_setting('cg.actor_id',true),'')::uuid))
);
CREATE POLICY invite_read ON cg.team_invites FOR SELECT TO cg_runtime USING(
    (workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid AND EXISTS(
        SELECT 1 FROM cg.workspaces w WHERE w.id=team_invites.workspace_id
          AND w.created_by=nullif(current_setting('cg.actor_id',true),'')::uuid)) OR
    target_github_id IN (SELECT github_user_id FROM cg.workspaces WHERE id=nullif(current_setting('cg.actor_id',true),'')::uuid AND kind='personal'));
-- Used by the tenant data policies; invoker rights only, fixed search path.
CREATE FUNCTION cg.workspace_access(target uuid, capability text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,cg AS $$
 SELECT target=nullif(current_setting('cg.workspace_id',true),'')::uuid AND EXISTS(
    SELECT 1 FROM cg.workspaces w WHERE w.id=target AND (
      (w.kind='personal' AND (nullif(current_setting('cg.actor_id',true),'') IS NULL OR w.id=nullif(current_setting('cg.actor_id',true),'')::uuid))
      OR (w.kind='team' AND EXISTS(SELECT 1 FROM cg.workspace_members m WHERE m.workspace_id=w.id
          AND m.member_id=nullif(current_setting('cg.actor_id',true),'')::uuid
          AND (capability='read' OR (capability='scan' AND m.role IN ('owner','admin','analyst'))
          OR (capability='manage' AND m.role IN ('owner','admin')) OR (capability='owner' AND m.role='owner'))))
    ))
$$;
REVOKE ALL ON FUNCTION cg.workspace_access(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cg.workspace_access(uuid,text) TO cg_runtime;
-- Only the creator bootstrap, a current owner, or the intended invitee can insert membership.
CREATE POLICY member_insert ON cg.workspace_members FOR INSERT TO cg_runtime WITH CHECK(
    workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid AND
    ((role='owner' AND member_id=nullif(current_setting('cg.actor_id',true),'')::uuid
      AND EXISTS(SELECT 1 FROM cg.workspaces w WHERE w.id=workspace_id AND w.kind='team' AND w.created_by=member_id))
     OR (role<>'owner' AND member_id=nullif(current_setting('cg.actor_id',true),'')::uuid
        AND EXISTS(SELECT 1 FROM cg.team_invites i JOIN cg.workspaces u ON u.github_user_id=i.target_github_id
          WHERE i.workspace_id=workspace_members.workspace_id AND i.role=workspace_members.role
            AND i.expires_at>now() AND u.id=workspace_members.member_id))));
CREATE POLICY member_update ON cg.workspace_members FOR UPDATE TO cg_runtime USING(
    cg.workspace_access(workspace_id,'owner') AND role<>'owner')
    WITH CHECK(cg.workspace_access(workspace_id,'owner') AND role<>'owner');
CREATE POLICY member_delete ON cg.workspace_members FOR DELETE TO cg_runtime USING(
    cg.workspace_access(workspace_id,'owner') AND role<>'owner');
CREATE POLICY invite_insert ON cg.team_invites FOR INSERT TO cg_runtime WITH CHECK(cg.workspace_access(workspace_id,'owner'));
CREATE POLICY invite_delete ON cg.team_invites FOR DELETE TO cg_runtime USING(
    cg.workspace_access(workspace_id,'owner') OR
    target_github_id IN (SELECT github_user_id FROM cg.workspaces WHERE id=nullif(current_setting('cg.actor_id',true),'')::uuid AND kind='personal'));
CREATE POLICY team_event_read ON cg.team_events FOR SELECT TO cg_runtime USING(cg.workspace_access(workspace_id,'read'));
CREATE POLICY team_event_insert ON cg.team_events FOR INSERT TO cg_runtime WITH CHECK(
    cg.workspace_access(workspace_id,'read') AND actor_id=nullif(current_setting('cg.actor_id',true),'')::uuid);
GRANT SELECT,INSERT,DELETE ON cg.workspace_members TO cg_runtime;
GRANT UPDATE(role) ON cg.workspace_members TO cg_runtime;
GRANT SELECT,INSERT,DELETE ON cg.team_invites TO cg_runtime;
GRANT SELECT,INSERT ON cg.team_events TO cg_runtime;
GRANT USAGE ON SEQUENCE cg.team_events_id_seq TO cg_runtime;
-- Access checks are on the RLS boundary as well as FastAPI dependencies.
DROP POLICY repository_tenant ON cg.repositories;
CREATE POLICY repository_read ON cg.repositories FOR SELECT TO cg_runtime USING(cg.workspace_access(workspace_id,'read'));
CREATE POLICY repository_insert ON cg.repositories FOR INSERT TO cg_runtime WITH CHECK(cg.workspace_access(workspace_id,'manage'));
CREATE POLICY repository_update ON cg.repositories FOR UPDATE TO cg_runtime USING(cg.workspace_access(workspace_id,'manage')) WITH CHECK(cg.workspace_access(workspace_id,'manage'));
CREATE POLICY repository_delete ON cg.repositories FOR DELETE TO cg_runtime USING(cg.workspace_access(workspace_id,'manage'));
DROP POLICY scan_tenant ON cg.scan_jobs;
CREATE POLICY scan_read ON cg.scan_jobs FOR SELECT TO cg_runtime USING(cg.workspace_access(workspace_id,'read'));
CREATE POLICY scan_insert ON cg.scan_jobs FOR INSERT TO cg_runtime WITH CHECK(cg.workspace_access(workspace_id,'scan'));
DROP POLICY audit_tenant ON cg.audit_events;
CREATE POLICY audit_read ON cg.audit_events FOR SELECT TO cg_runtime USING(cg.workspace_access(workspace_id,'read'));
CREATE POLICY audit_insert ON cg.audit_events FOR INSERT TO cg_runtime WITH CHECK(cg.workspace_access(workspace_id,'manage'));
DROP POLICY remediation_tenant ON cg.remediations;
CREATE POLICY remediation_read ON cg.remediations FOR SELECT TO cg_runtime USING(cg.workspace_access(workspace_id,'read'));
CREATE POLICY remediation_insert ON cg.remediations FOR INSERT TO cg_runtime WITH CHECK(cg.workspace_access(workspace_id,'manage'));
CREATE POLICY remediation_update ON cg.remediations FOR UPDATE TO cg_runtime USING(cg.workspace_access(workspace_id,'manage')) WITH CHECK(cg.workspace_access(workspace_id,'manage'));
COMMIT;
