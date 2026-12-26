-- Migration owner only. Provision cg_ingress and cg_worker with LOGIN,
-- NOSUPERUSER, NOBYPASSRLS, and no ownership or role memberships first.
BEGIN;
ALTER TABLE cg.repositories ADD COLUMN enrollment_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE cg.repositories ADD CONSTRAINT repository_enrollment_unique
    UNIQUE(workspace_id,github_repository_id,github_installation_id,enrollment_id);
-- Lifecycle revocation deletes the enrollment and its results. An old agent
-- holding a lease cannot finalize into a replacement enrollment.
CREATE TABLE cg.scan_jobs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    github_repository_id bigint NOT NULL,
    github_installation_id bigint NOT NULL,
    enrollment_id uuid NOT NULL,
    commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    branch_ref text NOT NULL CHECK (length(branch_ref) BETWEEN 1 AND 261),
    trigger_type text NOT NULL CHECK (trigger_type IN ('push','manual')),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','failed')),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    lease_id uuid,
    lease_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    result jsonb,
    source_sha256 text CHECK(source_sha256 ~ '^[0-9a-f]{64}$'),
    delivery_state text NOT NULL DEFAULT 'waiting' CHECK(delivery_state IN ('waiting','pending','sent','abandoned')),
    delivery_attempts smallint NOT NULL DEFAULT 0 CHECK(delivery_attempts BETWEEN 0 AND 5),
    delivery_lease uuid,
    delivery_after timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY(workspace_id,github_repository_id,github_installation_id,enrollment_id)
        REFERENCES cg.repositories(workspace_id,github_repository_id,github_installation_id,enrollment_id) ON DELETE CASCADE,
    UNIQUE(enrollment_id,commit_sha),
    CHECK (result IS NULL OR pg_column_size(result)<=4194304),
    CHECK ((status='running') = (lease_id IS NOT NULL AND lease_until IS NOT NULL))
);
CREATE INDEX scan_schedule ON cg.scan_jobs(status,created_at);
CREATE INDEX scan_workspace ON cg.scan_jobs(workspace_id,created_at DESC);
CREATE INDEX scan_delivery ON cg.scan_jobs(delivery_state,delivery_after);
CREATE TABLE cg.webhook_deliveries (
    id text PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 100),
    payload_sha256 text NOT NULL CHECK(payload_sha256 ~ '^[0-9a-f]{64}$'),
    received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX deliveries_expiry ON cg.webhook_deliveries(received_at);
ALTER TABLE cg.scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.scan_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY scan_tenant ON cg.scan_jobs TO cg_runtime
    USING (workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid)
    WITH CHECK (workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid);
-- Trusted service identities do not have access to OAuth attempts or sessions.
CREATE POLICY ingress_repo ON cg.repositories TO cg_ingress USING (true);
CREATE POLICY worker_repo ON cg.repositories FOR SELECT TO cg_worker USING (true);
CREATE POLICY ingress_scan ON cg.scan_jobs TO cg_ingress USING (true) WITH CHECK(true);
CREATE POLICY worker_scan ON cg.scan_jobs TO cg_worker USING (true) WITH CHECK(true);
GRANT USAGE ON SCHEMA cg TO cg_ingress,cg_worker;
GRANT SELECT,DELETE ON cg.repositories TO cg_ingress;
GRANT SELECT ON cg.repositories TO cg_worker;
GRANT SELECT ON cg.scan_jobs TO cg_ingress,cg_runtime;
GRANT INSERT(id,workspace_id,github_repository_id,github_installation_id,enrollment_id,commit_sha,branch_ref,trigger_type) ON cg.scan_jobs TO cg_ingress,cg_runtime;
GRANT SELECT ON cg.scan_jobs TO cg_worker;
GRANT UPDATE(status,attempts,lease_id,lease_until,completed_at,result,source_sha256,delivery_state,delivery_attempts,delivery_lease,delivery_after) ON cg.scan_jobs TO cg_worker;
GRANT SELECT,INSERT,DELETE ON cg.webhook_deliveries TO cg_ingress;
COMMIT;
