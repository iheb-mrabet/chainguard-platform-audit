-- Separate trusted remediation worker; it cannot change original scan results.
BEGIN;
ALTER TABLE cg.scan_jobs ADD CONSTRAINT scan_workspace_identity UNIQUE(id,workspace_id);
CREATE TABLE cg.remediations (
    id uuid PRIMARY KEY,
    scan_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    finding_index integer NOT NULL CHECK(finding_index BETWEEN 0 AND 4999),
    status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','generating','review','blocked','failed','publish_queued','publishing','published','publish_failed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    lease_id uuid,
    lease_until timestamptz,
    proposal jsonb,
    proposal_sha256 text CHECK(proposal_sha256 ~ '^[0-9a-f]{64}$'),
    approved_sha256 text CHECK(approved_sha256 ~ '^[0-9a-f]{64}$'),
    publish_requested_at timestamptz,
    pr_url text,
    error text CHECK(length(error)<=200),
    FOREIGN KEY(scan_id,workspace_id) REFERENCES cg.scan_jobs(id,workspace_id) ON DELETE CASCADE,
    UNIQUE(scan_id,finding_index),
    CHECK ((status IN ('generating','publishing'))=(lease_id IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK(proposal IS NULL OR pg_column_size(proposal)<=2097152)
);
CREATE INDEX remediation_schedule ON cg.remediations(status,created_at);
CREATE INDEX remediation_workspace ON cg.remediations(workspace_id,created_at);
ALTER TABLE cg.remediations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.remediations FORCE ROW LEVEL SECURITY;
CREATE POLICY remediation_tenant ON cg.remediations TO cg_runtime
  USING(workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid)
  WITH CHECK(workspace_id=nullif(current_setting('cg.workspace_id',true),'')::uuid);
CREATE POLICY remediation_service ON cg.remediations TO cg_remediator USING(true) WITH CHECK(true);
CREATE POLICY remediation_scan_read ON cg.scan_jobs FOR SELECT TO cg_remediator USING(true);
CREATE POLICY remediation_repo_read ON cg.repositories FOR SELECT TO cg_remediator USING(true);
GRANT USAGE ON SCHEMA cg TO cg_remediator;
GRANT SELECT ON cg.scan_jobs,cg.repositories,cg.remediations TO cg_remediator;
GRANT UPDATE(status,lease_id,lease_until,proposal,proposal_sha256,pr_url,error) ON cg.remediations TO cg_remediator;
GRANT SELECT ON cg.remediations TO cg_runtime;
GRANT INSERT(id,scan_id,workspace_id,finding_index) ON cg.remediations TO cg_runtime;
GRANT UPDATE(status,approved_sha256,publish_requested_at) ON cg.remediations TO cg_runtime;
COMMIT;
