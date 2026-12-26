-- Run as the migration owner, never as the runtime role. The runtime role
-- cg_runtime must exist, be LOGIN, NOSUPERUSER, NOBYPASSRLS, and own no tables.
BEGIN;
CREATE SCHEMA cg;
REVOKE ALL ON SCHEMA cg FROM PUBLIC;
CREATE TABLE cg.workspaces (
    id uuid PRIMARY KEY,
    github_user_id bigint NOT NULL UNIQUE CHECK (github_user_id > 0),
    github_login text NOT NULL CHECK (length(github_login) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE cg.oauth_attempts (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash)=32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash)=32),
    verifier bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE TABLE cg.sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash)=32),
    workspace_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    github_credential bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expiry ON cg.sessions(expires_at);
CREATE INDEX oauth_expiry ON cg.oauth_attempts(expires_at);
CREATE TABLE cg.repositories (
    workspace_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    github_repository_id bigint NOT NULL UNIQUE CHECK (github_repository_id > 0),
    github_installation_id bigint NOT NULL CHECK (github_installation_id > 0),
    full_name text NOT NULL CHECK (length(full_name) BETWEEN 3 AND 201),
    default_branch text NOT NULL CHECK (length(default_branch) BETWEEN 1 AND 250),
    connected_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, github_repository_id)
);
CREATE TABLE cg.audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES cg.workspaces(id) ON DELETE CASCADE,
    action text NOT NULL CHECK (action IN ('repository.connected','repository.disconnected')),
    repository_id bigint NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX workspace_audit ON cg.audit_events(workspace_id,id DESC);
-- Tenant context comes exclusively from a verified server-side session.
ALTER TABLE cg.repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.repositories FORCE ROW LEVEL SECURITY;
ALTER TABLE cg.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE cg.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY repository_tenant ON cg.repositories TO cg_runtime
    USING (workspace_id = nullif(current_setting('cg.workspace_id', true),'')::uuid)
    WITH CHECK (workspace_id = nullif(current_setting('cg.workspace_id', true),'')::uuid);
CREATE POLICY audit_tenant ON cg.audit_events TO cg_runtime
    USING (workspace_id = nullif(current_setting('cg.workspace_id', true),'')::uuid)
    WITH CHECK (workspace_id = nullif(current_setting('cg.workspace_id', true),'')::uuid);
GRANT USAGE ON SCHEMA cg TO cg_runtime;
GRANT SELECT, INSERT, UPDATE ON cg.workspaces TO cg_runtime;
GRANT SELECT, INSERT, DELETE ON cg.oauth_attempts, cg.sessions TO cg_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON cg.repositories TO cg_runtime;
GRANT SELECT, INSERT ON cg.audit_events TO cg_runtime;
GRANT USAGE ON SEQUENCE cg.audit_events_id_seq TO cg_runtime;
COMMIT;
