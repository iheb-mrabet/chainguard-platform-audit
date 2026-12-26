-- Google identity is independently verified; email is never an account-link key.
BEGIN;
ALTER TABLE cg.workspaces ALTER COLUMN github_user_id DROP NOT NULL;
ALTER TABLE cg.workspaces ALTER COLUMN github_login DROP NOT NULL;
ALTER TABLE cg.workspaces ADD COLUMN google_subject text UNIQUE CHECK(length(google_subject) BETWEEN 1 AND 255);
ALTER TABLE cg.workspaces ADD COLUMN google_email text CHECK(length(google_email) BETWEEN 3 AND 254);
ALTER TABLE cg.workspaces ADD CONSTRAINT workspace_identity CHECK(github_user_id IS NOT NULL OR google_subject IS NOT NULL);
ALTER TABLE cg.workspaces ADD CONSTRAINT google_identity_pair CHECK((google_subject IS NULL)=(google_email IS NULL));
ALTER TABLE cg.sessions ALTER COLUMN github_credential DROP NOT NULL;
ALTER TABLE cg.oauth_attempts ADD COLUMN flow_kind text NOT NULL DEFAULT 'github-login'
  CHECK(flow_kind IN ('github-login','github-link','google-login','google-link'));
ALTER TABLE cg.oauth_attempts ADD COLUMN link_session_hash bytea CHECK(octet_length(link_session_hash)=32);
ALTER TABLE cg.oauth_attempts ADD CONSTRAINT oauth_link_binding
  CHECK((flow_kind IN ('github-link','google-link'))=(link_session_hash IS NOT NULL));
GRANT UPDATE(expires_at) ON cg.sessions TO cg_runtime;
COMMIT;
