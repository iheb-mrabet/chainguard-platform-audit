# Security policy

Report suspected security issues privately to the repository owner. Do not include production credentials,
raw secret values or private signing keys in issues, pull requests, or logs. Include the affected commit,
scanner rule, sanitized reproduction, expected outcome and impact.

ChainGuard uses exact-commit source assessments. The CI gate accepts the latest decision only from the
configured ChainGuard GitHub App. Missing, pending past the deadline, rejected, or untrusted assessments
prevent the source-candidate packaging job. This is not an artifact or production deployment authorization.
The GitHub private-repository plan currently prevents enforcement of the configured main branch protection;
CI cannot prevent a maintainer from merging directly on an unenforced branch. Repository access remains private. ChainGuard reports a verdict; it does not assert that a repository ruleset is enabled. On eligible plans, require the App-owned status and restrict bypass permissions, then independently test a denied pull request. Never treat a published draft as a merged or resolved change.

App authentication and assessment signing keys stay on the operator's machine. Rotate exposed credentials,
revoke stale installations, preserve signed evidence, and re-assess changed source or scanner configurations.

The image-candidate job independently scans the archive and binds Trivy, CycloneDX and build identity to the exact bytes. HIGH, CRITICAL, UNKNOWN, stale database, and malformed or incomplete evidence prevent image publication. Signed local-staging import requires an independent operator key and digest from trusted GitHub artifact metadata. It never authorizes or enforces production deployment.

Registry candidate publishing is main-only and uses a separate short-lived packages-write token.
The CI staging cluster uses only a packages-read token and an ephemeral, separately scoped signature.
Kubernetes admission permits an exact manifest digest in the staging namespace; cluster administrators
are the trust boundary. No production cluster, permanent registry credential, or Argo CD sync is authorized.
