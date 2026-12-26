# Optional integrations and operator runbook

## OCI scanners

The baseline profile performs actual local heuristics; it is deliberately not a replacement
for comprehensive SAST, SCA or secrets coverage. The integrated profile additionally requires
three external scanners. It fails closed if any are absent, produce invalid JSON, fail
or time out.

On a controlled Linux worker host, install Docker (prefer a dedicated rootless daemon).
Select vetted Semgrep, Gitleaks and Trivy image versions and verify their provenance.
Pre-pull the exact images and set CG_SEMGREP_IMAGE, CG_GITLEAKS_IMAGE, CG_TRIVY_IMAGE
to their full registry references including @sha256:<digest>. No mutable tags accepted.
Prepare an offline Trivy vulnerability database outside the scanner (CG_TRIVY_CACHE),
with documented freshness and approved update process. Mount path must be readable by
the unprivileged scanner UID. Some scanner images/cache layouts may require controlled
writable scratch; validate against chosen versions before enabling integrated profile.
Do not mount the Docker socket inside the API or inside scanner containers.
The scan worker creates a private host-side staging parent (0700) and mounts only
a nested source snapshot with explicit directory/file permissions (0755/0644).
This prevents restrictive operator umasks from silently hiding source from
non-root scanner containers; the bind mount remains read-only.

The worker uses platform-owned local Semgrep rules (minimal demonstration set) and
Gitleaks default rules via explicit config. Confirm that repository-supplied ignore
files and suppressions cannot bypass required coverage before production use.
The current external scan profiles intentionally do not claim comprehensive language,
dependency or infrastructure coverage.

Documentation reference:
- https://docs.semgrep.dev/customize-semgrep-ce
- https://github.com/gitleaks/gitleaks
- https://trivy.dev/docs/latest/

## GitHub App

Create an app on your own GitHub account or organization. Use an app-specific webhook
secret (at least 32 characters), a securely stored private key file, and only the
following repository permissions: Contents read, Commit statuses write, and the
required Metadata read permission. Subscribe to Push events. Install on only selected
controlled repositories; record installation ID. Set:

- CG_GITHUB_APP_ID
- CG_GITHUB_PRIVATE_KEY_FILE
- CG_WEBHOOK_SECRET
- CG_GITHUB_REPOSITORIES (JSON mapping lower-case owner/repo to numeric installation ID)
- CG_ALLOWED_HOSTS (explicit external HTTPS ingress host, if testing remote webhook)

Endpoint: /api/webhooks/github. A local development server cannot receive GitHub
webhooks directly. For a live test use an independently configured TLS endpoint,
rate limiting and an approved reverse proxy; no open tunnel is provisioned here.
Keep the API admin endpoints private. Do not expose this development server publicly.

The webhook body is HMAC verified before the JSON is parsed. The installation/repo
mapping is checked and delivery ID deduplicated. The worker requests a short-lived
installation token restricted to the repository, downloads a ZIP for the exact commit
and sends `chainguard/source-assessment` status. GitHub never receives a successful
status from a baseline-only ZIP upload. A successful integrated status means the
configured source assessment passed, not that an artifact is authorized for production.
Do not use it as the sole required production check. Revoke stale installations
and tokens; before production, handle uninstall, permission changes and force pushes
with explicit lifecycle tests and verifiable evidence.

Documentation:
- https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
- https://docs.github.com/en/rest/repos/contents
- https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries

## Production path — not implemented yet

Use a separate trusted build workflow pinned by digest, build and test in isolated
runners, emit SBOM and provenance, sign the artifact by digest with Cosign and attach
verified source assessment evidence. Promotion through a separate GitOps repo must
pin the digest. Kyverno policy must independently verify a configured signer, identity,
evidence type, subject digest and approved policy/context. Run negative tests for
unsigned/wrong-signer/digest-swapped artifacts. Do not let the source assessment
replace the independent admission gate.

## Local outbound polling (no webhook proxy)

For a private repository and a local workstation, use ChainGuard's outbound branch
poller instead of an unauthenticated webhook relay. Register the GitHub App with
webhooks inactive, the same least-privilege repository permissions, and install it
only on the intended repository. Keep the downloaded PEM in a user-only directory
outside Git. Set CG_GITHUB_APP_ID, CG_GITHUB_PRIVATE_KEY_FILE and
CG_GITHUB_REPOSITORIES, then start the normal API and worker with the scanner
environment variables. Start the workspace with `python scripts/start.py`. The launcher starts the API,
worker and poller when App credentials are configured. It supervises all three
and terminates the child processes on shutdown. The default polling scope is all
same-repository branch heads; to restrict to one branch, explicitly set
`CG_GITHUB_SCAN_ALL_BRANCHES=0` and `CG_GITHUB_BRANCH=main`. To use webhook-only
mode or an independently supervised poller, set `CG_GITHUB_POLL_ENABLED=0`.

This mode queues the distinct commit once per assessment revision, which covers
software version, local rules, scanner image digests, database metadata and an
optional operator-controlled `CG_ASSESSMENT_REVISION`. Intermediate pushes can be
missed. A failed delivery is retried in bounded batches by the worker, without
allowing an older job to overwrite a newer decision. GitHub success requires a
signed assessment. Fork PRs, synthetic merge commits, merge queues and every-push
coverage are not supported by this polling strategy. Do not configure a merge
queue or bypass missing checks.

### Private Git checkout updates

Stop the workspace, keep its existing configuration, and run
`python scripts/update.py`. It requires a clean main branch, exact allowlisted
HTTPS origin and an installed GitHub App. The installer uses a transient
read-only token and a fast-forward pull, then installs the pinned dependencies.
No credential is put into a Git remote or persisted by the helper. Restart the
workspace. Never use the App's key to push source changes.

### Required source status in GitHub

Verify a fresh successful `chainguard/source-assessment` from the ChainGuard App
and a successful CI `test` check for a controlled non-main branch before enabling
strict branch protection. Require PRs and both checks, select the originating
GitHub App for the assessment, require branches to be up to date, and do not
permit bypasses or force pushes. No approval count is required for a single-owner
academic repository. GitHub Free does not enforce protection on private repos;
a supported plan is required. Do not make a private repository public to work
around that limitation without explicit authorization. A status is a source
assessment, not a release authorization. Required-check and merge-policy settings
are external controls; verify the active settings and a failed PR before claiming
merge enforcement.


### Repository workspace (v0.6.0)

After configuring the existing GitHub App allowlist and starting polling, unlock the
dashboard and select **Repositories**. The poller stores authenticated branch
observations; the browser receives branch name, full commit SHA (displayed as a
short SHA), last check, and latest assessment. The API has no GitHub private key.

**Rescan** requests an integrated production assessment of a currently observed
exact commit. An unauthorized repository, changed head, failed discovery, or
observation older than 180 seconds is rejected. Pending and recently requested
assessments (60 seconds) are reused. The default 45-second polling interval fits
this freshness window. No credentials or arbitrary repository URLs can be
submitted through this endpoint. This is still an operator-configured,
single-tenant workspace, not self-service OAuth onboarding.

### Optional AI remediation plans (v0.7)

The local single-tenant API can call the OpenAI Responses API after an operator
explicitly selects **Generate remediation plan** on a completed signed
assessment and accepts the metadata transmission notice. No model or endpoint
is implicitly selected; configure the model and a mode-600 key file:

```bash
export CG_AI_MODEL='your-approved-structured-output-model'
export CG_AI_API_KEY_FILE="$HOME/.config/chainguard/ai-provider.key"
```

Create the key file securely on the host; do not put credentials in the
repository, browser, chat, shell history or scanner environment. API usage is
separately billed. If unconfigured or unavailable, ordinary scans and policy
decisions are unaffected.

Only verified finding IDs, scanner/rule IDs, severity, opaque location grouping
and dependency identifiers/versions are transmitted. No source code, actual
file paths, repository names, commit IDs, or secret values are included. The
request disables provider response storage; provider processing and applicable
retention policies still apply. The model returns a structured plan whose IDs,
coverage and minimum severity-based priorities are validated locally; it has no
tools or release authority. At most 24 findings are submitted (highest severity
first), with omissions clearly displayed. Validated plans are cached separately
from signed evidence; one active request and a local cooldown bound usage. A
hosted multi-tenant service requires additional provider gateway quotas and
tenant-configured data-processing policies.
