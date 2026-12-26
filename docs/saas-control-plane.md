# SaaS control plane — onboarding milestone

This is an isolated control plane, not a production SaaS release. The existing
local scanner remains unchanged. Cloud mode has no local admin-token endpoints, no connection to the legacy queue,
no organization sharing or production deployment approval. Google OpenID Connect
login is optional and requires separate operator configuration.
The cloud worker reuses the scanner implementation through a separate PostgreSQL queue.

## Trust boundaries

- GitHub App web authorization with PKCE S256, state bound to an HttpOnly
  browser cookie, a ten-minute single-use attempt, expiring user access tokens,
  and a one-hour maximum opaque session.
- The authenticated GitHub numeric user ID establishes a personal workspace;
  browser requests cannot choose their tenant. The user token is encrypted
  at rest, and only its server-held plaintext is used for discovery. Refresh
  tokens are discarded. Sign-in is repeated after expiry.
- Repository enrollment requires current GitHub App user-token access and
  repository administrator permission. GitHub repository and installation
  numeric IDs are obtained from GitHub rather than trusted from the browser.
  Enrollment in multiple personal workspaces is deliberately disallowed.
  Revoked repositories hide their prior names and can be disconnected.
- PostgreSQL runtime and migration roles are separate. Repository and audit
  tables have forced row-level security in addition to tenant-qualified queries.
  The trusted application sets the workspace once per database transaction.
  This protects against missing query predicates, not a compromised runtime role.
- Audit rows are append-only for the runtime role. Session and OAuth state
  digests are stored instead of raw browser tokens.
- Hosted mode requires HTTPS and secure host-only cookies. Mutations check
  the exact configured Origin. Development HTTP is restricted to loopback.

References: [GitHub App user authorization](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)
and [GitHub installation API](https://docs.github.com/en/rest/apps/installations).

## Operator setup (development only)

Use a disposable PostgreSQL database, currently validated in CI with PostgreSQL
17.12. An owner/migration account must create the runtime role and apply
all numbered migrations in `deploy/cloud/` once in order. Never use the database owner DSN
for the app.

In a local administrator psql session:

```sql
CREATE ROLE cg_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
\password cg_runtime
CREATE ROLE cg_ingress LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
\password cg_ingress
CREATE ROLE cg_worker LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
\password cg_worker
CREATE DATABASE cg_cloud;
```

Connect to cg_cloud as the migration owner and apply the migration with
`psql -v ON_ERROR_STOP=1 -f deploy/cloud/001-control-plane.sql`, followed by
`psql -v ON_ERROR_STOP=1 -f deploy/cloud/002-scan-pipeline.sql` and
`psql -v ON_ERROR_STOP=1 -f deploy/cloud/003-identity-linking.sql`.
Configure a private file containing the runtime DSN, using a local or managed
database endpoint. Hosted database connections should use verified TLS.

Configure the **operator's** GitHub App user authorization callback exactly as
`http://127.0.0.1:8002/auth/github/callback` for local development; enable
expiring user access tokens and set the installation setup URL to the workspace
origin if desired. The GitHub App client ID is not the numeric App ID. Store
the generated client secret in a private local file. Do not copy a secret into
chat, GitHub, browser JavaScript or the repository.

```bash
python -m pip install -r requirements-cloud.txt
mkdir -p ~/.config/chainguard-cloud
chmod 700 ~/.config/chainguard-cloud
umask 077
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())' > ~/.config/chainguard-cloud/encryption-key
# Create database-dsn and github-client-secret files securely; do not overwrite
# a deployed encryption key (rotation requires a planned migration).
export CG_CLOUD_DEV=1
export CG_CLOUD_ORIGIN=http://127.0.0.1:8002
export CG_CLOUD_GITHUB_APP_SLUG=your-app-slug
export CG_CLOUD_GITHUB_CLIENT_ID=your-app-client-id
export CG_CLOUD_GITHUB_CLIENT_SECRET_FILE="$HOME/.config/chainguard-cloud/github-client-secret"
export CG_CLOUD_DATABASE_DSN_FILE="$HOME/.config/chainguard-cloud/database-dsn"
export CG_CLOUD_ENCRYPTION_KEY_FILE="$HOME/.config/chainguard-cloud/encryption-key"
python -m uvicorn chainguard.cloud.api:create_app --factory --host 127.0.0.1 --port 8002 --no-access-log
```

The existing local workspace can run independently on port 8001. Cloud customers
never see database credentials, admin tokens or App private keys.

## Release criteria and next milestones

The cloud onboarding API is intentionally not exposed publicly. CI must pass
the isolated PostgreSQL tests, existing scanners, and image security checks.
A separate live GitHub authorization test is required after operator setup.

Next: live GitHub App webhook and end-to-end scanner validation, stronger per-job
worker isolation, organization memberships and RBAC, AI corrective pull requests with independent validation,
deployment and operational controls. Redis may be added for cache or wakeup
notifications; PostgreSQL remains the authoritative transactional scan queue. Before any hosted deployment,
add edge rate limits, secure TLS termination, private network/database access,
credential rotation, backup/restore drills, retention, alerting and load testing.
OAuth callback query strings must never be logged by proxies.


## Scan pipeline (second milestone)

Run migration 002 after migration 001. The customer API schedules only the
currently verified default-branch commit. The dedicated ingress accepts HMAC
verified branch pushes by immutable installation/repository IDs, transactionally
deduplicates delivery IDs and commit jobs, and removes enrollment on installation
suspension, deletion or repository removal. Delivery IDs are retained for 30
days; configure replay protection and edge quotas for hosted use. A disconnected
repository's jobs and evidence are deliberately deleted via FK cascade, while
the per-workspace onboarding audit remains. This retention policy is explicit,
not a production compliance claim.

The worker claims jobs with PostgreSQL SKIP LOCKED leases, fences completion,
limits retries and publishes a distinct GitHub commit status context
`chainguard/cloud-source-assessment`. Signed evidence binds workspace,
enrollment, repository/installation IDs, immutable commit and source SHA-256.
Only verified signed ALLOW assessments can produce a successful status;
missing scanners, evidence failure and expired leases fail closed. Delivery
retry is durable and bounded. A status is a source assessment, not deployment
authorization.

The worker's GitHub App key is operator-held and never available to the customer
API or ingress. The worker requests short-lived installation tokens restricted
to a single repository ID and only needed permissions. Archive redirects go
to GitHub codeload without passing the installation token.

For development, provision the three separate DSNs in private files. Start
the API on 8002 using the earlier command. Start a worker in its own shell:

```bash
export CG_CLOUD_WORKER_DSN_FILE="$HOME/.config/chainguard-cloud/worker-dsn"
export CG_GITHUB_APP_ID=your-app-id
export CG_GITHUB_PRIVATE_KEY_FILE="$HOME/.config/chainguard/github-app.pem"
export CG_CLOUD_EVIDENCE_PRIVATE_KEY_FILE="$HOME/.config/chainguard-cloud/assessment-key.pem"
export CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE="$HOME/.config/chainguard-cloud/assessment-public.pem"
python -m chainguard.evidence keygen "$CG_CLOUD_EVIDENCE_PRIVATE_KEY_FILE" "$CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE"
# Configure the approved OCI scanner images and Trivy cache using existing
# scanner setup instructions. Missing scanner evidence denies the assessment.
python -m chainguard.cloud.worker
```

Generate that keypair only once. The existing Docker-based scanner runner is
suitable for controlled developer testing. It is not a hardened public
multi-tenant execution environment: deploy workers on dedicated isolated hosts
or per-job sandboxes before accepting untrusted customer repositories.

For webhooks, configure a distinct secret file and ingress DSN; launch the
webhook API separately (local port 8003). In hosted mode, route only
`/api/webhooks/github` to this service through a verified HTTPS origin, with
body/rate limits. Subscribe to push, installation, installation_repositories
and repository lifecycle events in the GitHub App configuration. Do not expose
development ports publicly. Live webhook validation requires a reachable
approved HTTPS endpoint. Manual scans do not require inbound public traffic.

```bash
export CG_CLOUD_INGRESS_DSN_FILE="$HOME/.config/chainguard-cloud/ingress-dsn"
export CG_CLOUD_WEBHOOK_SECRET_FILE="$HOME/.config/chainguard-cloud/webhook-secret"
export CG_CLOUD_ORIGIN=http://127.0.0.1:8002
python -m uvicorn chainguard.cloud.ingress:create_app --factory --host 127.0.0.1 --port 8003 --no-access-log
```

The cloud and legacy image gates assess separate artifacts. CI exercises the
cloud pipeline's real database roles and migrations, with mocked GitHub
responses; a controlled local deployment validated integrated cloud scanning, GitHub status
delivery, Groq remediation and human-approved draft PR publication. Hosted deployment manifests and production execution isolation remain
release gates.

## Local operator launcher

For WSL/Linux with Docker Compose, the supported developer setup is now:

```bash
python -m pip install -r requirements-cloud.txt
python scripts/cloud_dev.py --app-slug your-app-slug
```

On first launch the operator supplies the GitHub App numeric ID, OAuth client ID
and client secret (hidden input), using the existing operator App private key
at `~/.config/chainguard/github-app.pem`. If already configured, these values
are reused; the client secret never appears in command-line arguments or logs.
The launcher resolves the PostgreSQL 17.12 image to an immutable digest,
starts a loopback-only database on 5433, creates separate database credentials,
applies checksum-tracked migrations transactionally, and starts the web API
and worker on local services. Configure the GitHub App callback exactly as
`http://127.0.0.1:8002/auth/github/callback` before signing in. Use
`--no-worker` for onboarding only; use `--ingress` to launch the local webhook
service. Ctrl+C stops the API and worker without deleting PostgreSQL data.

On subsequent launches, the launcher reads only the four allowlisted scanner
settings from the private `~/.config/chainguard/scanners.env` file (literal
assignments, not shell execution; existing environment overrides each setting).
It checks the pinned local scanner images, Trivy database presence, and loopback
listener before starting services. An exclusive launcher lock prevents duplicate
instances using the same configuration. It does not automatically download or
update scanner images or databases. `--doctor` checks prerequisites without
starting services. If a previously provisioned Groq key is injected into the
environment, the launcher can choose Groq and its default allowlisted model; it
does not persist the credential. `--enable-prs` opts into draft publishing for
that launch. An existing explicit provider/model or publishing environment
retains precedence.

The workspace follows a submitted scan directly to its immutable assessment.
While an assessment or remediation is active, the open detail refreshes every
15 seconds for up to ten minutes, without repeating mutating requests or AI
calls. Completed scans with missing/incomplete evidence may be explicitly
retried after GitHub delivery succeeds, up to two retries per explicit assessment.
Clicking Scan or Scan PR starts a fresh assessment of the current head even if
the commit has not changed. If that commit is already queued or running, the
active job is opened instead; previous GitHub delivery must settle before
rescanning. Push deliveries and automatic PR discovery still deduplicate by
enrollment, commit and policy revision. Historical jobs and signed evidence
remain immutable; a fresh scan resets its infrastructure retry budget. A full
policy denial is not eligible for the incomplete-evidence retry mechanism.

The pinned Trivy filesystem scanner may return a successful JSON report with
no `Results` field. ChainGuard distinguishes this from malformed output and
container execution failure. It records `incomplete` with the fixed diagnostic
`dependency_inventory_missing` when zero package inventory targets are reported,
and reports the detected manifest families. Successful inventory reports include
package and target counts, not a claim of exhaustive dependency coverage.
The source policy still denies when required evidence is missing. In the
common Python case, `pyproject.toml` dependency ranges are not resolved versions;
commit an actual supported lockfile or pinned requirements, then assess the new
commit. Static stack-specific hints do not run package managers or install
untrusted code on the scanner host. The dedicated retry button is not offered
for this deterministic coverage gap; a new manual scan remains available.
Scanner crash, timeout, invalid report and missing configuration are separate
diagnostic codes. Raw scanner stderr is never returned or persisted.

With explicit consent, confirmed source-code findings in a signed assessment
may receive an AI patch preview if dependency inventory is the sole incomplete
stage and every source and secret scanner completed. All existing source-sharing
restrictions, quota and signature checks still apply. The original source
assessment remains denied, and the preview cannot be published; a fresh complete
assessment and an independently validated proposal are required for publication.

This developer launcher does not use a production secret manager or separate
OS users. Production services must receive only their own mounted credentials
in isolated workloads. Do not expose the database or developer ports publicly.

CI has an independent cloud OCI image gate (non-root runtime, cloud runtime
smoke test, required PostgreSQL driver inventory, CycloneDX SBOM and vulnerability
policy). Cloud candidate evidence is distinct from the existing local image
and is not authorized for production. The cloud image contains the API and
ingress; the local worker uses the Docker runner on its own trusted host.


## Google sign-in and explicit identity linking

Configure an operator-owned Google OAuth web client with the exact callback
`http://127.0.0.1:8002/auth/google/callback` for the local workspace. Use only
OpenID and email scopes. Set `CG_CLOUD_GOOGLE_CLIENT_ID` and
`CG_CLOUD_GOOGLE_CLIENT_SECRET_FILE` (mode 0600) before starting the API or
`scripts/cloud_dev.py`. If omitted, Google sign-in is hidden.

The server verifies the authorization-code PKCE flow, nonce, issuer, audience,
signature using Google's pinned JWKS endpoint, expiry, and verified email.
The stable Google subject, not the email address, identifies the workspace.
For a first-time Google customer, **Connect GitHub** is an explicit
authenticated OAuth linking flow; after linking, the customer selects the
repositories authorized to the GitHub App. For an existing GitHub workspace,
sign in via GitHub first and select **Link Google**. Equal emails never merge
accounts. If a provider identity already belongs to a different workspace,
linking is rejected; there is no automatic workspace migration. Google login
does not reuse or persist GitHub credentials from previous sessions: users
reauthorize GitHub before accessing repository data. Provider tokens are
not placed in browser storage.

Google protocol reference:
[Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).
Mocked signature/claim and link-flow tests and real PostgreSQL identity
isolation tests are required in CI. A live Google OAuth client has not
been configured or tested by this implementation.

### Opt-in AI source remediation

A completed signed Python source finding can be selected in the cloud assessment detail.
The user explicitly authorizes a bounded source excerpt to the configured OpenAI Responses
API; no repository credentials, repository name, entire archive or raw scanner messages are
sent. Known secret findings and credential indicators block source sharing; this is a
best-effort filter, not a guarantee of secret-free source. Only an ordinary Python
statement can be modified. The model returns a structured replacement, rationale and
test plan without tools. The application rejects invalid, unchanged and suppressive
patches, rescans the complete candidate with all configured scanners, rejects new
findings and requires the deterministic production policy to pass. Other blocking
findings may therefore prevent an otherwise useful repair. It does not execute
repository tests or claim behavioral equivalence. Repository review and CI remain
mandatory. The original source result and GitHub status never change.

The operator enables this optional feature with `CG_AI_MODEL` (an available model with
structured output support) and `CG_AI_PROVIDER` (`openai`, `groq` or `ollama`). The hosted
provider requires a private mode-0600 `CG_AI_API_KEY_FILE` and may incur charges.
The local provider uses only the fixed loopback Ollama chat endpoint, no credential,
and a structured JSON schema. The operator must install a local model and disable
Ollama cloud features (see below). Explicit consent is required for every request. The trusted
remediation process uses a separate PostgreSQL role, queue lease, and signing key
domain; no access to OAuth sessions or write access to original assessment records.
Five requests per workspace per day, one active attempt, no automatic retry after
ambiguous provider calls. A user may explicitly retry a failed generation, creating
a new attempt while preserving the previous record and counting both against quota.
Publication failures are not retryable through this flow. The local host is a trusted developer environment, not a
production tenant sandbox.

Draft publishing remains disabled unless the operator sets `CG_CLOUD_AI_PUBLISH=1`
and a GitHub App administrator grants Contents (read/write) and Pull requests
(read/write). A separate user approval is bound to the signed proposal digest.
The worker verifies the exact source archive, proposed bytes, current target branch,
one-file change and commit ancestry using a repository-scoped short-lived token.
A default-branch assessment targets that branch; an open, non-draft same-repository
PR assessment targets its own head branch, not the default branch. The worker
revalidates the original PR identity, branch and exact commit before writing and
before draft creation. Existing internal-PR assessments from before this binding
change must be reassessed; external fork remediation remains disabled.
It opens a draft only, never pushes to the assessed branch, merges or authorizes releases.
A changed PR, branch or archive fails closed. Ambiguous writes are not retried:
inspect the `chainguard/remediation/<id>` branch and GitHub before manual recovery.
GitHub Actions triggered by installation tokens depend on repository configuration;
human reviewers must confirm CI results. Publication authorization and provider live
behavior require operator acceptance testing; the automated tests use mock external
providers and real PostgreSQL in CI.

For existing local databases the launcher reuses the saved loopback port;
`python scripts/cloud_dev.py --db-port 55432` selects that port for initial setup.
It refuses a mismatch with an existing DSN rather than silently moving a database.

### Local inference without paid API usage

Use a coding-oriented, quantized local model sized for the host, such as
`qwen2.5-coder:7b-instruct-q4_K_M` (roughly 4.7 GB weights, additional RAM for inference).
Install a trusted Ollama runtime on the same host, bind only to loopback port 11434,
set `OLLAMA_NO_CLOUD=1`, and pull the model before accepting remediation requests.
Never expose the unauthenticated inference endpoint publicly. Docker example
(using the resolved local image digest rather than a mutable tag):

```bash
docker pull ollama/ollama:latest
image=$(docker image inspect --format '{{index .RepoDigests 0}}' ollama/ollama:latest)
docker run -d --name chainguard-ollama --restart unless-stopped \
  -p 127.0.0.1:11434:11434 -v chainguard-ollama-models:/root/.ollama \
  -e OLLAMA_NO_CLOUD=1 -e OLLAMA_NUM_PARALLEL=1 -e OLLAMA_MAX_LOADED_MODELS=1 "$image"
docker exec chainguard-ollama ollama pull qwen2.5-coder:7b-instruct-q4_K_M
export CG_AI_PROVIDER=ollama CG_AI_MODEL=qwen2.5-coder:7b-instruct-q4_K_M
unset CG_AI_API_KEY_FILE
python scripts/cloud_dev.py
```

Local code excerpts are still processing-sensitive: retain tenant consent, disable
cloud features, avoid logging model requests, and keep endpoint access restricted.
The service never falls back to a hosted model, and unloads the model after each
request to free resources for the scanners. Actual model quality, latency and RAM
use must be verified on the target hardware; scanner policy and human review still
determine whether a draft can be opened.

### Hosted inference on a free-tier account

GroqCloud supports strict structured outputs with the open-weight
`openai/gpt-oss-120b` and `openai/gpt-oss-20b` models. Create a free-tier operator
account and API key without enabling paid billing. Put the key in a private
mode-0600 file; do not reuse the OpenAI key. Configure:

```bash
export CG_AI_PROVIDER=groq
export CG_AI_MODEL=openai/gpt-oss-120b
export CG_AI_API_KEY_FILE="$HOME/.config/chainguard-cloud/groq-key"
python scripts/cloud_dev.py
```

Alternatively inject `GROQ_API_KEY` into the launch environment using a secret manager
or a temporary shell variable (disable history when entering credentials and unset
after use). It takes precedence over the file path for Groq only. The launcher
removes it from Docker bootstrap environment and routes it only to the remediation
worker, which removes it from its environment before scanning. A private key file
remains the preferred persistent configuration.

The specific model and HTTPS endpoint are allowlisted; no paid-model fallback or
automatic retry is implemented. Free availability is determined by the operator's
provider account and current provider limits, not guaranteed by the application.
The service bounds the request, checks a strict JSON schema and independently
validates each candidate. Findings from different scanners on the selected
Python statement are correlated; the candidate must resolve those targeted
findings and introduce no new findings or policy blockers. The model may
abstain when intended behavior is uncertain, which produces a signed,
non-publishable decision without editing or scanning a candidate. Obvious
constant substitutes for computed return values are rejected. Targeted
resolution is distinguished from overall policy: a partial fix may be
reported as verified while the candidate remains DENY, but publication
remains blocked until the full independent security policy passes.
Functional behavior still requires repository CI and human review. Unlike local inference, the bounded source excerpt
leaves the host; review the provider's data controls and obtain explicit consent
for the exact source processing. Do not send code for repositories lacking such
authorization. No source context or raw credential is logged by ChainGuard.

### Repository onboarding and PR assessment

The workspace onboarding guides a user through GitHub sign-in or account linking,
GitHub-managed App access selection, then batch enrollment of up to 50 authorized
repositories per action. The service verifies the current user's admin permissions
and App installation identity on every repository operation, and logs consent
changes. It does not enumerate unauthorized private repositories outside the App's
installation. Existing repository enrollments retain their opt-in settings.

The new discovery service uses a distinct restricted PostgreSQL role and mints
repository-scoped installation tokens with read-only contents and PR permissions.
Every 90 seconds it examines up to 20 opted-in repositories, checks open same-repository and public-fork
non-draft pull request heads, and enqueues by immutable commit hash. The existing
verified push ingress also handles signed pull_request opened, reopened, synchronize,
and ready_for_review events when the App subscribes to them. Drafts are excluded
from automatic scanning. External forks use a separate base-PR-bound reference.
The worker revalidates the live head SHA and public repository ID with the base App token, then fetches the exact commit anonymously from codeload.github.com. Private, deleted or changed fork heads fail closed. AI source sharing and draft publication are disabled for fork jobs. An explicit scan of an open PR may also be started in the workspace. Duplicate source
commits reuse the existing assessment. Existing required GitHub commit status is
`chainguard/cloud-source-assessment`; an administrator must configure a repository
ruleset for enforcement. Polling does not replace GitHub branch protection.

Optional `--enable-checks` enables a completed GitHub check named ChainGuard findings
using the App's Checks write permission. Only verified signed evidence is used for
up to 50 bounded relative-path annotations; it publishes scanner rule identifiers,
not source text or credential values. Failure to publish annotations is reported
separately and does not change the required source status. The feature starts
disabled and is independent of `--enable-prs` (AI draft PR publishing).

Source-language inventory identifies common source extensions and explicitly marks
languages without configured semantic rules. Scanner completion is not proof of
complete vulnerability or functional-test coverage. AI remediation supports the bounded, independently validated language adapters described below. Repository policy exceptions, customer artifact provenance, organization RBAC and hosted operation require further implementation and validation.

### Repository policy revisions and prioritized review

Each enrolled repository has a Standard profile (the unchanged production source
gate) or Strict profile (also denies MEDIUM findings). Neither profile ignores
secrets, unknown/high/critical severity, or incomplete scanner evidence. Changes
are atomic with a new default-branch assessment and append-only old/new/revision
audit record. The queue snapshots the policy profile and revision at admission;
the same commit under a new revision receives distinct evidence. Existing signed
assessments remain immutable. Changes are refused while scans, status delivery or
AI remediation are active. Historical assessments cannot be used to request or
publish new AI remediation under an obsolete policy. Candidate scans use the same
snapshot as their original source evidence.

GitHub's previous commit statuses remain valid in GitHub until replaced by a
new assessment; this is explicitly shown before changing policy. The default head
is queued immediately, and opt-in PR discovery queues their heads
under the new revision. For enforced merges, review the new commit statuses before
merging. This is not a deployment authorization or a retroactive revocation
protocol. Audited waivers and per-environment release policies remain out of scope.

The worker additionally signs a prioritized review inventory: reported secrets and
critical/unknown findings first, then high, medium and lower severity, with
reported fix availability and scanner corroboration as tiebreakers. Groups refer
to review locations or dependency identity, not proof of vulnerability equivalence.
All raw finding indexes remain preserved. The UI shows the most urgent groups and
severity-orders individual findings without changing remediation index bindings.
No extra model inference or paid API usage is required for ranking.


### Portfolio intelligence and vulnerability history

The Vulnerabilities view uses the persisted default-branch assessment for each
accessible, enrolled repository under its current policy revision. It exposes
reported severity counts, risk ordering, evidence gaps, and remediation proposal
and publication counts. These are scanner observations, not unique CVEs. A
running, unassessed or incomplete assessment cannot be interpreted as clean.
The per-repository detail compares the latest two terminal assessments; both
must have complete signed scanner-stage evidence. Finding identity uses rule,
scanner, normalized repository path, package and installed version, preserving
multiplicity. A moved line is not a new finding. No longer observed is not proof
of remediation. Changes in scanner rules, database versions, source, or coverage
can affect the comparison. History is read from existing immutable records;
there is no separate mutable finding lifecycle or waiver workflow.

### Multi-language remediation and restricted runtime checks

Python retains its AST guard; JavaScript (JS/MJS/CJS), Java, C and C++ additionally
support tightly bounded single-statement fixes on an actionable source finding.
Language adapters require the operator to set the corresponding digest-pinned
runtime image (see .env.example), already present locally. The launcher checks
the configured images and never downloads them automatically. JavaScript uses
Node syntax validation, Java uses javac with annotation processing disabled,
and C/C++ use compiler syntax-only checks. Unsupported or unverified repairs
abstain; candidates must also pass the full independent security policy before
review, and remain subject to the existing signed evidence and human draft PR
approval. Java/C/C++ do not yet execute functional test suites.

Optional --enable-functional-tests runs existing conventional, dependency-free
Python unittest or JavaScript node:test suites against both original and
candidate snapshots using the respective approved runtime. Containers are
non-root, offline, read-only, resource-limited and given no provider credentials.
No repository build scripts, dependency installation or model-generated tests
are invoked. Failing or unavailable candidate tests prevent approval. If there
are no recognized tests, the result explicitly says they were not run.
This developer feature is not a hostile multi-tenant sandbox; do not make it
available to untrusted tenants without dedicated isolated execution infrastructure.

### Default-branch monitoring and operations

Default-branch polling is independently opt-in per repository through the
Repositories view. Existing enrollments are off by default. The discovery
worker uses scoped GitHub read tokens and it deduplicates automatic assessments
by commit and policy revision. Explicit manual scans remain fresh assessments.
Verified push webhooks continue to assess enrolled repositories when ingress is
configured; the polling setting does not disable webhook delivery.
GitHub required checks still need the repository administrator to configure a
ruleset. The repository link takes the administrator directly to GitHub rules.

Start the configured workspace with `python scripts/cloud_dev.py --enable-prs`.
Use `--enable-checks` if the App has Checks write permission. Use
`python scripts/cloud_dev.py --status` for API/database readiness;
`/healthz` checks liveness and `/readyz` checks database/schema access.
The launcher waits for readiness before announcing successful startup.

Create a new private custom-format database backup using
`mkdir -m 700 -p ~/chainguard-backups` followed by
`python scripts/cloud_dev.py --backup ~/chainguard-backups/cloud.dump`.
It will not overwrite an existing file or start/stop a container. Back up
configuration and signing keys separately using an approved encrypted mechanism,
and exercise restoration into a disposable database before relying on backups.
No production restore, retention schedule, monitoring stack, organization RBAC,
or dedicated tenant execution boundary is established by this development tool.

### Shared team workspaces and role-based access

A personal sign-in identity remains separate from the selected team tenant.
Create a team in **Teams & access**, then invite a GitHub username with a role.
The provider resolves the immutable GitHub user ID; the invitation code is
one-time, valid for 24 hours, stored only by SHA-256 digest, and redeemable only
by that GitHub identity. Codes are shared manually and never embedded in URLs.
The owner can revoke pending invitations, change roles and remove members.
The owner cannot be removed or demoted; ownership transfer and automated
GitHub organization/team synchronization are not supported yet.

| Role | Workspace capabilities |
| --- | --- |
| Owner | Membership and invitations, repository settings, scans, AI review and publication |
| Admin | Repository settings, scans, AI review and publication |
| Analyst | Read evidence and request scans |
| Viewer | Read evidence |

GitHub App installation access and the member's fresh user access token remain
independent requirements. Personal workspaces still require repository admin
permission. Team members with GitHub repository read permission can view
security evidence; the workspace role must permit scans, and both GitHub admin
and workspace management capability are required for enrollment, policy
changes and AI source sharing/publication. A ChainGuard role never grants a
GitHub permission. Non-owners see their own membership; owners manage the team
directory. Membership mutations and data operations serialize against the same
team advisory lock. Forced PostgreSQL RLS validates workspace membership and
operation capability for protected repository, scan, remediation and audit rows.
The server additionally rechecks membership and role during each team data
transaction; revocation blocks subsequent authorized transactions. Already
accepted scanner or AI jobs remain subject to the existing enrollment/lease
fencing, not retroactive cancellation of an authorized request.

Workspace selection is explicit per browser tab, not a mutable account-wide
session setting. A repository remains globally unique to one active enrollment:
GitHub's commit status context cannot safely represent conflicting policies in
different teams. We do not silently transfer repositories or rebind historical
signed evidence. Enroll a new repository in a team; existing personal
enrollments are unchanged. Disconnecting an existing enrollment removes its
stored history; do not do this merely to demonstrate a team workspace.

### Operations and separated execution hosts

The Activity view now shows assessment, discovery and optional remediation
process heartbeats, queued/running assessments, expired execution leases,
pending/abandoned GitHub deliveries, and oldest queued timestamp for accessible
repositories. Heartbeats are role-constrained updates and expire after two
minutes; they are process liveness, not proof of progress or successful scans.
The API and webhook ingress continue to have distinct liveness/readiness
endpoints. Database backup support is unchanged.

`deploy/cloud/systemd/` supplies reference service units for split-host
deployment. Do not copy all credentials or run all units on the public API host.

- Control-plane host: create separate non-root Unix identities for API and
  ingress. Install the respective unit only, use fixed HTTPS ingress/reverse
  proxy, access the database with `cg_runtime` or `cg_ingress` only. No
  Docker daemon/socket, signing private key, model key or GitHub App private key
  on the API host.
- Discovery host: only `cg_discovery`, GitHub App credentials and outbound
  HTTPS. No AI, scanning or signing private keys.
- Dedicated worker host: only `cg_worker`, scoped GitHub acquisition/reporting
  and assessment signing keys, approved scanner images and Trivy cache. Use
  a dedicated container daemon (prefer rootless, validate compatible bind
  mounts); do not attach the public API to that daemon. Set Docker endpoint
  and scanner cache paths in the worker's private environment. Ensure
  `TMPDIR` is mounted for that daemon, not a systemd PrivateTmp namespace.
- Remediation host: only `cg_remediator`, GitHub App key, assessment public key,
  separate proposal keypair, approved AI provider credential and local runtime
  images. Treat source processing and AI publication as distinct trust zones.
  Explicitly disable functional test execution for untrusted customers.
- Database: private network, TLS with certificate verification, separate
  service credentials, restricted firewall rules, encrypted backups and
  restoration exercises. The local Compose database is not a production
  database.

Install a versioned immutable release under `/opt/chainguard` with its pinned
Python environment; create the service user/group named in each unit and
root-managed `/etc/chainguard/<service>.env` files, readable by systemd only.
The environment files reference private secret files readable by that service
identity. Provision migrations through a separate migration owner, never a
service user. Validate the units on their respective Linux hosts before enabling
them. Use systemd/journald and an external alerting/metrics system for
operational monitoring; no production hosts or external monitoring stack are
provisioned by this repository. Socket access to even a dedicated Docker daemon
is powerful. A truly adversarial multi-tenant code-running service needs stronger
per-tenant sandboxing (isolated VMs or equivalent), network and identity policy,
and adversarial validation. These templates are a separated-host deployment
reference, not proof of deployed production isolation.

### Security console workflow

- Start from Overview. Verdict tiles open the matching assessment history and
  coverage segments link to the corresponding repository evidence state.
- Use **Scan repository** or **Repositories** for one-click default-branch scans,
  PR assessments and repository enrollment. The **Manage** disclosure contains
  policy, monitoring, GitHub rules and disconnect controls.
- Search pages, currently accessible connected repositories and loaded
  assessments with **Ctrl+K / Command+K**. Filtering is performed locally
  against the current workspace response; the search is not a global index.
- Assessment findings can be filtered by severity, rule, scanner, package and
  file. The signed assessment remains unchanged and is the full evidence.
- Dark/light preference is saved locally in the browser. Authentication,
  workspace scope, policies and AI consent remain server-controlled. No external
  fonts, analytics or additional inference calls are required by the console.
- Chromium CI exercises the actual HTML, CSS and controller at 320–1920px;
  visual-regression screenshots contain only synthetic fixtures.

### Resolve a dependency evidence gap

ChainGuard's original source verdict remains fail-closed when no resolved package
inventory exists. For an eligible Python project, a workspace manager can select
**Resolve Python dependencies** from the assessment and explicitly consent to
public PyPI requests for package names, version constraints and their dependency
closure. The operator must provision an approved digest-pinned uv image containing
Python 3.11 and configure `CG_PYTHON_RESOLVER_IMAGE` (in the private scanner
configuration or launcher environment). The launcher verifies it is present.

The worker starts a fresh exact-commit scan and resolves the single static PEP 621
project's ordinary runtime dependencies for CPython 3.11.0 / Linux x86_64.
It does not execute repository code, build packages, install dependencies, mount
the repository into the resolver, accept custom registries, direct URLs, or
inherit secrets. Only validated registry requirements are mounted read-only.
The restricted container uses one CPU, bounded memory, timeout and a public
registry connection; production operators must add network-level egress controls
and review the registry's data policies. Optional/dev groups, non-Python
ecosystems, monorepos, private sources and other deployment targets require
separate resolved evidence.

The worker independently scans the candidate pins using the pinned offline Trivy
database, checks the exact reported package name/version inventory, and signs the
result as candidate evidence. The candidate is not a hash-pinned lock, an installed
inventory, a release approval, or an automatic code change. Download and review
the candidate requirements file, adopt a compatible inventory using the project's
normal dependency management process, commit it, and reassess the new commit.
Confirmed source findings remain eligible for opt-in AI remediation previews;
publishing is still subject to complete independent assessment and human
approval. AI is never used to invent dependency versions or CVE evidence.

The assessment report leads with policy outcome, evidence coverage and a
plain-language finding summary. Expand a finding to inspect its scanner rule,
severity, location, affected/fixed versions, bounded advisory metadata (integrated
Trivy only), references and recommended action. The original signed evidence is
available separately.

## Audit hardening (scanner policy 0.3.0)

The baseline detects selected Python SQL interpolation, unsafe callable references
and reflective builtins access, request-path flow, JavaScript HTML sinks, and
Go shell execution. Semgrep receives explicit configured-language file targets
and a report must attest those targets. This is not exhaustive SAST: dynamic
dispatch, frameworks, unfamiliar languages, binaries and dependency resolution
can create gaps. Unsupported recognized application languages or missing target
evidence deny policy approval. Trivy is vulnerability-only; configuration rules
are selected baseline patterns, not full IaC checks.

The signed remediation contract functional-v2 requires scanner approval and
both original/candidate existing tests passing. Missing runtime images, absent
tests, failing original/candidate tests, unsupported functional runners and
legacy validation contracts cannot publish drafts. Generated test plans are not
executed. Human review remains mandatory. Old signed assessments remain
historical; start a fresh assessment before generating repairs. Existing GitHub
statuses do not automatically expire after a scanner version upgrade. Rescan
each relevant commit before relying on its status. The GitHub private plan's
branch-protection restriction remains; a passing status alone cannot prohibit
a maintainer merge. Fork check/status delivery remains separately tracked and
must be tested on a real public fork before enabling required checks.

## Data-flow regression and proof workbench (scanner policy 0.4.0)

The Python baseline follows bounded local assignments and function-return
summaries. The JS/TS and Go baseline follows lexical SQL construction and
Node shell-import aliases; it does not treat arbitrary object or regex
methods named exec as shell calls. Independent Semgrep taint rules cover
SQL, filesystem paths and shell sinks for common HTTP-input patterns in
Python, JS/TS and Go. Safe parameter binding is checked by focusing the
query argument, not the bound values. These are deliberately scoped checks,
not a full interprocedural or cross-file analysis. The integrated gate must
continue to fail closed on missing scanner evidence.

The proof workbench displays detection, patch, independent scan, original
and candidate test results, and exact-digest human approval from the
recorded assessment and remediation proposal. Draft publication does not
prove merge or vulnerability resolution; the final link stays unverified.
The original assessment and verdict never change when a fix is proposed.
Reassess old commit heads under the new scanner policy.
