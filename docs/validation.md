# Validation record — v0.2.0

Environment: Linux, CPython 3.12. Tests use controlled synthetic inputs and real
native scan code; no third-party service credentials or live repositories.

- 62 automated tests passed (core and platform): scan normalization, policy allow/deny,
  technology detection, bounded archive intake, path traversal and link rejection,
  real Python/JavaScript/C++ patterns, failed scanner behavior, API authentication,
  ZIP upload, webhook HMAC and duplicate replay handling, durable jobs, signing and tamper rejection.
- Live local HTTP smoke test passed: FastAPI served dashboard/assets; unauthenticated
  API request denied; API plus separate worker scanned clean and risky ZIPs; both
  decisions and Ed25519 signatures verified via real HTTP requests.
- JavaScript syntax check passed.
- Browser rendering/interaction test was attempted but could not launch because
  the environment's Chromium executable is missing. UI files are present and served;
  visual/browser behavior must be checked on the user's machine.
- Docker, Semgrep, Trivy and Gitleaks binaries were unavailable. OCI command construction
  and fail-closed paths tested; no real integrated scanner execution or Docker Compose run.
- GitHub App client and ingress implemented; ingress verified using signed local events
  and worker delivery mocked, no live GitHub access. Remote CI has not run.
- No cloud infrastructure, Cosign image signature, SBOM, or Kubernetes admission proof
  is claimed.

The dependency list pins versions in the tested environment; a fresh installation from
a package registry and a hash-locked dependency/SBOM build have not been verified here.

## Operator validation on the user's workstation

The owner additionally executed the real digest-pinned Semgrep, Gitleaks and Trivy
containers on controlled source and reported complete scan stages. A subsequent
integrated dashboard scan reported seven findings (one baseline code, one Semgrep,
five Trivy) and a blocked production assessment with signed evidence. These are
operator-reported results.

## Live GitHub validation — v0.2.1

- GitHub App installed on the selected private repository only. Operator cloned
  the repository with its short-lived installation token.
- An automatic production assessment completed all six scanner stages;
  the result was DENY (one synthetic fixture secret and 15 Trivy advisories).
- The GitHub commit status `chainguard/source-assessment` was independently
  verified as failure on the assessed commit.

## Remediation — v0.2.2

- PyJWT updated from 2.13.0 to 2.15.1, addressing known advisories affecting
  the previous pin, including CVE-2026-102268. No JWT verification of user tokens
  takes place in ChainGuard; RS256 is used exclusively for outbound App authentication.
- Test-only credential data is generated in memory. All source and scanner
  paths remain in scope; no policy threshold or scanner suppression changed.
- Integrated scan findings retain validated snapshot-relative locations and
  bounded dependency names/installed/fixed versions, never raw snippets or secrets.
- A fresh integrated assessment is needed to verify external-scanner remediation.
  No production merge or deployment enforcement is enabled.

## v0.3.0

- Same-repository branch-head discovery with pagination and exact-commit deduplication
  per assessment revision. No additional GitHub App permissions.
- Durable retry of failed status deliveries, suppressing outdated retries; successful
  GitHub assessment requires signed evidence.
- One supervisor launches the API, worker and optional poller; clean shutdown and
  least-privilege private-checkout updater.
- Live PR head assessment and branch protection must be validated externally before
  claiming enforced merges; fork PR and merge-queue support remain out of scope.
