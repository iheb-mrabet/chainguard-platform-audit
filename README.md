# ChainGuard.

**A security gate that proves the repair — not just the finding.**

GitHub-native source assessments, policy enforcement, AI-assisted remediation and signed evidence.

[![ChainGuard acceptance evidence replay — blocked, repaired, approved, passed](docs/evidence/gate-proof-replay.gif)](docs/evidence/gate-proof-replay.mp4)

*14-second evidence replay assembled from genuine GitHub screenshots; not a continuous screen recording.*

## The chain of proof

**Vulnerable PR → Merge blocked → AI fix → Human approval → Check passes**

| Before · merge blocked | After · required check passed |
| :--- | :--- |
| [![GitHub required ChainGuard check failed; merge disabled](docs/evidence/gate-blocked.jpg)](docs/evidence/gate-blocked.jpg) | [![GitHub required ChainGuard check succeeded; merge enabled](docs/evidence/gate-passed.jpg)](docs/evidence/gate-passed.jpg) |
| [Vulnerable commit `b25c8ac`](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/b25c8acad9c3056752dd9494acd29ef67449ad6f) | [Reassessed commit `feb592f`](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/feb592f8b6641110250f589f3c43dbc2d1b37bfe) |

**Live acceptance · 27 December 2026 · public synthetic repository**

The exact same [pull request #1](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/1) went from a required check failure and disabled merge button to a successful required check and enabled merge button. ChainGuard's [repair PR #2](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2) replaced unsafe dynamic evaluation with explicit integer conversion; following the operator's approval, it was merged into the original feature branch, not main. The new head was assessed by ChainGuard and GitHub received the successful status. The repair restored the original safe content, so PR #1 has no net file changes; it remains open and unmerged, and the protected main branch was not changed.

[View the full acceptance evidence](docs/public-gate-acceptance.md) · [Watch the MP4 evidence replay](docs/evidence/gate-proof-replay.mp4) · [Review the exact repair](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2/files) · [Inspect the active ruleset](https://github.com/iheb-mrabet/chainguard-gate-acceptance/settings/rules/30583995)

> This demonstrates source-gate enforcement on the public acceptance fixture, not comprehensive vulnerability detection or deployment authorization.

---

> **Public audit snapshot.** Application code, architecture, migrations, tests and a non-executable CI workflow reference are provided for review. See [audit scope](AUDIT-SNAPSHOT.md). Production identities and registry names are replaced by placeholders.

## Project overview · v0.7.0

Independent university project for software supply-chain security. Not affiliated with any commercial supply-chain security vendor.

ChainGuard centralizes source security assessments, normalizes findings, applies environment-aware security policy, and records signed assessment evidence. The target is a trustworthy path from GitHub source to production Kubernetes.

## Quick start (Linux / WSL, Python 3.12 recommended)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/start.py
```

Open **http://127.0.0.1:8001** and enter the access token read locally with `cat .cg-data/admin-token`. The launcher supervises the API, separate worker and (when configured) outbound GitHub poller; it creates private local state and an Ed25519 assessment keypair in `.cg-data/`. Never commit these files. Upload a repository ZIP (25 MiB compressed, 64 MiB expanded, 5,000 entries, 4 MiB per file) or configure the GitHub App. Controlled fixtures remain in automated tests only.

You can also run the original offline report import CLI:

```bash
python -m chainguard detect .
python -m chainguard evaluate --environment production \
  --semgrep tests/data/reports/semgrep-clean.json \
  --trivy tests/data/reports/trivy-high.json \
  --gitleaks tests/data/reports/gitleaks-clean.json
```

Exit 0 = ALLOW; 1 = DENY. Those report fixtures are synthetic and the legacy import mode is not trusted release evidence.

## Validate

```bash
python -m unittest discover -s tests -v
python scripts/smoke.py
node --check chainguard/web/app.js  # optional, if Node is installed
```

The smoke test starts a real HTTP server plus an independent worker, submits clean and risky ZIPs, waits for results, downloads both signed assessments and verifies signatures. It uses no credentials or external services.

## What works now

- FastAPI control plane, responsive dashboard, bearer authentication, job history, scan details, source ZIP submission and a repository workspace showing observed GitHub branches and latest assessments. Request a rescan of a recently verified branch head from the dashboard.
- Durable single-node SQLite queue and a separate scan worker. Claims are transactional; an interrupted worker cannot leave an approved decision.
- Safe, bounded ZIP intake without following symlinks or executing repository code.
- Real baseline Python AST, JavaScript/C/C++ pattern, secret and config checks. Manifest detection covers other stacks, but detection does not imply full scanner support. Findings are normalized; findings and reasons omit secret values.
- Environment-aware policy: secrets, critical/unknown severity, and missing/failed/duplicate required scans block both environments; high severity additionally blocks production.
- SHA-256 source identity, optional Ed25519-signed assessment bundles. The local launcher enables signing by default.
- Signed GitHub push webhook ingress; configured repository/installation allowlist; delivery deduplication; exact-commit archive fetch and source-assessment status integration. **Live GitHub App polling and commit-status delivery verified on the owner’s private repository.**
- Optional offline OCI adapters for Semgrep, Gitleaks and Trivy; approved digest-pinned images required; no network, resource caps, read-only source. The owner’s WSL environment completed all six scan stages on a real GitHub source snapshot; the development runner tests command construction and fail-closed behavior.

## AI-assisted remediation (optional)

On a blocked signed assessment, request an evidence-bound remediation plan with
explicit metadata transmission consent. AI correlates findings and proposes
prioritized fixes and verification; it cannot change the security decision.
See [integration configuration](docs/integrations.md) and the [SaaS evolution
architecture](docs/cloud-architecture.md). AI configuration is optional.

## Verify signed evidence

After a completed scan, open its details and download its signed assessment. Verify offline against the public key from a trusted copy (do not accept a replacement key from the author of the evidence):

```bash
python -m chainguard.evidence verify ~/Downloads/assessment-<job-id>.json .cg-data/assessment-public.pem
```

The envelope signs the job, source SHA-256, GitHub commit if applicable, environment, policy version, outcome and assessment body. It is not a Cosign artifact signature and **never authorizes production deployment**. Signing key and control plane use the same local OS account; dedicated signer isolation is future work.

## Optional Compose baseline deployment

```bash
export CG_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')"
echo "$CG_ADMIN_TOKEN"
docker compose up --build
```

Both containers run as a non-root user; API binds host loopback only; worker network is disabled. Baseline profile only, no Docker socket or credentials mounted. Signed evidence is not enabled in the baseline Compose example. Compose configuration included but runtime not validated.

## Optional GitHub App / OCI profiles

The default outbound GitHub mode polls all same-repository branch heads, including branches used for internal pull requests, with no additional GitHub App access. The legacy local poller does not discover external forks; use Cloud PR discovery for public forks. The launcher starts polling automatically with the configured App. Read [docs/integrations.md](docs/integrations.md) for operator configuration and validation steps. Configure a required source-assessment check only after verifying same-repository PR head coverage and the GitHub plan’s support for protected private branches. Never use it as the sole production gate. The GitHub context is `chainguard/source-assessment` and is a source-only assessment, never an artifact-release authorization. Integrated scans fail closed if any required OCI scanner is unavailable.

## Image supply-chain gate

GitHub CI builds and scans the exact image, preserves policy evidence and generates a CycloneDX SBOM. Only a passing main-branch image is eligible for candidate packaging; explicit signed local-staging import is a separate operator action. See [image release and promotion](docs/image-release.md).

## Registry and Kubernetes staging

After source, image and actual Kubernetes admission checks, the main workflow publishes an exact scan-bound OCI candidate to a private GitHub Container Registry package. A separate, ephemeral CI-staging signer renders digest-only Kubernetes manifests, verifies actual admission and deploys the private image into a disposable kind cluster. See [registry and staging operations](docs/registry-staging.md). No production deployment authority or persistent staging environment is implied.

## Architecture and status

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Roadmap](docs/roadmap.md)
- [Operations and integration](docs/integrations.md)
- [Validation record](docs/validation.md)

Current version is a single-tenant **local MVP**. It uses SQLite instead of PostgreSQL/Redis, and a dependency-free web interface served by FastAPI rather than React, to keep the tested setup straightforward and reproducible. It has no production OAuth, tenant isolation, vulnerability database in baseline mode, managed Kubernetes, production artifact admission, Terraform, Vault or runtime Falco. These are explicit next milestones, not claims about the existing implementation.

### SaaS control plane (onboarding milestone)

The separate PostgreSQL-backed cloud API supports GitHub App user authorization,
personal workspaces, verified repository enrollment, webhook-triggered and
manual assessments, and a separate lease-fenced scan worker. It does not
expose the legacy admin API. The controlled local GitHub and Groq remediation workflow has been validated; public cloud deployment remains a separate release gate. See [operator setup and security
boundaries](docs/saas-control-plane.md).

Local cloud operator setup (Docker Desktop/WSL): install
`requirements-cloud.txt` and run `python scripts/cloud_dev.py`. Configure the
GitHub App OAuth callback and secret on first launch. The operator launcher
initializes a separate local PostgreSQL database and starts the cloud API;
customers sign in through GitHub in the browser.

After the one-time setup, the saved database port, App credentials and approved
scanner configuration are reused. Start from the activated project environment:

```bash
python scripts/cloud_dev.py --enable-prs
```

A temporary `GROQ_API_KEY` enables the default allowlisted Groq model unless
another provider is explicitly selected. The key must be supplied by the
operator; it is not saved by the launcher. Use `--doctor` for preflight
diagnostics and omit `--enable-prs` unless draft publishing is desired.

### GitHub-native workspace

A developer needs only browser sign-in, a GitHub App installation, and repository
selection. On the Repositories page, authorize the repositories on GitHub, then
select one or several authorized repositories and connect them in one transaction.
No personal access token or manual repository ID is required from the developer.
Enable automatic PR assessments per repository, or use **Pull requests** to choose
an exact open PR head manually. Outbound discovery checks opted-in repositories
every 90 seconds (20 repositories per cycle); verified PR webhooks can also enqueue
assessments. Draft PRs are excluded from automatic discovery. Public fork heads are downloaded anonymously after the authorized base PR and public repository identity are verified. Private/deleted forks fail closed.

Configure the required GitHub status `chainguard/cloud-source-assessment` in the
repository's ruleset after confirming checkout and status delivery. Optional
line annotations require GitHub App **Checks: Read and write** permission and
`python scripts/cloud_dev.py --enable-prs --enable-checks`. The two options are
independent: draft AI fix publishing and check annotations. Source checks never
authorize artifact release or deployment.

### Security assessment contract (scanner policy 0.4.0)

Committed paths, including generated/vendor directories, are not silently dropped.
Limits are explicit and fail closed. Recognized unsupported source languages,
unreadable source, and missing configured Semgrep targets block policy approval.
Baseline uses bounded file-local Python return/alias summaries and lexical Node/Go/JavaScript query and import checks; Semgrep adds independent taint rules for SQL, path and command sinks in Python, JS/TS and Go. Neither is whole-program analysis: scope shadowing, reflective calls, framework-specific sources, cross-method and cross-file flows and arbitrary sanitization remain coverage limits. See the [synthetic SQL-flow benchmark](docs/sast-benchmark.md) for measured misses, safe controls and an independent CodeQL comparison protocol. Parameterized queries are tested as safe controls. Trivy assesses resolved
package vulnerabilities only. Configuration checks are selected baseline rules,
not comprehensive IaC analysis. Binary contents and unknown file types have no
complete code coverage. ALLOW means no blocker in this assessment scope, not
security certification. Existing assessments remain historical; manually
reassess existing branch heads to replace old GitHub statuses.

AI draft publication requires the current signed validation contract: full
independent scanner policy approval, successful syntax checks, and existing
functional tests passing on the original and candidate snapshots. Untested or
failed candidates remain previews with publication blocked. The approved isolated
runtime images and explicit runtime-test opt-in are required. Python unittest
and JavaScript node:test are supported; other adapters may preview syntax-checked
fixes but cannot publish without functional-test support. Tests are not proof
of semantic equivalence, and human review is still mandatory. The finding workbench
shows recorded detection, proposal, rescan, functional-test and exact-digest approval evidence.
A published draft PR does not establish a merge; the final link remains unverified.
GitHub branch protection must be enforced independently (see SECURITY.md).

Run the paired Semgrep rule regression suite with the approved scanner image:
```bash
source ~/.config/chainguard/scanners.env
python -m unittest tests.test_semgrep_rules -v
```
