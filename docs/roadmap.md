# Delivery roadmap

| Milestone | Work | Definition of done |
|---|---|---|
| M0 — Core | Architecture, threat model, model, detector, report adapters, policy, CI | Local positive/negative tests pass; demo shows ALLOW and DENY |
| M1 — Scan execution | Controlled scanner runners, configuration, result schemas, timeouts, exit-status and coverage evidence, trusted job metadata | Real reports for controlled Python and JavaScript fixtures; missing/failed scans deny; no repo code executed in control plane |
| M2 — Integration | FastAPI, PostgreSQL, migrations, GitHub App, signature/replay checks, repo authorization, Redis/Celery | Signed test event enqueues exact commit; duplicate/cross-tenant requests rejected; required check reported |
| M3 — UI | React dashboard, repository onboarding, scan detail, versioned policies | End-to-end onboarding and scan lifecycle demonstrated |
| M4 — Supply chain | Trusted GitHub Actions build, digest, SBOM, Cosign/provenance, GitOps, Kubernetes admission | Verified allowed release; unauthorized/unsigned/digest mismatch denied |
| M5 — Infrastructure and runtime | Terraform, Helm, metrics, logs, Falco, CI hardening | Reproducible staging infrastructure and observable controlled runtime incident |
| M6 — Validation | Evidence, performance, threat model review, documentation, demo/report | Repeatable checklist and limitations clearly documented |

## Scope discipline

M0–M3 are the minimum platform scope; M4 is the core differentiating supply-chain
demonstration. M5 is a stretch goal after the secure release flow works fully.
Start with Python and JavaScript; add C/C++ and ROS2 evidence adapters only after
the worker model is safe. Detection of manifests is not equivalent to scan support.

## Next sprint (M1)

- Decide and document the supported scanner versions and JSON contracts.
- Run each scanner on controlled clean/vulnerable fixtures; capture exit status and
  distinguish findings from execution/coverage failures.
- Bind job identity to repository, exact commit and policy version.
- Require explicit verified evidence before automated decisions.
- Introduce resource limits and isolation tests; avoid executing build scripts until
  an isolated test runner exists.

## v0.2.0 progress

M0 done. M1 partial: native real source scanning, queue, archive safety and optional
OCI runner implementation; actual OCI tools and coverage validation still pending.
M2 partial: local FastAPI/SQLite, separate worker, signed webhook ingress and
GitHub App client implemented; live GitHub and multi-tenant auth not tested.
M3 local MVP: dashboard, uploads, results, policy and integrations view.
Added signed source assessment export and independent Ed25519 verification.
M4–M6 still open, in particular actual image provenance and admission enforcement.

Next milestone: provision controlled scanner host, freeze and verify chosen OCI
digests and rules, confirm real clean/failing scans and exact source evidence.
Then carry out live GitHub App integration and only after that build artifact trust,
GitOps and admission tests. PostgreSQL/Redis deployment follows successful local MVP
validation rather than introducing infrastructure before functional proof.

## v0.4.0 implementation

M4 now includes a gated image build, exact archive scan, CycloneDX SBOM, candidate fingerprinting and separate Ed25519 local-staging import command. CI validation and actual Docker import must be verified before reporting them as operational. Registry-digest signing, GitOps and Kubernetes admission remain open.

## v0.5.0 implementation

M4 extends to private GHCR candidate publication, OCI manifest/config binding,
actual Kubernetes admission integration tests, scoped staging authorization,
GitOps-ready manifests, and isolated Kubernetes staging validation. CI outcomes
are the operational evidence. Persistent Kubernetes/Argo CD deployment, production
trust anchors and enforced branch protection are not implemented.


## v0.6.0 implementation

Repository workspace exposes authenticated current branch observations, linked
source assessments and explicit exact-head rescans. Failures, stale observations,
revocations and changed heads block rescan requests; no GitHub signing key is
exposed to the web API. Single-tenant operator-controlled onboarding remains the
deployment model. Production authorization remains separate.
