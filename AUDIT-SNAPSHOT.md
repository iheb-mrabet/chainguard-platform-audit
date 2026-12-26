# Public audit scope

This repository is a source snapshot of ChainGuard for independent security, architecture, code quality, UX and DevSecOps review.

Included:
- Local and cloud application source, API, worker, scanning, dependency resolution, AI remediation, GitHub integration and web UI.
- Database migrations, deployment templates, scanner rules, dependency manifests, architecture and threat model.
- Automated test source and controlled synthetic fixtures (no live assessment records or credentials).
- CI/CD workflow reference in `docs/ci-workflow.audit.yml` rather than an active GitHub Actions workflow.

Publication safeguards:
- No private repository history, .git data, actual environment configuration, signing keys, OAuth secrets, API tokens, source archives from connected repositories, databases or vulnerability scan outputs from live repositories.
- Operator-specific GitHub bot identity and private package/repository identifiers are replaced with example values. The registry publishing script includes example identifiers and is not configured for live release.
- The publication is a read-only review snapshot in intent; no active release pipeline or deployment is configured.
- No open-source license is asserted by this snapshot; availability is for review.

This revision reflects the merged scanner policy 0.3.0 audit-hardening changes. The upstream pull request passed unit, Semgrep, PostgreSQL isolation and source-gate checks. Live public-fork status delivery and full IaC scanning are still unverified or outside the current scope. Review this snapshot's application logic and documented boundaries; do not infer production security or deployment authorization from this publication.
