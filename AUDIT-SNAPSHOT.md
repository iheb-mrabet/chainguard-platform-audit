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

This revision reflects the merged scanner policy 0.4.0 audit follow-up. The upstream pull request passed unit, paired Semgrep, responsive Chromium, PostgreSQL isolation, trusted source, image and Kubernetes admission checks. Main-only packaging, registry publication and staging deployment are separate gates, not implied by the PR result. Live public-fork status delivery, comprehensive IaC scanning, enforced private-repository merge protection and independent draft-PR merge verification remain unverified or outside the current scope. Review application logic and documented boundaries; do not infer production security or deployment authorization from this publication.
