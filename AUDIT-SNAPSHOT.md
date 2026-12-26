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

This revision reflects the operations-deck console and verified internal-PR remediation safeguards from upstream PR #32, merged source revision `6c2f574c8ccf6f1bb2fea69c39fb1d47347f5e3c`. All nine main-branch CI jobs passed, including paired Semgrep rules, Chromium checks at 12 viewport widths, PostgreSQL tenant isolation, trusted source assessment, approved image gates, Kubernetes admission, source packaging, registry publication and isolated staging verification of the exact registry digest, health and authentication. The [live hosted-AI remediation acceptance](docs/live-remediation-acceptance.md) completed through draft PR publication on the controlled repository's default branch. The GitHub draft and its exact patch were independently inspected. A separate live open-PR-head acceptance test and merge enforcement remain unverified.

The [synthetic SQL-flow benchmark](docs/sast-benchmark.md) records two known baseline misses and safe controls; CodeQL was not run and is not a configured scanner. The remediation chain ends at validated draft PR creation, not verified merge. Live public-fork status delivery, comprehensive IaC scanning, enforced private-repository merge protection and independent draft-PR merge verification remain unverified or outside the current scope. Review application logic and documented boundaries; staging verification does not authorize production deployment.

[Redacted GitHub Actions run report](docs/ci-verification.md) lists all nine jobs, exact upstream revision, job IDs and selected log excerpts with verification limits.
