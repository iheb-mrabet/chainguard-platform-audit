# CI verification — operations deck release

This redacted report records a completed run on the private upstream repository, corresponding to the source revision named in the public audit snapshot. It is not a new scan of the public copy.

- Exact upstream commit: `6c2f574c8ccf6f1bb2fea69c39fb1d47347f5e3c`
- GitHub Actions run: [52003906356](https://github.com/iheb-mrabet/chainguard-platform/actions/runs/52003906356)
- All nine jobs completed successfully. Retrieved directly from GitHub Actions job metadata.
- UTC timestamps are retained. Private registry names, credentials, source archives and raw logs are omitted.

| Job | GitHub job ID | Conclusion | Verified steps |
| --- | ---: | --- | --- |
| source-gate | 160790319767 | success | Require trusted ChainGuard assessment for exact source commit |
| cloud-isolation | 160790319932 | success | Verify live PostgreSQL tenant isolation and OAuth boundary |
| test | 160790320089 | success | Install pinned dependencies; Unit tests; Verify Semgrep rules against safe and vulnerable cases; Cloud workspace controller tests; Responsive cloud workspace browser tests; Save synthetic UI screenshots; CLI smoke test; Live API and worker smoke test |
| cloud-image-gate | 160790771403 | success | Build and scan exact cloud image; Enforce cloud image policy and dependency inventory; Preserve cloud image evidence; Retain verified cloud candidate (not authorized for production) |
| package-source | 160790771442 | success | Package assessed source candidate |
| image-gate | 160790771475 | success | Build exact source and scan actual image archive; Enforce image policy and bind evidence; Preserve image assessment evidence, including denials; Recheck trusted source status before candidate publication; Verify unchanged candidate evidence before publication; Record verified assessment digest; Publish passing image candidate (not deployment authorization) |
| admission-test | 160791146111 | success | Create isolated Kubernetes cluster; Enforce actual API-server admission allow and deny cases |
| registry-publish | 160791641467 | success | Recheck trusted source status before private registry publication; Publish and verify exact assessed OCI manifest in private GHCR |
| staging-validation | 160791822142 | success | Sign ephemeral CI-staging authorization and render immutable deployment; Create isolated Kubernetes cluster; Deploy exact private digest and verify actual admission and application health; Preserve verified declarative staging bundle (no private credentials) |

## Selected actual log excerpts

```text
2026-12-26T20:26:42.4147531Z ALLOW: trusted App approved the exact source commit 6c2f574c8ccf6f1bb2fea69c39fb1d47347f5e3c
2026-12-26T20:26:13.3960782Z Ran 60 tests in 6.305s
2026-12-26T20:25:49.4462424Z Ran 236 tests in 2.786s
2026-12-26T20:25:49.4462723Z OK (skipped=15)
2026-12-26T20:26:11.6071116Z Cloud controller regression checks passed.
2026-12-26T20:26:27.5608346Z Responsive browser checks passed at 12 viewport widths, 320–1920px.
2026-12-26T20:30:57.0642072Z DEPLOYMENT: exact private registry digest, both containers ready, real health/authentication passed
```

The general suite reported 15 skipped tests; dedicated CI jobs independently exercised live PostgreSQL, Semgrep, browser checks, image gates and isolated Kubernetes staging. Job success does not imply complete vulnerability detection or production authorization.

## Reproduction and limits

A reviewer with upstream Actions read access can independently retrieve the original metadata:

```sh
gh api repos/iheb-mrabet/chainguard-platform/actions/runs/52003906356/jobs --paginate --jq '.jobs[] | {name, id, conclusion, steps: [.steps[] | {name, conclusion}]}'
```

For reviewers without private access, this is a redacted operator-produced report, not a cryptographically authenticated third-party attestation. The public workflow reference is intentionally inactive. The report does not verify live fork delivery, private merge enforcement, full IaC coverage, or the AI workflow on a new PR.

## Previous release

The preceding verified run remains documented below.

### CI verification — 26 December 2026

This redacted report records a completed run on the private upstream repository, corresponding to the source revision named in the public audit snapshot. It is not a new scan of the public copy.

- Exact upstream commit: `7fc1c21877f5a247fbd761d53ef853310910f15a`
- GitHub Actions run: [51986164942](https://github.com/iheb-mrabet/chainguard-platform/actions/runs/51986164942)
- All nine jobs completed successfully. Retrieved directly from GitHub Actions job metadata.
- UTC timestamps are retained. Private registry names, credentials, source archives and raw logs are omitted.

| Job | GitHub job ID | Conclusion | Verified steps |
| --- | ---: | --- | --- |
| source-gate | 160736271044 | success | Require trusted ChainGuard assessment for exact source commit |
| cloud-isolation | 160736271904 | success | Verify live PostgreSQL tenant isolation and OAuth boundary |
| test | 160736272723 | success | Install pinned dependencies; Unit tests; Verify Semgrep rules against safe and vulnerable cases; Cloud workspace controller tests; Responsive cloud workspace browser tests; Save synthetic UI screenshots; CLI smoke test; Live API and worker smoke test |
| cloud-image-gate | 160736346990 | success | Build and scan exact cloud image; Enforce cloud image policy and dependency inventory; Preserve cloud image evidence; Retain verified cloud candidate (not authorized for production) |
| image-gate | 160736347047 | success | Build exact source and scan actual image archive; Enforce image policy and bind evidence; Preserve image assessment evidence, including denials; Recheck trusted source status before candidate publication; Verify unchanged candidate evidence before publication; Record verified assessment digest; Publish passing image candidate (not deployment authorization) |
| package-source | 160736347109 | success | Package assessed source candidate |
| admission-test | 160736745850 | success | Create isolated Kubernetes cluster; Enforce actual API-server admission allow and deny cases |
| registry-publish | 160737263400 | success | Recheck trusted source status before private registry publication; Publish and verify exact assessed OCI manifest in private GHCR |
| staging-validation | 160737417460 | success | Sign ephemeral CI-staging authorization and render immutable deployment; Create isolated Kubernetes cluster; Deploy exact private digest and verify actual admission and application health; Preserve verified declarative staging bundle (no private credentials) |

## Selected actual log excerpts

```text
2026-12-26T17:58:21.6359277Z Ran 235 tests in 2.651s
2026-12-26T17:58:44.6087048Z Ran 59 tests in 4.550s
2026-12-26T17:58:56.3635954Z Cloud controller regression checks passed.
2026-12-26T17:59:17.2665032Z Responsive browser checks passed at 12 viewport widths, 320–1920px.
2026-12-26T18:04:58.3082162Z ALLOW: trusted App approved the exact source commit 7fc1c21877f5a247fbd761d53ef853310910f15a
2026-12-26T18:09:04.8150558Z DEPLOYMENT: exact private registry digest, both containers ready, real health/authentication passed
```

The general suite reported 14 skipped tests; dedicated CI jobs independently exercised live PostgreSQL, Semgrep, browser checks, image gates and isolated Kubernetes staging. Job success does not imply complete vulnerability detection or production authorization.

## Reproduction and limits

A reviewer with upstream Actions read access can independently retrieve the original metadata:

```sh
gh api repos/iheb-mrabet/chainguard-platform/actions/runs/51986164942/jobs --paginate --jq '.jobs[] | {name, id, conclusion, steps: [.steps[] | {name, conclusion}]}'
```

For reviewers without private access, this is a redacted operator-produced report, not a cryptographically authenticated third-party attestation. The public workflow reference is intentionally inactive. The report does not verify live fork delivery, private merge enforcement, full IaC coverage, or the AI workflow on a new PR.

