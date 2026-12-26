# Public acceptance: required GitHub gate and open-PR remediation

**Observed:** 27 December 2026, Europe/Paris. Fixture: [chainguard-gate-acceptance](https://github.com/iheb-mrabet/chainguard-gate-acceptance), a public synthetic, non-deployable Python parser repository.

## Reproducible evidence

| Step | Evidence | Result |
|---|---|---|
| Protected default branch | [Ruleset](https://github.com/iheb-mrabet/chainguard-gate-acceptance/settings/rules/30583995) | Active; targets main; no bypass actors; required pull requests; required status pinned to ChainGuard GitHub App; branches must be up to date |
| Introduce regression | [PR #1](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/1) / [head commit](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/b25c8acad9c3056752dd9494acd29ef67449ad6f) | One intentional change: unsafe dynamic evaluation in the synthetic parser |
| Assess open PR | [Commit status](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/b25c8acad9c3056752dd9494acd29ef67449ad6f) | Required context chainguard/cloud-source-assessment reported failure |
| Enforce decision | [PR #1](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/1) | GitHub displayed “All checks have failed”, the ChainGuard check marked Required, and disabled Merge pull request. Verified live without trying to merge unsafe code. |
| AI remediation | [Draft PR #2](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2) | Published by ChainGuard GitHub App; targets acceptance/open-pr-proof, not main |
| Exact patch | [Changed files](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2/files) | One file, one line replaced with safe integer conversion. Base SHA b25c8acad9c3056752dd9494acd29ef67449ad6f; head SHA a52b14ca7a9c2f146ca20a49a586e8e17c8e1604 |

## Local assessment evidence

The operator's live ChainGuard UI reported DENY for PR #1, with all six configured scanner stages complete. The baseline and Semgrep each identified the same high-severity statement, grouped as one evidence group. Trivy assessed one resolved package across one inventory target. The AI candidate rescanned successfully, passed syntax validation and the existing functional tests on both original and candidate snapshots, and was approved by the operator. GitHub independently confirms the draft PR author, target branch, base and head commit, and one-file patch. The local scan and test results are operator-provided evidence, not independent GitHub CI verification.

## Boundaries

* Both pull requests were open and unmerged when verified. The vulnerable branch was not merged. This test ends at draft publication; it does not prove a later successful merge or authorize deployment.
* Existing functional tests establish a limited contract, not universal behavioral equivalence. Generated verification-plan examples are not represented as executed tests.
* This demonstrates enforcement on this public test repository only, not private-repository plan eligibility, live fork status delivery, broader IaC scanning, or complete interprocedural SAST. Known class-method and cross-file data-flow misses remain in the benchmark.
