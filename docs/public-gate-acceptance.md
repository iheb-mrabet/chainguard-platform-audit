# Public acceptance: required GitHub gate and open-PR remediation

**Observed:** 27 December 2026, Europe/Paris. Fixture: [chainguard-gate-acceptance](https://github.com/iheb-mrabet/chainguard-gate-acceptance), a public synthetic, non-deployable Python parser repository.

## Reproducible evidence

| Step | Evidence | Result |
|---|---|---|
| Protected default branch | [Ruleset](https://github.com/iheb-mrabet/chainguard-gate-acceptance/settings/rules/30583995) | Active; targets main; no bypass actors; required pull requests; required status pinned to ChainGuard GitHub App; branches must be up to date |
| Introduce regression | [PR #1](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/1) / [head commit](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/b25c8acad9c3056752dd9494acd29ef67449ad6f) | One intentional change: unsafe dynamic evaluation in the synthetic parser |
| Assess open PR | [Commit status](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/b25c8acad9c3056752dd9494acd29ef67449ad6f) | Required context chainguard/cloud-source-assessment reported failure |
| Enforce decision | [PR #1](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/1) | GitHub displayed “All checks have failed”, the ChainGuard check marked Required, and disabled Merge pull request. Verified live without trying to merge unsafe code. |
| AI remediation | [PR #2 (created as draft)](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2) | Published by ChainGuard GitHub App; targets acceptance/open-pr-proof, not main |
| Exact patch | [Changed files](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2/files) | One file, one line replaced with safe integer conversion. Base SHA b25c8acad9c3056752dd9494acd29ef67449ad6f; head SHA a52b14ca7a9c2f146ca20a49a586e8e17c8e1604 |

| Review and merge repair | [PR #2](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/2) / [merge commit](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/feb592f8b6641110250f589f3c43dbc2d1b37bfe) | Exact patch reviewed; marked ready; merged only into acceptance/open-pr-proof |
| Reassess original PR | [New head commit](https://github.com/iheb-mrabet/chainguard-gate-acceptance/commit/feb592f8b6641110250f589f3c43dbc2d1b37bfe) | Required context chainguard/cloud-source-assessment reported success |
| Observe unlocked merge | [PR #1](https://github.com/iheb-mrabet/chainguard-gate-acceptance/pull/1) | GitHub displayed “All checks have passed”, the status marked Required, no conflicts, and enabled Merge pull request. PR #1 was left unmerged. |

## Captured public evidence

| Failed required check | Passed required check |
| :--- | :--- |
| [![Red required check](evidence/gate-blocked.jpg)](evidence/gate-blocked.jpg) | [![Green required check](evidence/gate-passed.jpg)](evidence/gate-passed.jpg) |

[Exact patch screenshot](evidence/gate-repair-diff.jpg) · [Merged repair screenshot](evidence/gate-repair-merged.jpg) · [14-second evidence replay (MP4)](evidence/gate-proof-replay.mp4)

The replay was assembled from actual GitHub screenshots captured during verification; it is not a continuous recording. Both commit statuses were verified independently through GitHub. The operator approved the exact patch in ChainGuard, and the subsequent GitHub merge was performed on the operator's explicit instruction.

## Local assessment evidence

The operator's live ChainGuard UI reported DENY for PR #1, with all six configured scanner stages complete. The baseline and Semgrep each identified the same high-severity statement, grouped as one evidence group. Trivy assessed one resolved package across one inventory target. The AI candidate rescanned successfully, passed syntax validation and the existing functional tests on both original and candidate snapshots, and was approved by the operator. GitHub independently confirms the draft PR author, target branch, base and head commit, and one-file patch. The local scan and test results are operator-provided evidence, not independent GitHub CI verification.

## Boundaries

* PR #2 was merged into the feature branch only. PR #1 remained open and unmerged at verification; main stayed at f65e00f67b711ba711de1225e4a1f1fcd46c3767. Because the repair restores the original safe content, PR #1 has three commits and no net changed files. The check is green and the merge button enabled, but no merge of PR #1 or deployment was performed.
* Existing functional tests establish a limited contract, not universal behavioral equivalence. Generated verification-plan examples are not represented as executed tests.
* This demonstrates enforcement on this public test repository only, not private-repository plan eligibility, live fork status delivery, broader IaC scanning, or complete interprocedural SAST. Known class-method and cross-file data-flow misses remain in the benchmark.
