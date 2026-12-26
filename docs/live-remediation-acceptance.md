# Live AI remediation acceptance — 26 December 2026

This report documents a controlled, private, non-deployable Python acceptance fixture. It was assessed by the running ChainGuard workspace on release `6c2f574c8ccf6f1bb2fea69c39fb1d47347f5e3c` using GroqCloud. The source branch was **main**, because the deliberately vulnerable acceptance pull request had already been merged before the assessment; this is not a live test of the newer open-pull-request-head publication path.

## Observed workspace evidence

The operator supplied the completed assessment and remediation view from the live workspace. The original source revision `40b3bddc246cf106aabcbd6cd2c862ece628fd99` retained its immutable DENY decision after remediation. Six scanner stages completed, and baseline-code and Semgrep independently reported the same unsafe dynamic execution statement.

| Evidence transition | Observed outcome |
| --- | --- |
| Detection | Original policy DENY; two high-severity correlated findings |
| Proposal | Hosted AI generated a one-statement Python patch |
| Independent rescanning | Candidate passed policy |
| Functional verification | Syntax passed; existing original and candidate tests passed in restricted runtime |
| Approval | User approved exact patch |
| Publication | Draft pull request created; no automatic merge |

The live workspace reported all six proof-chain transitions for the successful remediation. An earlier failed attempt associated with the second scanner finding remained separately visible; the successful proposal reports two correlated findings. That individual historical status must not be interpreted as a second independently verified fix.

## Independently inspected GitHub evidence

[Draft PR #3](https://github.com/iheb-mrabet/chainguard-acceptance/pull/3) (private, reviewer access required) was retrieved through GitHub. It was open, draft, unmerged, and targeted main as of inspection.

- Base commit: `40b3bddc246cf106aabcbd6cd2c862ece628fd99`
- Draft head: `d5348d2581dd83cfd3ac7e02951a7b67792254ce`
- Exactly one changed file: synthetic parser `src/quantity.py`
- One removed line and one added line. The patch replaces the unsafe dynamic execution call with deterministic integer conversion.

The provided dashboard output is operator-supplied evidence, not an independently downloaded signed assessment. The GitHub PR metadata and patch were separately checked. No credentials, original assessment payloads or private customer repository content are included in this report.

## What remains unverified

No merge, production deployment, comprehensive coverage, real public-fork status delivery, private merge protection, or separate live publication against an open PR head is established by this test. The original DENY assessment must remain unchanged. Review [the verified platform CI report](ci-verification.md) for the separate release pipeline.
