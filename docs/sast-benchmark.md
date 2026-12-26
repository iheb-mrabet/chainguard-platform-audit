# Measuring SQL flow coverage

The baseline analyzer is deliberately bounded. It is not a substitute for
interprocedural, whole-program analysis. The audit identified two missed flows:
a method that returns request-derived SQL to its caller, and a query built in
another module. Neither should be described as safe because the baseline allows it.

## Reproduce the comparison

Run from the repository root in the active environment:

```sh
python -m scripts.sast_benchmark
```

This evaluates six isolated, synthetic Python cases with ChainGuard's baseline
profile. It does not run the source as an application, external scanners or a
paid model. The JSON includes source hashes, expected ground truth, the policy
decision and whether the SQL rule reported a finding.

| Case | Expected SQL flaw | Measured baseline verdict | CodeQL |
| --- | --- | --- | --- |
| Direct unsafe query | Yes | DENY | Not measured |
| Direct parameterized query | No | ALLOW | Not measured |
| Method returns unsafe query | Yes | ALLOW (miss) | Not measured |
| Method returns parameterized query | No | ALLOW | Not measured |
| Another module returns unsafe query | Yes | ALLOW (miss) | Not measured |
| Another module returns parameterized query | No | ALLOW | Not measured |

The benchmark has three unsafe cases and three safe controls; it is not an
estimate of real-world recall or precision. The integrated profile also runs
Semgrep; its results are not represented in this baseline measurement.

## Independent engine evaluation

CodeQL represents programs as databases and offers global data-flow and taint
analysis. It is a useful independent comparator for these gaps. Semgrep's
advanced interprocedural and interfile analysis is a Pro capability; the
configured Community Edition rules are not equivalent to that engine.

- [CodeQL CLI availability](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli)
- [CodeQL CLI licensing notice](https://github.com/github/codeql/blob/main/docs/codeql/reusables/license-note.rst)
- [Semgrep advanced analysis](https://semgrep.dev/products/pro-engine/)

CodeQL query source licensing does not grant unrestricted CLI engine use.
GitHub's terms permit certain research and open-source uses, but arbitrary
automated private-repository SaaS scans require appropriate licensing. Do not
install it in ChainGuard's shared scanning pipeline, enable it for customer
repositories, or assume publishing a repository establishes eligibility. This
project does not purchase a license or transmit customer source.

For an independently authorized academic evaluation, export the synthetic
fixtures to a new directory:

```sh
python -m scripts.sast_benchmark --export /tmp/chainguard-sql-cases
```

Using an eligible CodeQL installation under its applicable terms, manually
analyze **each case directory independently** with the Python SQL injection
query (`py/sql-injection`). Keep the exact tool/query pack versions and output
one SARIF 2.1.0 report per case, e.g. `class-unsafe.sarif`. Ensure the query is
listed in the SARIF driver rules even when it reports nothing. Do not combine
cases into one CodeQL database; repeated names could distort the comparison.

```sh
python -m scripts.sast_benchmark --sarif-dir /path/to/authorized/reports
```

Imported reports must list the SQL query, report a successful analysis if
invocation status is supplied, and identify CodeQL. A missing file stays
`not_measured`. Imported reports are operator-supplied (not independently
authenticated); make sure they correspond to the fixture hashes. Preserve the
raw reports, tool versions and hashes. They never influence policy decisions.
No live CodeQL run is asserted here.

## Product boundary

The assessment coverage panel discloses cross-method, interprocedural and
cross-file gaps. ALLOW remains scoped to configured checks. The remediation
chain stops at recorded draft PR creation, not merge or deployment. Independent
tests and scanner evidence are still required before publication.
