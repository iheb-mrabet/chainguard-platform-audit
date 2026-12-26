"""Deterministic, fail-closed local policy MVP. Not a calibrated risk score."""
from collections import Counter
from collections.abc import Iterable

from .adapters import SCANNERS
from .model import Decision, ScanEvidence, ScanStatus, Severity

ENVIRONMENTS = ("development", "production")


def evaluate(environment: str, evidence: Iterable[ScanEvidence],
             required_scanners: tuple[str, ...] = SCANNERS) -> Decision:
    if environment not in ENVIRONMENTS:
        raise ValueError("unsupported environment")
    reports = tuple(evidence)
    counts = Counter(report.scanner for report in reports)
    reasons: list[str] = []
    complete: set[str] = set()
    findings = []
    for scanner in required_scanners:
        if counts[scanner] == 0:
            reasons.append(f"required scanner missing: {scanner}")
        elif counts[scanner] > 1:
            reasons.append(f"duplicate scanner evidence: {scanner}")
    for report in reports:
        if report.scanner not in required_scanners:
            reasons.append("unsupported evidence source")
        if report.status != ScanStatus.COMPLETE:
            reasons.append(f"scanner incomplete: {report.scanner}")
            continue
        complete.add(report.scanner)
        for finding in report.findings:
            findings.append(finding)
            if finding.scanner != report.scanner:
                reasons.append("finding source mismatch")
            if finding.category == "secret" or finding.severity in (Severity.CRITICAL, Severity.UNKNOWN):
                reasons.append(f"blocking finding: {finding.scanner}/{finding.rule} ({finding.severity})")
            elif finding.severity == Severity.HIGH and environment == "production":
                reasons.append(f"production high severity: {finding.scanner}/{finding.rule}")
    return Decision("DENY" if reasons else "ALLOW", environment,
                    tuple(sorted(set(reasons))), len(findings), tuple(sorted(complete)))
