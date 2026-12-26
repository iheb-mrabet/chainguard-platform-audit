"""Minimal common evidence schema; excludes raw scanner messages and source snippets."""
from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class ScanStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    ERROR = "error"


@dataclass(frozen=True)
class Finding:
    scanner: str
    rule: str
    severity: Severity
    category: str
    file: str | None = None
    line: int | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    advisory_title: str | None = None
    advisory_description: str | None = None


@dataclass(frozen=True)
class ScanEvidence:
    scanner: str
    status: ScanStatus
    findings: tuple[Finding, ...] = ()
    # Fixed machine-readable codes and bounded aggregate counts, never raw logs.
    diagnostic: str | None = None
    package_targets: int | None = None
    packages: int | None = None
    manifest_families: tuple[str, ...] = ()
    # Internal-only inventory for validating generated dependency candidates.
    package_inventory: tuple[tuple[str,str], ...] = ()


@dataclass(frozen=True)
class Decision:
    outcome: str
    environment: str
    reasons: tuple[str, ...]
    finding_count: int
    scans_complete: tuple[str, ...]
    policy_version: str = "0.1.0"
