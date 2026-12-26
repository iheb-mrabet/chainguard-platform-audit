"""Strict, bounded import of scanner reports in a documented subset of their JSON formats."""
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from .model import Finding, ScanEvidence, ScanStatus, Severity
from .dependencies import manifest_families
from .detect import semgrep_targets

MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_FINDINGS = 50_000
SCANNERS = ("gitleaks", "semgrep", "trivy")


class ReportError(ValueError):
    """Report could not be accepted as evidence."""


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ReportError("invalid report object")
    return value


def _array(value: Any) -> list:
    if not isinstance(value, list):
        raise ReportError("invalid report array")
    return value


def _rule(value: Any) -> str:
    # IDs only: never copy messages, source snippets, credentials or file paths.
    if not isinstance(value, str) or not value or len(value) > 250 or not all(
        c.isascii() and (c.isalnum() or c in "._:/-") for c in value
    ):
        raise ReportError("invalid rule identifier")
    return value


def _severity(value: Any) -> Severity:
    if not isinstance(value, str):
        raise ReportError("missing severity")
    mapped = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INVENTORY": "INFO"}
    label = mapped.get(value.upper(), value.upper())
    try:
        return Severity(label)
    except ValueError:
        return Severity.UNKNOWN


def _location(value: Any, source_root: Path | None) -> str | None:
    """Only expose paths to actual files inside the extracted, authorized snapshot."""
    if source_root is None or not isinstance(value, str) or not value or len(value) > 400:
        return None
    value = value.removeprefix("/src/")
    path = PurePosixPath(value)
    if path.is_absolute() or any(p in ("", ".", "..") for p in value.split("/")):
        return None
    if re.search(r"[\\\x00-\x1f\x7f]", value):
        return None
    try:
        root = source_root.resolve(strict=True)
        candidate = root.joinpath(*path.parts)
        if candidate.resolve(strict=True) != candidate or not candidate.is_file():
            return None
        return path.as_posix()
    except (OSError, RuntimeError, ValueError):
        return None


def _line(value: Any, file: str | None) -> int | None:
    return value if file is not None and type(value) is int and 0 < value <= 2_000_000 else None


def _package_field(value: Any, source_root: Path | None) -> str | None:
    # Bounded identifiers/versions only, never raw report messages or snippet text.
    if source_root is None or not isinstance(value, str) or not 1 <= len(value) <= 160:
        return None
    return value if re.fullmatch(r"[A-Za-z0-9._+/@:~!<>=, -]+", value) else None


def _semgrep(data: Any, source_root: Path | None) -> list[Finding]:
    report = _object(data)
    if _array(report.get("errors")):
        raise ReportError("semgrep reported errors")
    findings = []
    for item in _array(report.get("results")):
        entry = _object(item)
        extra = _object(entry.get("extra"))
        file = _location(entry.get("path"), source_root)
        start = entry.get("start")
        line = _line(start.get("line"), file) if isinstance(start, dict) else None
        findings.append(Finding("semgrep", _rule(entry.get("check_id")),
                                _severity(extra.get("severity")), "code", file, line))
    return findings


def _advisory_text(value: Any, limit: int) -> str | None:
    # Integrated Trivy reads the operator-approved vulnerability database.
    # Retain short public advisory metadata, never raw SAST/secret messages.
    if not isinstance(value, str) or not value:
        return None
    if len(value)>16_384:
        return None
    cleaned=" ".join("".join(c if c.isprintable() else " " for c in value).split())
    return (cleaned[:limit]+("…" if len(cleaned)>limit else "")) or None


def _trivy(data: Any, source_root: Path | None, *, filesystem: bool = False) -> list[Finding]:
    report = _object(data)
    if report.get("SchemaVersion") != 2:
        raise ReportError("unsupported trivy schema")
    findings = []
    # Trivy serializes empty Results with omitempty. Accept this representation
    # ONLY for the authenticated execution path, after validating its FS envelope.
    # An arbitrary imported report with a missing Results field remains invalid.
    for item in _array(report.get("Results", [] if filesystem else None)):
        row = _object(item)
        # This version accepts dependency/image vulnerability reports only.
        if any(row.get(key) for key in ("Misconfigurations", "Secrets", "Licenses")):
            raise ReportError("unsupported trivy finding type")
        if row.get("Vulnerabilities") is None:
            continue
        for raw in _array(row["Vulnerabilities"]):
            entry = _object(raw)
            findings.append(Finding("trivy", _rule(entry.get("VulnerabilityID")),
                                    _severity(entry.get("Severity")), "dependency",
                                    file=_location(row.get("Target"), source_root),
                                    package=_package_field(entry.get("PkgName"), source_root),
                                    installed_version=_package_field(entry.get("InstalledVersion"), source_root),
                                    fixed_version=_package_field(entry.get("FixedVersion"), source_root),
                                    advisory_title=_advisory_text(entry.get("Title"),180) if filesystem else None,
                                    advisory_description=_advisory_text(entry.get("Description"),1000) if filesystem else None))
    return findings


def _gitleaks(data: Any, source_root: Path | None) -> list[Finding]:
    findings = []
    for item in _array(data):
        entry = _object(item)
        file = _location(entry.get("File"), source_root)
        findings.append(Finding("gitleaks", _rule(entry.get("RuleID")),
                                Severity.CRITICAL, "secret", file, _line(entry.get("StartLine"), file)))
    return findings


PARSERS = {"semgrep": _semgrep, "trivy": _trivy, "gitleaks": _gitleaks}


def load_report(scanner: str, path: Path, source_root: Path | None = None,
                *, integrated: bool = False, include_inventory: bool = False) -> ScanEvidence:
    if scanner not in PARSERS:
        raise ReportError("unsupported scanner")
    if path.is_symlink() or not path.is_file():
        raise ReportError("report must be a regular file")
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise ReportError("report size limit exceeded")
        data = json.loads(raw)
        if scanner == "trivy" and integrated:
            if source_root is None:
                raise ReportError("source snapshot required")
            report = _object(data)
            if (report.get("ArtifactType") != "filesystem"
                    or report.get("ArtifactName") != "/src"):
                raise ReportError("unexpected Trivy artifact")
            findings = _trivy(report, source_root, filesystem=True)
            # A zero-exit report may contain no package inventory. It is valid
            # evidence of a coverage gap, not a clean dependency assessment.
            counts = []
            inventory = []
            for item in _array(report.get("Results", [])):
                row = _object(item)
                if "Packages" in row:
                    packages = _array(row["Packages"])
                    for package in packages:
                        package=_object(package)
                        if include_inventory and row.get("Type")=="pip" and _location(row.get("Target"),source_root)=="requirements.txt":
                            name=_package_field(package.get("Name"),source_root)
                            version=_package_field(package.get("Version"),source_root)
                            if name and version:inventory.append((name,version))
                    if packages:
                        counts.append(len(packages))
            families = manifest_families(source_root)
            if not counts:
                if len(findings) > MAX_FINDINGS:
                    raise ReportError("finding limit exceeded")
                return ScanEvidence(scanner, ScanStatus.INCOMPLETE, tuple(findings),
                                    "dependency_inventory_missing", 0, 0, families)
        else:
            findings = PARSERS[scanner](data, source_root)
            if scanner == "semgrep" and integrated:
                if source_root is None:
                    raise ReportError("source snapshot required")
                expected=set(semgrep_targets(source_root))
                if expected:
                    paths=_object(data.get("paths", {}))
                    scanned={_location(p,source_root) for p in _array(paths.get("scanned", []))}
                    if expected-scanned:
                        return ScanEvidence(scanner,ScanStatus.INCOMPLETE,tuple(findings),
                                            diagnostic="semgrep_source_coverage_gap")
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ReportError("unreadable report") from exc
    if len(findings) > MAX_FINDINGS:
        raise ReportError("finding limit exceeded")
    if scanner == "trivy" and integrated:
        return ScanEvidence(scanner, ScanStatus.COMPLETE, tuple(findings),
                            package_targets=len(counts), packages=sum(counts),
                            manifest_families=families,package_inventory=tuple(inventory))
    return ScanEvidence(scanner, ScanStatus.COMPLETE, tuple(findings))
