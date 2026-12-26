"""Durable local scan worker. The only process that acquires/scans source."""
from dataclasses import asdict
from pathlib import Path
import fcntl
import hashlib
import json
import os
import signal
import tempfile
import time

from .adapters import SCANNERS as EXTERNAL_SCANNERS
from .archive import extract_zip, ArchiveError
from .detect import detect, SAST_RULES, ASSET_LANGUAGES
from .model import ScanStatus
from .native import scan, SCANNERS as NATIVE_SCANNERS
from .policy import evaluate
from .external import run_all
from .store import Store, now
from .evidence import sign
from . import github


def scan_source(blob: bytes, environment: str, profile: str, *, resolve_python: bool = False) -> dict:
    if profile not in ("baseline", "integrated"):
        raise ValueError("unknown scan profile")
    with tempfile.TemporaryDirectory(prefix="cg-source-") as directory:
        # Keep the host-side staging parent private; only the nested source
        # directory is mounted into the isolated non-root scanner containers.
        root = Path(directory) / "source"
        root.mkdir(mode=0o700)
        snapshot = extract_zip(blob, root)
        technologies = detect(root)
        native = scan(root, snapshot.files)
        evidence = native.evidence
        required = NATIVE_SCANNERS
        if profile == "integrated":
            # Never inherit an operator's restrictive umask for scanner input.
            # The parent stays 0700, and Docker mounts only this bounded,
            # read-only snapshot. No repository mode bits are trusted.
            root.chmod(0o755)
            for path in snapshot.files:
                path.chmod(0o644)
                for parent in path.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
            evidence += run_all(root)
            required += EXTERNAL_SCANNERS
        decision = asdict(evaluate(environment, evidence, required))
        decision["policy_version"] = "0.4.0"
        decision["findings"] = [asdict(f) for report in evidence for f in report.findings]
        decision["finding_count"] = len(decision["findings"])
        decision["scans"] = [
            {"scanner": report.scanner, "status": report.status, "findings": len(report.findings),
             **({"diagnostic": report.diagnostic} if report.diagnostic else {}),
             **({"package_targets": report.package_targets, "packages": report.packages,
                 "manifest_families": list(report.manifest_families)}
                if report.package_targets is not None else {})}
            for report in evidence
        ]
        decision["technologies"] = technologies
        decision["coverage"] = dict(native.coverage, ignored_entries=snapshot.ignored,
                                    dependency_vulnerability_database=any(
                                        r.scanner == "trivy" and r.status == ScanStatus.COMPLETE for r in evidence))
        if profile != "integrated":
            for entry in decision["coverage"].get("language_inventory",[]):
                entry["sast_rules"]=entry["sast_rules"].replace("baseline + configured Semgrep rules","baseline pattern or AST rules only")
        languages=[entry["language"] for entry in decision["coverage"].get("language_inventory",[])]
        decision["coverage"]["scanner_plan"]={
            "sast_languages":[name for name in languages if name in SAST_RULES],
            "sast_gaps":[name for name in languages if name not in SAST_RULES and name not in ASSET_LANGUAGES],
            "required_scanners":list(required),
            "semgrep_language_routing":profile=="integrated",
            "source_execution":False,
            "config_scope":"selected baseline configuration patterns only",
            "dependency_scope":"Trivy package vulnerabilities only" if profile=="integrated" else "not assessed",
        }
        decision["scope"] = "baseline rules only" if profile == "baseline" else "configured local and OCI scanner rules"
        # This prototype has no artifact-bound attestations. Never claim production authorization.
        decision["release_authorized"] = False
        if resolve_python and profile=="integrated":
            from .resolution import resolve
            from .cloud.queue import dependency_inventory_gap
            if dependency_inventory_gap(decision["scans"]) and not any(
                    f["category"]=="secret" for f in decision["findings"]):
                decision["dependency_resolution"]=resolve(root)
            else:
                decision["dependency_resolution"]={"state":"unavailable",
                   "diagnostic":"original_evidence_not_eligible","committed":False}
        return decision


def failure(reason: str) -> dict:
    return {"outcome": "DENY", "reasons": [reason], "findings": [], "finding_count": 0,
            "scans": [], "coverage": {}, "release_authorized": False, "policy_version": "0.4.0"}


def deliver(event: dict, result: dict) -> str:
    # Never publish a successful external decision without signed evidence.
    state = "success" if result.get("outcome") == "ALLOW" and result.get("signed_evidence") else "failure"
    github.report_status(event, state, "Source assessment only: " + ("ALLOW" if state == "success" else "DENY"))
    return f"reported {state} (source assessment only)"


def retry_deliveries(store: Store) -> int:
    delivered = 0
    for job in store.undelivered_statuses():
        try:
            message = deliver(job["github"], job["result"])
            store.record_status_delivery(job["id"], message)
            delivered += 1
        except Exception:
            # Keep durable evidence for the next bounded retry; never leak API errors or credentials.
            continue
    return delivered


def process_one(store: Store) -> bool:
    job = store.claim()
    if not job:
        return False
    source_sha = None
    event = job["github"]
    try:
        if event:
            # Pending status is required to stop accidental success from prior runs.
            github.report_status(event, "pending", "ChainGuard scan in progress")
            blob = github.fetch_archive(event)
        else:
            blob = job["source"]
        source_sha = hashlib.sha256(blob).hexdigest()
        result = scan_source(blob, job["environment"], job["profile"])
    except ArchiveError:
        result = failure("invalid or unsupported source archive")
    except Exception:
        # Never disclose raw source, network response, or exception text.
        result = failure("source acquisition or scan execution failed")
    private_key = os.environ.get("CG_EVIDENCE_PRIVATE_KEY_FILE")
    if event and not private_key:
        result["outcome"] = "DENY"
        result["reasons"] = list(result["reasons"]) + ["GitHub assessment signing key is not configured"]
    if private_key and source_sha:
        payload = {"job_id": job["id"], "project": job["project"], "profile": job["profile"],
                   "environment": job["environment"], "source_sha256": source_sha,
                   "commit": event["commit"] if event else None, "issued_at": now(),
                   "policy_version": result.get("policy_version"), "outcome": result["outcome"],
                   "release_authorized": False, "assessment": dict(result), "result_sha256": hashlib.sha256(
                       json.dumps(result, sort_keys=True, separators=(",", ":"),
                                                ensure_ascii=True).encode()).hexdigest()}
        try:
            result["signed_evidence"] = sign(payload, Path(private_key))
        except Exception:
            result["outcome"] = "DENY"
            result["reasons"] = list(result["reasons"]) + ["assessment signing failed"]
    if event:
        try:
            result["github_status"] = deliver(event, result)
        except Exception:
            result["github_status"] = "delivery failed; GitHub check is not confirmed"
    store.finish(job["id"], result, source_sha)
    return True


def run() -> None:
    data = Path(os.environ.get("CG_DATA_DIR", ".cg-data")).resolve()
    store = Store(data / "jobs.sqlite3")
    with (data / "worker.lock").open("a") as lease:
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another worker owns the queue")
        store.recover()
        retry_at = 0.0
        while True:
            if not process_one(store):
                time.sleep(0.5)
            if time.monotonic() >= retry_at:
                retry_deliveries(store)
                retry_at = time.monotonic() + 30


if __name__ == "__main__":
    def shutdown(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, shutdown)
    try:
        run()
    except KeyboardInterrupt:
        pass
