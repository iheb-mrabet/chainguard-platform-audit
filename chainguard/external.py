"""Offline OCI scanner execution. Admin must provision approved digest-pinned images.

No repository commands, no credentials mounted, no network, no Docker socket
inside the container. Host Docker daemon is an explicitly trusted dependency.
"""
from pathlib import Path
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
import uuid

from .adapters import SCANNERS, MAX_REPORT_BYTES, load_report, ReportError
from .model import ScanEvidence, ScanStatus
from .detect import semgrep_targets

RULES = Path(__file__).parent / "rules"
IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}$")
MAX_DIAGNOSTIC_BYTES = 16 * 1024


def command(scanner: str, image: str, source: Path, name: str, trivy_cache: Path | None = None) -> list[str]:
    if not IMAGE.fullmatch(image):
        raise ValueError("scanner image must be digest pinned")
    args = ["docker", "run", "--rm", "--name", name, "--pull=never", "--network=none",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=128", "--memory=1g", "--cpus=1", "--user=65534:65534",
            "--tmpfs=/tmp:rw,noexec,nosuid,size=128m", "-e", "HOME=/tmp",
            "--mount", f"type=bind,src={source},dst=/src,readonly",
            "--mount", f"type=bind,src={RULES},dst=/rules,readonly", "--workdir=/tmp"]
    if any("," in str(x) for x in (source, RULES, trivy_cache or "")):
        raise ValueError("invalid mount path")
    if scanner == "semgrep":
        targets=["/src/"+p for p in semgrep_targets(source)] if source.is_dir() else []
        return args + ["--entrypoint", "semgrep", image, "scan", "--config=/rules/semgrep.yml",
                       "--metrics=off", "--disable-version-check", "--disable-nosem",
                       "--no-git-ignore", "--skip-unknown-extensions", "--json"] + (targets or ["/src"])
    if scanner == "gitleaks":
        return args + ["--entrypoint", "gitleaks", image, "dir", "/src",
                       "--config=/rules/gitleaks.toml", "--redact=100",
                       "--ignore-gitleaks-allow", "--gitleaks-ignore-path=/rules", "--no-banner", "--no-color",
                       "--report-format=json", "--report-path=-", "--exit-code=3"]
    if scanner == "trivy" and trivy_cache is not None and trivy_cache.is_dir():
        return args + ["--mount", f"type=bind,src={trivy_cache},dst=/cache,readonly",
                       "--entrypoint", "trivy", image, "fs", "--cache-dir=/cache",
                       "--skip-db-update", "--skip-java-db-update", "--offline-scan",
                       "--skip-version-check", "--scanners=vuln", "--format=json", "--list-all-pkgs",
                       "--exit-code=0", "/src"]
    raise ValueError("scanner or vulnerability database is not configured")


def _run(args: list[str], timeout: int) -> tuple[int, bytes, bytes]:
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "DOCKER_HOST",
                                                          "DOCKER_CONTEXT", "XDG_RUNTIME_DIR"}}
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, env=env) as process:
        assert process.stdout is not None and process.stderr is not None
        deadline = time.monotonic() + timeout
        output = bytearray()
        diagnostic = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                selector.register(process.stderr, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    ready = selector.select(remaining) if remaining > 0 else []
                    if not ready:
                        raise TimeoutError("scanner deadline exceeded")
                    for key, _ in ready:
                        data = os.read(key.fd, 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        if key.fileobj is process.stderr:
                            # Capture only a bounded tail for classification; never store
                            # or display raw scanner stderr, paths, or repository text.
                            diagnostic.extend(data)
                            if len(diagnostic) > MAX_DIAGNOSTIC_BYTES:
                                del diagnostic[:-MAX_DIAGNOSTIC_BYTES]
                        else:
                            output.extend(data)
                            if len(output) > MAX_REPORT_BYTES:
                                raise ValueError("report limit exceeded")
            return (process.wait(timeout=max(0.1, deadline-time.monotonic())),
                    bytes(output), bytes(diagnostic))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def _execution_diagnostic(scanner: str, code: int, stderr: bytes) -> str:
    """Only allowlisted categories can cross the scanner/evidence boundary."""
    if code == 137:
        return "scanner_resource_limit"
    if code in (125, 126, 127):
        return "scanner_container_failed"
    if scanner == "trivy":
        message = stderr.lower()
        if any(marker in message for marker in (b"db error", b"database error",
                b"database not found", b"db is not found", b"failed to open db",
                b"database is locked", b"java db", b"vulnerability database")):
            return "dependency_database_failed"
    return "scanner_execution_failed"


def run_all(source: Path, timeout: int = 120, *, scanners=SCANNERS, include_inventory=False) -> tuple[ScanEvidence, ...]:
    results = []
    if any(scanner not in SCANNERS for scanner in scanners):
        raise ValueError("unsupported scanner selection")
    for scanner in scanners:
        image = os.environ.get(f"CG_{scanner.upper()}_IMAGE", "")
        name = "cg-scan-" + uuid.uuid4().hex
        cache_value = os.environ.get("CG_TRIVY_CACHE")
        cache = Path(cache_value).resolve() if cache_value else None
        launched = False
        try:
            if not shutil.which("docker"):
                results.append(ScanEvidence(scanner, ScanStatus.ERROR, diagnostic="docker_unavailable"))
                continue
            if scanner == "trivy" and (cache is None or not (cache / "db" / "trivy.db").is_file()):
                results.append(ScanEvidence(scanner, ScanStatus.ERROR, diagnostic="dependency_database_missing"))
                continue
            args = command(scanner, image, source.resolve(), name, cache)
            launched = True
            code, data, stderr = _run(args, timeout)
            if code not in ({0, 3} if scanner == "gitleaks" else {0}):
                results.append(ScanEvidence(scanner, ScanStatus.ERROR,
                                            diagnostic=_execution_diagnostic(scanner, code, stderr)))
                continue
            with tempfile.TemporaryDirectory() as output:
                report = Path(output) / "report.json"
                report.write_bytes(data)
                evidence = load_report(scanner, report, source_root=source, integrated=True, include_inventory=include_inventory)
                # Gitleaks reports findings with the configured distinct exit code.
                if scanner == "gitleaks" and (code == 3) != bool(evidence.findings):
                    raise ReportError("scanner exit/report mismatch")
                results.append(evidence)
        except (TimeoutError, subprocess.TimeoutExpired):
            results.append(ScanEvidence(scanner, ScanStatus.ERROR, diagnostic="scanner_timeout"))
        except ReportError:
            results.append(ScanEvidence(scanner, ScanStatus.ERROR, diagnostic="scanner_invalid_report"))
        except ValueError:
            results.append(ScanEvidence(scanner, ScanStatus.ERROR,
                                        diagnostic="scanner_report_limit" if launched else "scanner_configuration_invalid"))
        except (OSError, subprocess.SubprocessError):
            results.append(ScanEvidence(scanner, ScanStatus.ERROR, diagnostic="scanner_execution_failed"))
        finally:
            if launched:
                try:
                    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=10, check=False)
                except (OSError, subprocess.SubprocessError):
                    pass
    return tuple(results)
