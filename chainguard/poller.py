"""Outbound-only immutable branch assessments; no inbound exposure or relay."""
from pathlib import Path
import argparse
import hashlib
import os
import time

from . import github
from . import __version__
from .store import Store, QueueFull


def assessment_revision() -> str:
    """Rescan heads after a software, rule, approved image or DB metadata change."""
    digest = hashlib.sha256(__version__.encode())
    for path in sorted((Path(__file__).parent / "rules").iterdir()):
        if path.is_file():
            digest.update(path.name.encode() + b"\0" + path.read_bytes())
    for name in ("CG_SEMGREP_IMAGE", "CG_GITLEAKS_IMAGE", "CG_TRIVY_IMAGE", "CG_ASSESSMENT_REVISION"):
        digest.update(name.encode() + b"\0" + os.environ.get(name, "").encode() + b"\0")
    cache = os.environ.get("CG_TRIVY_CACHE")
    if cache:
        metadata = Path(cache) / "db" / "metadata.json"
        try:
            with metadata.open("rb") as stream:
                digest.update(stream.read(65536))
        except OSError:
            digest.update(b"db-metadata-unavailable")
    return digest.hexdigest()


def discover(store: Store, branch: str, all_branches: bool = False) -> int:
    count = 0
    revision = assessment_revision()
    for repository, installation in github.allowlist().items():
        try:
            refs = github.branch_refs(repository, installation) if all_branches else {
                branch: github.branch_head(repository, installation, branch)}
        except Exception:
            store.record_discovery(repository, installation, None)
            print(f"GitHub polling: unable to inspect {repository}; verify installation and credentials", flush=True)
            continue
        try:
            for commit in sorted(set(refs.values())):
                event = {"repository": repository, "installation": installation, "commit": commit}
                # Deduplicate exact commits for the same assessment revision.
                key = "poll-" + hashlib.sha256(f"{repository}:{installation}:{commit}:{revision}".encode()).hexdigest()
                store.enqueue(repository, "production", "integrated", None, event, key)
                count += 1
        except QueueFull:
            print("GitHub polling: queue capacity reached", flush=True)
            store.record_discovery(repository, installation, refs)
            break
        else:
            store.record_discovery(repository, installation, refs)
    return count


def run(once: bool = False) -> None:
    branch = os.environ.get("CG_GITHUB_BRANCH", "main")
    all_branches = os.environ.get("CG_GITHUB_SCAN_ALL_BRANCHES", "1") == "1"
    interval = max(15, int(os.environ.get("CG_GITHUB_POLL_SECONDS", "45")))
    if not github.allowlist() or not os.environ.get("CG_GITHUB_APP_ID") or not os.environ.get("CG_GITHUB_PRIVATE_KEY_FILE"):
        raise SystemExit("Configure GitHub App ID, private key file and repository allowlist before polling")
    store = Store(Path(os.environ.get("CG_DATA_DIR", ".cg-data")) / "jobs.sqlite3")
    scope = "all same-repository branch heads" if all_branches else branch
    print(f"GitHub branch polling active: {scope}, every {interval}s", flush=True)
    try:
        while True:
            discover(store, branch, all_branches)
            if once:
                return
            time.sleep(interval)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Discover current heads and exit")
    run(parser.parse_args().once)
