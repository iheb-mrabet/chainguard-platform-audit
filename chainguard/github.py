"""GitHub App ingress and source acquisition with explicit repository allowlist.

External service integration requires administrator configuration and live validation.
"""
from pathlib import Path
from urllib.parse import urlparse
import hashlib
import hmac
import json
import os
import re
import time

from .archive import MAX_UPLOAD

FULL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
SHA = re.compile(r"[a-f0-9]{40}")
DELIVERY = re.compile(r"[A-Za-z0-9-]{1,100}")
API = "https://api.github.com"


class GitHubError(ValueError):
    pass


def verify(body: bytes, signature: str, secret: str) -> bool:
    if not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), signature.encode())


def parse_push(body: bytes, allowed: dict[str, int]) -> dict | None:
    try:
        payload = json.loads(body)
        repo = payload["repository"]["full_name"]
        installation = payload["installation"]["id"]
        commit = payload["after"]
        branch = payload["ref"]
        if not isinstance(repo, str) or not FULL_NAME.fullmatch(repo):
            raise GitHubError("invalid repository")
        if type(installation) is not int or allowed.get(repo.lower()) != installation:
            raise GitHubError("repository not authorized")
        if payload.get("deleted") or commit == "0" * 40:
            return None
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise GitHubError("invalid commit")
        if not isinstance(branch, str) or not branch.startswith("refs/heads/") or len(branch) > 250:
            return None
        return {"repository": repo.lower(), "installation": installation, "commit": commit}
    except (ValueError, KeyError, TypeError) as exc:
        raise GitHubError("invalid or unauthorized push event") from exc


def allowlist() -> dict[str, int]:
    raw = json.loads(os.environ.get("CG_GITHUB_REPOSITORIES", "{}"))
    if not isinstance(raw, dict):
        raise GitHubError("invalid repository allowlist")
    if any(not FULL_NAME.fullmatch(k) or type(v) is not int or v <= 0 for k, v in raw.items()):
        raise GitHubError("invalid repository allowlist")
    return {k.lower(): v for k, v in raw.items()}


def _token(client, event: dict, *, write_statuses: bool = True) -> str:
    import jwt
    app_id = os.environ.get("CG_GITHUB_APP_ID", "")
    key_path = os.environ.get("CG_GITHUB_PRIVATE_KEY_FILE", "")
    if not app_id or not key_path or allowlist().get(event["repository"]) != event["installation"]:
        raise GitHubError("GitHub App not configured or repository revoked")
    key = Path(key_path).read_bytes()
    timestamp = int(time.time())
    signed = jwt.encode({"iat": timestamp - 60, "exp": timestamp + 540, "iss": app_id}, key, algorithm="RS256")
    permissions = {"contents": "read"}
    if write_statuses:
        permissions["statuses"] = "write"
    response = client.post(f"{API}/app/installations/{event['installation']}/access_tokens",
                           headers={"Authorization": f"Bearer {signed}", "Accept": "application/vnd.github+json"},
                           json={"repositories": [event["repository"].split("/")[1]],
                                 "permissions": permissions})
    if response.status_code != 201:
        raise GitHubError("installation token unavailable")
    return response.json()["token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def fetch_archive(event: dict) -> bytes:
    import httpx
    with httpx.Client(timeout=25, follow_redirects=False, trust_env=False) as client:
        token = _token(client, event, write_statuses=False)
        response = client.get(f"{API}/repos/{event['repository']}/zipball/{event['commit']}", headers=_headers(token))
        if response.status_code != 302:
            raise GitHubError("repository archive unavailable")
        location = response.headers.get("location", "")
        url = urlparse(location)
        if url.scheme != "https" or url.hostname != "codeload.github.com" or url.port is not None or url.username or url.password:
            raise GitHubError("unexpected archive redirect")
        # No installation token sent to redirect host; use GitHub's temporary archive URL.
        with client.stream("GET", location) as archive:
            if archive.status_code != 200:
                raise GitHubError("repository download failed")
            content = bytearray()
            for chunk in archive.iter_bytes(65536):
                content.extend(chunk)
                if len(content) > MAX_UPLOAD:
                    raise GitHubError("repository archive too large")
            return bytes(content)


def report_status(event: dict, state: str, description: str):
    import httpx
    with httpx.Client(timeout=15, follow_redirects=False, trust_env=False) as client:
        token = _token(client, event)
        response = client.post(f"{API}/repos/{event['repository']}/statuses/{event['commit']}",
                               headers=_headers(token), json={"state": state,
                                   "context": "chainguard/source-assessment",
                                   "description": description[:140]})
        if response.status_code != 201:
            raise GitHubError("GitHub status delivery failed")


def branch_head(repository: str, installation: int, branch: str) -> str:
    """Read an approved branch through an authenticated outbound API call."""
    import httpx
    from urllib.parse import quote
    if not FULL_NAME.fullmatch(repository) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", branch):
        raise GitHubError("invalid branch selection")
    with httpx.Client(timeout=20, follow_redirects=False, trust_env=False) as client:
        token = _token(client, {"repository": repository, "installation": installation}, write_statuses=False)
        response = client.get(f"{API}/repos/{repository}/commits/{quote(branch, safe='')}", headers=_headers(token))
        if response.status_code != 200:
            raise GitHubError("branch head unavailable")
        commit = response.json().get("sha", "")
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise GitHubError("invalid commit returned")
        return commit


def branch_refs(repository: str, installation: int) -> dict[str, str]:
    """List same-repository branch heads with Contents read; no PR permission needed."""
    import httpx
    if not FULL_NAME.fullmatch(repository):
        raise GitHubError("invalid repository")
    heads = {}
    with httpx.Client(timeout=20, follow_redirects=False, trust_env=False) as client:
        token = _token(client, {"repository": repository, "installation": installation}, write_statuses=False)
        for page in range(1, 6):
            response = client.get(f"{API}/repos/{repository}/branches", headers=_headers(token),
                                  params={"per_page": 100, "page": page})
            if response.status_code != 200:
                raise GitHubError("branch discovery unavailable")
            rows = response.json()
            if not isinstance(rows, list) or len(rows) > 100:
                raise GitHubError("invalid branch response")
            for row in rows:
                commit = row.get("commit", {}).get("sha", "") if isinstance(row, dict) else ""
                if not isinstance(commit, str) or not SHA.fullmatch(commit):
                    raise GitHubError("invalid branch commit")
                name = row.get("name")
                if not isinstance(name, str) or not 1 <= len(name) <= 250 or any(ord(c) < 32 or ord(c) == 127 for c in name) or name in heads:
                    raise GitHubError("invalid or duplicate branch name")
                heads[name] = commit
            if not response.links.get("next"):
                return dict(sorted(heads.items()))
    raise GitHubError("branch discovery exceeded configured safety limit")

def branch_heads(repository: str, installation: int) -> tuple[str, ...]:
    """Compatibility helper for callers that only need unique commits."""
    return tuple(sorted(set(branch_refs(repository, installation).values())))
