#!/usr/bin/env python3
"""Fail-closed CI verification of the exact source SHA and trusted GitHub App actor."""
import http.client
import json
import os
import re
import time

CONTEXT = "chainguard/source-assessment"
MAX_RESPONSE = 2 * 1024 * 1024


def decision(statuses: list, actor: str, actor_id: int) -> str:
    if not isinstance(statuses, list):
        return "DENY"
    for item in statuses:  # GitHub lists newest statuses first.
        if not isinstance(item, dict):
            return "DENY"
        if item.get("context") != CONTEXT:
            continue
        creator = item.get("creator") or {}
        if not isinstance(creator, dict) or creator.get("login") != actor or creator.get("id") != actor_id or creator.get("type") != "Bot":
            return "DENY"
        if item.get("state") == "success" and item.get("description") == "Source assessment only: ALLOW":
            return "ALLOW"
        return "WAIT" if item.get("state") == "pending" else "DENY"
    return "WAIT"


def fetch_statuses(repository: str, commit: str, token: str) -> list:
    # Direct TLS to GitHub API; no redirects, no secrets in URLs or command arguments.
    connection = http.client.HTTPSConnection("api.github.com", timeout=15)
    try:
        connection.request("GET", f"/repos/{repository}/commits/{commit}/statuses?per_page=100", headers={
            "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ChainGuard-CI"})
        response = connection.getresponse()
        if response.status >= 500 or response.status == 429:
            raise TimeoutError("temporarily unavailable")
        if response.status != 200:
            raise ValueError(f"GitHub status lookup rejected (HTTP {response.status})")
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError("GitHub status response too large")
        return json.loads(data)
    finally:
        connection.close()


def main() -> int:
    repository = os.environ.get("CG_REPOSITORY", "")
    head_repository = os.environ.get("CG_HEAD_REPOSITORY", "")
    commit = os.environ.get("CG_EXPECTED_SHA", "")
    actor = os.environ.get("CG_EXPECTED_ACTOR", "")
    actor_id = os.environ.get("CG_EXPECTED_ACTOR_ID", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
            or head_repository.lower() != repository.lower()
            or not re.fullmatch(r"[a-f0-9]{40}", commit)
            or not re.fullmatch(r"[A-Za-z0-9-]+\[bot\]", actor) or not actor_id.isdecimal() or not token):
        print("DENY: invalid configuration or unsupported fork PR")
        return 1
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            result = decision(fetch_statuses(repository, commit, token), actor, int(actor_id))
        except (OSError, http.client.HTTPException):
            result = "WAIT"
        except (ValueError, TypeError):
            print("DENY: unable to verify GitHub status")
            return 1
        if result == "ALLOW":
            print("ALLOW: trusted App approved the exact source commit", commit)
            return 0
        if result == "DENY":
            print("DENY: failed or untrusted source assessment", commit)
            return 1
        time.sleep(10)
    print("DENY: no verified source assessment before deadline", commit)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
