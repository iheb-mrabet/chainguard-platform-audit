#!/usr/bin/env python3
"""Fast-forward an approved private HTTPS checkout using a short-lived read-only App token."""
from pathlib import Path
import os
import re
import subprocess
import sys

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from chainguard import github


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def main() -> None:
    if git("status", "--porcelain"):
        raise SystemExit("Refusing to update: commit or stash local changes first")
    if git("branch", "--show-current") != "main":
        raise SystemExit("Refusing to update: checkout main first")
    remote = git("remote", "get-url", "origin")
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\.git", remote)
    if not match:
        raise SystemExit("Refusing unsupported origin URL")
    repo = match.group(1).lower()
    installation = github.allowlist().get(repo)
    if not installation:
        raise SystemExit("Origin is not in the approved GitHub App allowlist")
    with httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client:
        token = github._token(client, {"repository": repo, "installation": installation}, write_statuses=False)
        env = dict(os.environ, CG_UPDATE_TOKEN=token, GIT_TERMINAL_PROMPT="0")
        helper = r'''!f() { if [ "$1" = get ]; then printf 'username=x-access-token\npassword=%s\n\n' "$CG_UPDATE_TOKEN"; fi; }; f'''
        try:
            subprocess.run(["git", "-c", "credential.helper=", "-c", f"credential.helper={helper}",
                            "-c", "http.followRedirects=false", "pull", "--ff-only", "origin", "main"],
                           cwd=ROOT, env=env, check=True)
        finally:
            # Revoke the temporary credential without logging its value or API response.
            try:
                client.delete(f"{github.API}/installation/token", headers=github._headers(token))
            except httpx.HTTPError:
                pass
    subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")], check=True)
    print("Update completed:", git("rev-parse", "--short", "HEAD"), flush=True)


if __name__ == "__main__":
    main()
