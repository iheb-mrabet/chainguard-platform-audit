#!/usr/bin/env python3
"""Supervise the local API, isolated worker and optional outbound GitHub poller."""
from pathlib import Path
import os
import secrets
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chainguard.evidence import generate

# The legacy scanner service never uses hosted Groq credentials.
os.environ.pop("GROQ_API_KEY", None)
ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
data = Path(os.environ.get("CG_DATA_DIR", ".cg-data")).resolve()
data.mkdir(mode=0o700, parents=True, exist_ok=True)
os.environ["CG_DATA_DIR"] = str(data)
if not os.environ.get("CG_ADMIN_TOKEN"):
    token_file = data / "admin-token"
    if not token_file.exists():
        fd = os.open(token_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_urlsafe(36))
    os.environ["CG_ADMIN_TOKEN"] = token_file.read_text().strip()
    print(f"Access token file: {token_file} (read locally; do not share)", flush=True)
else:
    print("Using CG_ADMIN_TOKEN from environment.", flush=True)
port = int(os.environ.get("CG_PORT", "8001"))
if not 1 <= port <= 65535:
    raise SystemExit("CG_PORT must be a valid TCP port")
print(f"Dashboard: http://127.0.0.1:{port}", flush=True)
private_key = data / "assessment-key.pem"
public_key = data / "assessment-public.pem"
if not private_key.exists() and not public_key.exists():
    generate(private_key, public_key)
if not private_key.is_file() or not public_key.is_file():
    raise SystemExit("Assessment key pair is incomplete")
os.environ["CG_EVIDENCE_PRIVATE_KEY_FILE"] = str(private_key)
print(f"Assessment verification public key: {public_key}", flush=True)
worker_env = dict(os.environ)
worker_env.pop("CG_ADMIN_TOKEN", None)
worker_env.pop("CG_WEBHOOK_SECRET", None)
worker_env.pop("CG_AI_API_KEY_FILE", None)
api_env = dict(os.environ)
api_env.pop("CG_EVIDENCE_PRIVATE_KEY_FILE", None)
api_env.pop("CG_GITHUB_PRIVATE_KEY_FILE", None)
poller_env = dict(worker_env)
poller_env.pop("CG_EVIDENCE_PRIVATE_KEY_FILE", None)
config_keys = ("CG_GITHUB_APP_ID", "CG_GITHUB_PRIVATE_KEY_FILE", "CG_GITHUB_REPOSITORIES")
configured = all(os.environ.get(key) for key in config_keys)
from chainguard.github import allowlist
if configured:
    configured = bool(allowlist())
commands = [("worker", [sys.executable, "-m", "chainguard.worker"], worker_env),
            ("API", [sys.executable, "-m", "uvicorn", "chainguard.api:create_app", "--factory",
                     "--host", "127.0.0.1", "--port", str(port), "--no-access-log"], api_env)]
if configured and os.environ.get("CG_GITHUB_POLL_ENABLED", "1") == "1":
    commands.append(("GitHub poller", [sys.executable, "-m", "chainguard.poller"], poller_env))


def stop(_signum, _frame):
    raise KeyboardInterrupt


signal.signal(signal.SIGTERM, stop)
children = []
exit_code = 0
try:
    for name, command, env in commands:
        children.append((name, subprocess.Popen(command, env=env, start_new_session=True)))
    while True:
        for name, child in children:
            if child.poll() is not None:
                print(f"{name} exited with code {child.returncode}; stopping workspace", flush=True)
                exit_code = child.returncode or 1
                break
        else:
            time.sleep(0.25)
            continue
        break
except KeyboardInterrupt:
    print("Stopping ChainGuard workspace", flush=True)
finally:
    for _, child in reversed(children):
        if child.poll() is None:
            child.terminate()
    for _, child in reversed(children):
        try:
            child.wait(timeout=15)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
raise SystemExit(exit_code)
