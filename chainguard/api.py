"""Single-tenant local control plane. Never expose without production hardening."""
from hashlib import sha256
from pathlib import Path
import hmac
import os
import re
import threading
import time

from fastapi import FastAPI, Header, HTTPException, Request, Depends, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from .archive import MAX_UPLOAD
from .store import Store, QueueFull, RepositoryUnavailable
from . import github, advisor

WEB = Path(__file__).parent / "web"
PROJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. /-]{0,79}")
JOB_ID = re.compile(r"[a-f0-9]{32}")
MAX_WEBHOOK = 1024 * 1024


async def limited_body(request: Request, limit: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > limit or int(content_length) < 0:
                raise HTTPException(413, "Request too large")
        except ValueError:
            raise HTTPException(400, "Invalid content length")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, "Request too large")
        body.extend(chunk)
    return bytes(body)


def create_app(store: Store | None = None, token: str | None = None) -> FastAPI:
    admin_token = token if token is not None else os.environ.get("CG_ADMIN_TOKEN", "")
    if len(admin_token) < 32:
        raise RuntimeError("CG_ADMIN_TOKEN must be at least 32 characters")
    if store is None:
        store = Store(Path(os.environ.get("CG_DATA_DIR", ".cg-data")) / "jobs.sqlite3")
    ai_lock = threading.Lock()
    ai_next_request = 0.0
    app = FastAPI(title="ChainGuard", version="0.7.0", docs_url=None,
                  redoc_url=None, openapi_url=None)
    hosts = os.environ.get("CG_ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)

    def authorized(authorization: str = Header(default="")):
        expected = "Bearer " + admin_token
        if not hmac.compare_digest(sha256(authorization.encode()).digest(), sha256(expected.encode()).digest()):
            raise HTTPException(401, "Invalid access token")

    @app.middleware("http")
    async def harden(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        return response

    def enqueue(project: str, environment: str, profile: str, data: bytes | None,
                event: dict | None = None, delivery: str | None = None):
        if not PROJECT.fullmatch(project):
            raise HTTPException(422, "Invalid project name")
        try:
            identifier = store.enqueue(project, environment, profile, data, event, delivery)
        except QueueFull:
            raise HTTPException(429, "Queue capacity reached")
        return {"id": identifier, "status": "queued"}

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/api/jobs", dependencies=[Depends(authorized)])
    def jobs():
        return {"jobs": store.list(), "version": "0.7.0", "ai_configured": advisor.configured(),
                "github_configured": bool(os.environ.get("CG_GITHUB_APP_ID") and os.environ.get("CG_GITHUB_REPOSITORIES"))}

    @app.get("/api/repositories", dependencies=[Depends(authorized)])
    def repositories():
        return {"repositories": store.repositories(github.allowlist())}

    @app.post("/api/repositories/scan", status_code=202, dependencies=[Depends(authorized)])
    def repository_scan(repository: str = Query(min_length=3, max_length=201),
                        commit: str = Query(pattern=r"^[a-f0-9]{40}$")):
        installation = github.allowlist().get(repository)
        if installation is None:
            raise HTTPException(403, "Repository not authorized")
        event = {"repository": repository, "installation": installation, "commit": commit}
        try:
            identifier = store.enqueue(repository, "production", "integrated", None, event, observed=True)
        except RepositoryUnavailable as exc:
            raise HTTPException(409, str(exc)) from exc
        except QueueFull as exc:
            raise HTTPException(429, "Queue capacity reached") from exc
        return {"id": identifier, "status": store.get(identifier)["status"]}

    @app.get("/api/jobs/{identifier}", dependencies=[Depends(authorized)])
    def job(identifier: str):
        result = store.get(identifier) if JOB_ID.fullmatch(identifier) else None
        if result is None:
            raise HTTPException(404, "Job not found")
        return result

    @app.get("/api/jobs/{identifier}/evidence", dependencies=[Depends(authorized)])
    def evidence(identifier: str):
        result = store.get(identifier) if JOB_ID.fullmatch(identifier) else None
        envelope = (result.get("result") or {}).get("signed_evidence") if result else None
        if envelope is None:
            raise HTTPException(404, "Signed assessment is unavailable")
        return JSONResponse(envelope, headers={"Content-Disposition": f'attachment; filename="assessment-{identifier}.json"'})

    def verified_remediation(identifier):
        record = store.get(identifier) if JOB_ID.fullmatch(identifier) else None
        if not record:
            raise HTTPException(404, "Assessment not found")
        try:
            return advisor.evidence_input(record, store.path.parent / "assessment-public.pem")
        except advisor.AdvisorError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/api/jobs/{identifier}/remediation", dependencies=[Depends(authorized)])
    def get_remediation(identifier: str):
        data, digest = verified_remediation(identifier)
        return {"available": advisor.configured(), "plan": store.get_remediation(identifier,digest),
                "finding_count": len(data["findings"]), "omitted_findings":data["omitted_findings"]}

    @app.post("/api/jobs/{identifier}/remediation", dependencies=[Depends(authorized)])
    def create_remediation(identifier: str, consent: bool = Query(default=False)):
        nonlocal ai_next_request
        if not consent:
            raise HTTPException(400,"Explicit permission to transmit redacted scanner metadata is required")
        data,digest = verified_remediation(identifier)
        existing = store.get_remediation(identifier,digest)
        if existing:
            return existing
        if not advisor.configured():
            raise HTTPException(503,"AI remediation is not configured")
        if not ai_lock.acquire(blocking=False):
            raise HTTPException(429,"Another AI request is running")
        try:
            existing = store.get_remediation(identifier,digest)
            if existing:
                return existing
            if time.monotonic() < ai_next_request:
                raise HTTPException(429,"AI request cooldown; retry shortly")
            ai_next_request=time.monotonic()+15
            output=advisor.generate(data)
            result={"assessment_sha256":digest,"advisory_only":True,
                "finding_count":len(data["findings"]),"omitted_findings":data["omitted_findings"],**output}
            store.save_remediation(identifier,digest,result)
            return result
        except advisor.AdvisorError as exc:
            raise HTTPException(502,str(exc)) from exc
        finally:
            ai_next_request=max(ai_next_request,time.monotonic()+15)
            ai_lock.release()

    @app.post("/api/scans", status_code=202, dependencies=[Depends(authorized)])
    async def submit(request: Request, project: str = Query(min_length=1, max_length=80),
                     environment: str = Query(pattern="^(development|production)$"),
                     profile: str = Query(pattern="^(baseline|integrated)$")):
        if request.headers.get("content-type", "").split(";")[0] not in {"application/zip", "application/octet-stream"}:
            raise HTTPException(415, "Upload a ZIP source archive")
        data = await limited_body(request, MAX_UPLOAD)
        if not data.startswith(b"PK"):
            raise HTTPException(422, "Invalid ZIP signature")
        return enqueue(project, environment, profile, data)

    @app.post("/api/webhooks/github", status_code=202)
    async def webhook(request: Request, x_hub_signature_256: str = Header(default=""),
                      x_github_delivery: str = Header(default=""), x_github_event: str = Header(default="")):
        secret = os.environ.get("CG_WEBHOOK_SECRET", "")
        if len(secret) < 32:
            raise HTTPException(503, "GitHub integration not configured")
        data = await limited_body(request, MAX_WEBHOOK)
        if not github.verify(data, x_hub_signature_256, secret):
            raise HTTPException(401, "Invalid webhook signature")
        if not github.DELIVERY.fullmatch(x_github_delivery):
            raise HTTPException(422, "Invalid delivery identifier")
        if x_github_event != "push":
            return {"status": "ignored"}
        try:
            event = github.parse_push(data, github.allowlist())
        except (github.GitHubError, ValueError):
            raise HTTPException(403, "Invalid or unauthorized push event")
        if event is None:
            return {"status": "ignored"}
        return enqueue(event["repository"], "production", "integrated", None, event, x_github_delivery)

    @app.get("/")
    def dashboard():
        return FileResponse(WEB / "index.html")

    app.mount("/assets", StaticFiles(directory=WEB), name="assets")
    return app
