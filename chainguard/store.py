"""Single-node durable job queue; transactions prevent double claims."""
from __future__ import annotations
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import sqlite3
import uuid

MAX_JOBS = 500
MAX_PENDING = 20
DISCOVERY_MAX_AGE = 180
RESCAN_COOLDOWN = 60


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class QueueFull(ValueError):
    pass


class RepositoryUnavailable(ValueError):
    pass


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connect() as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (
              id TEXT PRIMARY KEY, project TEXT NOT NULL, environment TEXT NOT NULL,
              profile TEXT NOT NULL, kind TEXT NOT NULL, source_sha TEXT,
              source BLOB, github TEXT, status TEXT NOT NULL,
              created_at TEXT NOT NULL, started_at TEXT, completed_at TEXT,
              result TEXT, delivery TEXT UNIQUE
            );
            CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status, created_at);
            CREATE TABLE IF NOT EXISTS remediation_plans (
              job_id TEXT PRIMARY KEY, evidence_sha256 TEXT NOT NULL, created_at TEXT NOT NULL,
              body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS repository_discovery (
              repository TEXT NOT NULL, installation INTEGER NOT NULL,
              checked_at TEXT NOT NULL, observed_at TEXT, heads TEXT NOT NULL,
              status TEXT NOT NULL, PRIMARY KEY(repository, installation)
            );
            """)
        path.chmod(0o600)

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA secure_delete=ON")
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def enqueue(self, project: str, environment: str, profile: str, source: bytes | None,
                github: dict | None = None, delivery: str | None = None, *, observed: bool = False) -> str:
        identifier = uuid.uuid4().hex
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if observed:
                if not github or environment != "production" or profile != "integrated" or source is not None:
                    raise RepositoryUnavailable("Invalid repository assessment")
                snapshot = conn.execute("SELECT * FROM repository_discovery WHERE repository=? AND installation=?",
                    (github["repository"], github["installation"])).fetchone()
                if not self.discovery_fresh(snapshot) or github["commit"] not in json.loads(snapshot["heads"]).values():
                    raise RepositoryUnavailable("Commit is not a recently verified branch head")
                existing = conn.execute("""SELECT id,status,created_at FROM jobs
                  WHERE json_extract(github,'$.repository')=? AND json_extract(github,'$.installation')=?
                  AND json_extract(github,'$.commit')=? ORDER BY rowid DESC LIMIT 1""",
                    (github["repository"], github["installation"], github["commit"])).fetchone()
                if existing and (existing["status"] in ("queued", "running") or
                    (datetime.now(timezone.utc)-datetime.fromisoformat(existing["created_at"])).total_seconds() < RESCAN_COOLDOWN):
                    return existing["id"]
            if delivery:
                existing = conn.execute("SELECT id FROM jobs WHERE delivery=?", (delivery,)).fetchone()
                if existing:
                    return existing["id"]
            count, pending = conn.execute("""
                SELECT count(*), coalesce(sum(status IN ('queued','running')),0) FROM jobs
            """).fetchone()
            if count >= MAX_JOBS or pending >= MAX_PENDING:
                raise QueueFull("job capacity reached")
            conn.execute("""
              INSERT INTO jobs(id, project, environment, profile, kind, source_sha, source, github,
                status, created_at, delivery) VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (identifier, project, environment, profile, "github" if github else "upload",
                  hashlib.sha256(source).hexdigest() if source is not None else None, source,
                  json.dumps(github) if github else None, "queued", now(), delivery))
        return identifier

    def record_discovery(self, repository: str, installation: int, heads: dict[str, str] | None):
        """Only the GitHub poller records observations, never a browser request."""
        checked = now()
        with self.connect() as conn:
            if heads is not None:
                conn.execute("""INSERT INTO repository_discovery VALUES(?,?,?,?,?,?)
                  ON CONFLICT(repository,installation) DO UPDATE SET checked_at=excluded.checked_at,
                    observed_at=excluded.observed_at,heads=excluded.heads,status=excluded.status""",
                    (repository, installation, checked, checked, json.dumps(heads), "verified"))
            else:
                conn.execute("""INSERT INTO repository_discovery VALUES(?,?,?,?,?,?)
                  ON CONFLICT(repository,installation) DO UPDATE SET checked_at=excluded.checked_at,status=excluded.status""",
                    (repository, installation, checked, None, "{}", "unavailable"))

    @staticmethod
    def discovery_fresh(row) -> bool:
        if not row or row["status"] != "verified" or not row["observed_at"]:
            return False
        age = (datetime.now(timezone.utc)-datetime.fromisoformat(row["observed_at"])).total_seconds()
        return 0 <= age <= DISCOVERY_MAX_AGE

    def repositories(self, allowed: dict[str, int]) -> list[dict]:
        """Display only currently allowlisted observations and latest assessment per commit."""
        result = []
        with self.connect() as conn:
            for repository, installation in sorted(allowed.items()):
                row = conn.execute("SELECT * FROM repository_discovery WHERE repository=? AND installation=?",
                                   (repository, installation)).fetchone()
                jobs = conn.execute("""SELECT id,status,created_at,result,github FROM jobs
                    WHERE json_extract(github,'$.repository')=? AND json_extract(github,'$.installation')=?
                    ORDER BY rowid DESC""", (repository, installation)).fetchall()
                latest = {}
                for job in jobs:
                    item = self.public(job, summary=True)
                    commit = item.pop("github")["commit"]
                    latest.setdefault(commit, item)
                heads = json.loads(row["heads"]) if row else {}
                fresh = self.discovery_fresh(row)
                result.append({"repository": repository, "status": ("verified" if fresh else
                    "stale" if row and row["status"] == "verified" else row["status"] if row else "awaiting discovery"),
                    "checked_at": row["checked_at"] if row else None, "observed_at": row["observed_at"] if row else None,
                    "branches": [{"name": name, "commit": commit, "assessment": latest.get(commit)}
                                 for name, commit in sorted(heads.items())], "can_scan": fresh})
        return result

    def get_remediation(self, job_id: str, evidence_sha: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT body FROM remediation_plans WHERE job_id=? AND evidence_sha256=?",
                               (job_id,evidence_sha)).fetchone()
            return json.loads(row["body"]) if row else None

    def save_remediation(self, job_id: str, evidence_sha: str, body: dict) -> None:
        # Keep advisory content outside the signed assessment and security verdict.
        with self.connect() as conn:
            conn.execute("""INSERT INTO remediation_plans VALUES (?,?,?,?)
              ON CONFLICT(job_id) DO UPDATE SET evidence_sha256=excluded.evidence_sha256,
                created_at=excluded.created_at,body=excluded.body""",
                         (job_id,evidence_sha,now(),json.dumps(body)))

    def claim(self) -> dict | None:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY created_at,id LIMIT 1").fetchone()
            if row is None:
                return None
            conn.execute("UPDATE jobs SET status='running', started_at=? WHERE id=?", (now(), row["id"]))
            data = dict(row)
            data["github"] = json.loads(data["github"]) if data["github"] else None
            return data

    def finish(self, job: str, result: dict, source_sha: str | None = None):
        with self.connect() as conn:
            conn.execute("""
               UPDATE jobs SET status='completed', completed_at=?, result=?, source=NULL,
               source_sha=coalesce(?,source_sha) WHERE id=? AND status='running'
            """, (now(), json.dumps(result), source_sha, job))

    def recover(self):
        """One worker lease owner may call this on startup; never silently pass interrupted jobs."""
        with self.connect() as conn:
            conn.execute("""UPDATE jobs SET status='completed', completed_at=?, source=NULL,
                             result=? WHERE status='running'""",
                         (now(), json.dumps({"outcome": "DENY", "reasons": ["worker interrupted"],
                                             "findings": [], "coverage": {}, "scans": []})))

    @staticmethod
    def public(row, summary=False):
        data = dict(row)
        if data.get("github"):
            data["github"] = json.loads(data["github"])
        if data.get("result"):
            data["result"] = json.loads(data["result"])
            if summary:
                result = data["result"]
                data["result"] = {"outcome": result.get("outcome"),
                                  "finding_count": result.get("finding_count", len(result.get("findings", [])))}
        return data

    def get(self, identifier: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("""SELECT id,project,environment,profile,kind,source_sha,github,status,
                created_at,started_at,completed_at,result FROM jobs WHERE id=?""", (identifier,)).fetchone()
            return self.public(row) if row else None

    def list(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute("""SELECT id,project,environment,profile,kind,source_sha,github,status,
                created_at,started_at,completed_at,result FROM jobs ORDER BY created_at DESC,id DESC LIMIT 100""").fetchall()
            return [self.public(row, summary=True) for row in rows]

    def undelivered_statuses(self, limit: int = 5) -> list[dict]:
        """Only retry the newest assessment for each repository/installation/commit."""
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT id,github,result FROM jobs AS current
                WHERE current.status='completed' AND current.github IS NOT NULL
                  AND coalesce(json_extract(current.result,'$.github_status'),'') NOT LIKE 'reported %'
                  AND NOT EXISTS (SELECT 1 FROM jobs AS newer
                    WHERE newer.rowid > current.rowid AND newer.github IS NOT NULL
                      AND json_extract(newer.github,'$.repository')=json_extract(current.github,'$.repository')
                      AND json_extract(newer.github,'$.installation')=json_extract(current.github,'$.installation')
                      AND json_extract(newer.github,'$.commit')=json_extract(current.github,'$.commit'))
                ORDER BY current.rowid DESC LIMIT ?
            """, (limit,)).fetchall()
            return [self.public(row) for row in rows]

    def record_status_delivery(self, identifier: str, message: str):
        with self.connect() as conn:
            conn.execute("UPDATE jobs SET result=json_set(result,'$.github_status',?) WHERE id=? AND status='completed'",
                         (message, identifier))
