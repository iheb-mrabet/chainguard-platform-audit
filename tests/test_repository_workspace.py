"""Authenticated repository discovery, exact-head rescans and revocation tests."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from chainguard.api import create_app
from chainguard.poller import discover
from chainguard.store import Store

REPO = "owner/repo"
HEAD = "a"*40
OTHER = "b"*40
ALLOW = {REPO: 12}


class RepositoryWorkspaceTests(TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(Path(folder.name)/"jobs.sqlite3")
        self.client = TestClient(create_app(self.store, "a"*40))
        self.addCleanup(self.client.close)
        self.headers = {"Authorization": "Bearer "+"a"*40}
        self.config = patch("chainguard.github.allowlist", return_value=ALLOW)
        self.allowed = self.config.start()
        self.addCleanup(self.config.stop)

    def repositories(self):
        return self.client.get("/api/repositories", headers=self.headers).json()["repositories"]

    def scan(self, commit=HEAD, repository=REPO):
        return self.client.post("/api/repositories/scan", headers=self.headers,
                                params={"repository": repository, "commit": commit})

    def test_auth_required(self):
        self.assertEqual(self.client.get("/api/repositories").status_code, 401)
        self.assertEqual(self.client.post("/api/repositories/scan", params={"repository":REPO,"commit":HEAD}).status_code, 401)

    def test_unobserved_repository_and_unknown_commit_denied(self):
        self.assertEqual(self.scan().status_code, 409)
        self.store.record_discovery(REPO, 12, {"main": HEAD})
        self.assertEqual(self.scan(OTHER).status_code, 409)
        self.assertEqual(self.scan(repository="other/repo").status_code, 403)
        self.assertEqual(self.scan("main").status_code, 422)
        self.assertEqual(self.store.list(), [])

    def test_observed_exact_commit_queued_once_and_linked(self):
        self.store.record_discovery(REPO, 12, {"main": HEAD, "feature": HEAD})
        first = self.scan()
        second = self.scan()
        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.json()["id"], first.json()["id"])
        job = self.store.get(first.json()["id"])
        self.assertEqual(job["github"], {"repository": REPO, "installation": 12, "commit": HEAD})
        self.assertEqual((job["profile"], job["environment"]), ("integrated", "production"))
        repos = self.repositories()
        self.assertTrue(repos[0]["can_scan"])
        self.assertEqual(repos[0]["status"], "verified")
        self.assertEqual({b["assessment"]["id"] for b in repos[0]["branches"]}, {job["id"]})
        self.assertNotIn("installation", repos[0])

    def test_stale_poll_rejected(self):
        self.store.record_discovery(REPO, 12, {"main": HEAD})
        then = (datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat()
        with self.store.connect() as conn:
            conn.execute("UPDATE repository_discovery SET observed_at=?", (then,))
        self.assertFalse(self.repositories()[0]["can_scan"])
        self.assertEqual(self.repositories()[0]["status"], "stale")
        self.assertEqual(self.scan().status_code, 409)

    def test_failed_poll_retains_display_but_disables_rescan(self):
        self.store.record_discovery(REPO, 12, {"main":HEAD})
        self.store.record_discovery(REPO, 12, None)
        repo = self.repositories()[0]
        self.assertEqual(repo["status"], "unavailable")
        self.assertEqual(repo["branches"][0]["commit"], HEAD)
        self.assertFalse(repo["can_scan"])
        self.assertEqual(self.scan().status_code, 409)

    def test_revocation_and_installation_change(self):
        self.store.record_discovery(REPO, 12, {"main":HEAD})
        self.allowed.return_value = {}
        self.assertEqual(self.repositories(), [])
        self.assertEqual(self.scan().status_code, 403)
        self.allowed.return_value = {REPO: 13}
        self.assertEqual(self.repositories()[0]["branches"], [])
        self.assertEqual(self.scan().status_code, 409)

    def test_changed_branch_invalidates_previous_head(self):
        self.store.record_discovery(REPO, 12, {"main":HEAD})
        self.store.record_discovery(REPO, 12, {"main":OTHER})
        self.assertEqual(self.scan().status_code, 409)
        self.assertEqual(self.scan(OTHER).status_code, 202)

    def test_recent_completed_reused_then_explicit_rescan(self):
        self.store.record_discovery(REPO, 12, {"main":HEAD})
        first = self.scan().json()["id"]
        self.store.claim()
        self.store.finish(first, {"outcome":"DENY"})
        self.assertEqual(self.scan().json()["id"], first)
        then = (datetime.now(timezone.utc)-timedelta(minutes=2)).isoformat()
        with self.store.connect() as conn:
            conn.execute("UPDATE jobs SET created_at=? WHERE id=?", (then,first))
        second = self.scan().json()["id"]
        self.assertNotEqual(second, first)
        self.assertEqual(len(self.store.list()), 2)

    def test_real_discovery_path_enqueues_and_records_names(self):
        with patch("chainguard.github.branch_refs", return_value={"main":HEAD,"feature":OTHER,"alias":HEAD}):
            self.assertEqual(discover(self.store,"main",True), 2)
        repo = self.repositories()[0]
        self.assertEqual(len(repo["branches"]),3)
        self.assertEqual(len(self.store.list()),2)
        self.assertTrue(all(b["assessment"]["status"]=="queued" for b in repo["branches"]))
        with patch("chainguard.github.branch_refs", side_effect=ValueError("API unavailable")):
            discover(self.store,"main",True)
        self.assertEqual(self.repositories()[0]["status"],"unavailable")
        self.assertEqual(self.scan().status_code,409)
