"""Outbound polling avoids unauthenticated webhook relays."""
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from chainguard.store import Store
from chainguard.poller import discover


class PollerTests(TestCase):
    def test_exact_commit_deduplicated(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp)/"jobs.sqlite3")
            with patch("chainguard.poller.github.allowlist", return_value={"owner/repo": 12}), patch("chainguard.poller.github.branch_head", return_value="a"*40):
                discover(store, "main")
                discover(store, "main")
            rows = store.list()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["github"]["commit"], "a"*40)
            self.assertEqual(rows[0]["profile"], "integrated")

    def test_all_branch_heads_and_revision_change(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp)/"jobs.sqlite3")
            with patch("chainguard.poller.github.allowlist", return_value={"owner/repo": 12}), \
                 patch("chainguard.poller.github.branch_refs", return_value={"main":"a"*40,"feature":"b"*40,"alias":"a"*40}), \
                 patch("chainguard.poller.assessment_revision", return_value="revision-one"):
                discover(store, "main", True)
                discover(store, "main", True)
                self.assertEqual(len(store.list()), 2)
            with patch("chainguard.poller.github.allowlist", return_value={"owner/repo": 12}), \
                 patch("chainguard.poller.github.branch_refs", return_value={"main":"a"*40,"feature":"b"*40}), \
                 patch("chainguard.poller.assessment_revision", return_value="revision-two"):
                discover(store, "main", True)
                self.assertEqual(len(store.list()), 4)

    def test_branch_api_pagination_and_read_scope(self):
        import httpx
        from chainguard.github import branch_heads
        def response(request):
            self.assertEqual(request.url.path, "/repos/owner/repo/branches")
            page = request.url.params["page"]
            headers = {"Link": '<https://api.github.com/repos/owner/repo/branches?page=2>; rel="next"'} if page == "1" else {}
            return httpx.Response(200, headers=headers, json=[{"name":"branch-"+page,"commit": {"sha": ("a" if page == "1" else "b")*40}}])
        client = httpx.Client(transport=httpx.MockTransport(response))
        with patch("httpx.Client", return_value=client), patch("chainguard.github._token", return_value="mock") as token:
            self.assertEqual(branch_heads("owner/repo", 12), ("a"*40, "b"*40))
            token.assert_called_once_with(client, {"repository": "owner/repo", "installation": 12}, write_statuses=False)
