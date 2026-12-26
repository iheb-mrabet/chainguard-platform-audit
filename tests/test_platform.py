from io import BytesIO
from pathlib import Path
from unittest.mock import patch
import hashlib
import hmac
import json
import os
import stat
import tempfile
import unittest
import zipfile

from fastapi.testclient import TestClient

from chainguard.api import create_app
from tests.fixtures import make_scan_fixture
from chainguard.archive import extract_zip, ArchiveError
from chainguard.external import command, _run, MAX_DIAGNOSTIC_BYTES
from chainguard.store import Store
from chainguard.worker import process_one, scan_source
from chainguard.github import verify, parse_push, GitHubError


def pack(entries):
    data = BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return data.getvalue()


class ArchiveTests(unittest.TestCase):
    def extract(self, blob):
        with tempfile.TemporaryDirectory() as temp:
            return extract_zip(blob, Path(temp))

    def test_traversal(self):
        for name in ("../escape.py", "/root.py", "a/../b.py", "a\\b.py", "C:/bad"):
            with self.subTest(name=name), self.assertRaises(ArchiveError):
                self.extract(pack([(name, "source")]))

    def test_symlink(self):
        entry = zipfile.ZipInfo("link")
        entry.create_system = 3
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(ArchiveError):
            self.extract(pack([(entry, "/etc/passwd")]))

    def test_conflicting_entries(self):
        with self.assertRaises(ArchiveError):
            self.extract(pack([("app.py", "x"), ("APP.py", "y")]))

    def test_expanded_file_limit(self):
        with patch("chainguard.archive.MAX_FILE", 4):
            with self.assertRaises(ArchiveError):
                self.extract(pack([("a.py", "abcde")]))

    def test_invalid_archive(self):
        with self.assertRaises(ArchiveError):
            self.extract(b"PK nonsense")

    def test_empty_after_ignored(self):
        with self.assertRaises(ArchiveError):
            self.extract(pack([(".git/config", "ignored")]))


class ScanTests(unittest.TestCase):
    def test_clean_source(self):
        data = scan_source(make_scan_fixture(False), "production", "baseline")
        self.assertEqual(data["outcome"], "ALLOW")
        self.assertFalse(data["release_authorized"])
        self.assertEqual(data["coverage"]["code_files"], 1)
        self.assertFalse(data["coverage"]["dependency_vulnerability_database"])

    def test_risky_source(self):
        blob = make_scan_fixture(True)
        with zipfile.ZipFile(BytesIO(blob)) as archive:
            fixture_value = archive.read("settings.py").decode().split("=", 1)[1].strip().strip("'\"")
        data = scan_source(blob, "production", "baseline")
        self.assertEqual(data["outcome"], "DENY")
        self.assertTrue(any(f["rule"] == "unsafe-call" for f in data["findings"]))
        self.assertTrue(any(f["category"] == "secret" for f in data["findings"]))
        self.assertNotIn(fixture_value, json.dumps(data))

    def test_high_environment(self):
        blob = pack([("app.py", "x = eval('1+1')")])
        self.assertEqual(scan_source(blob, "production", "baseline")["outcome"], "DENY")
        self.assertEqual(scan_source(blob, "development", "baseline")["outcome"], "ALLOW")

    def test_polyglot(self):
        blob = pack([("app.js","eval(foo)"),("a.cpp","strcpy(dest, src);"),
                     ("CMakeLists.txt","project(demo)"),("package.json","{}")])
        result = scan_source(blob, "production", "baseline")
        self.assertEqual(set(result["technologies"]), {"cpp","javascript"})
        self.assertEqual(result["finding_count"], 2)

    def test_no_supported_code(self):
        self.assertEqual(scan_source(pack([("README.md", "doc")]), "production", "baseline")["outcome"], "DENY")

    def test_invalid_syntax_fails_closed(self):
        self.assertEqual(scan_source(pack([("app.py", "def (")]), "development", "baseline")["outcome"], "DENY")

    def test_integrated_unconfigured_fails_closed(self):
        with patch("chainguard.external.shutil.which", return_value=None):
            result = scan_source(make_scan_fixture(False), "production", "integrated")
        self.assertEqual(result["outcome"], "DENY")
        self.assertTrue(any(s["status"]=="error" for s in result["scans"]))

    def test_integrated_scan_snapshot_permissions_under_private_umask(self):
        from chainguard.model import ScanEvidence, ScanStatus
        blob = pack([("owner-commit/src/app.py", "x = 1\n"),
                     ("owner-commit/requirements.txt", "typing-extensions==4.16.0\n")])
        def scanner(root):
            self.assertEqual(root.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(root.stat().st_mode & 0o777, 0o755)
            for path in root.rglob("*"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o755 if path.is_dir() else 0o644)
            return tuple(ScanEvidence(name, ScanStatus.COMPLETE) for name in ("gitleaks", "semgrep", "trivy"))
        previous = os.umask(0o077)
        try:
            with patch("chainguard.worker.run_all", side_effect=scanner):
                result = scan_source(blob, "production", "integrated")
            self.assertEqual(result["outcome"], "ALLOW")
        finally:
            os.umask(previous)

    def test_code_not_executed(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp)/"executed"
            blob = pack([("app.py",f"open({str(marker)!r},'w').write('x')")])
            scan_source(blob,"production","baseline")
            self.assertFalse(marker.exists())


class ExternalTests(unittest.TestCase):
    def test_pinned_offline_container(self):
        cmd = command("semgrep","registry.example/scanner@sha256:"+"a"*64,Path("/tmp/src"),"scan-a")
        for value in ["--pull=never","--network=none","--read-only","--cap-drop=ALL","--user=65534:65534"]:
            self.assertIn(value,cmd)
        self.assertNotIn("/var/run/docker.sock"," ".join(cmd))
        self.assertIn("/src",cmd)

    def test_mutable_image_rejected(self):
        with self.assertRaises(ValueError):
            command("semgrep","scanner:latest",Path("/tmp/src"),"scan-a")

    def test_scanner_stderr_is_bounded_and_drained_without_deadlock(self):
        import sys
        code,data,diagnostics=_run([sys.executable,"-c",
            "import sys;sys.stderr.write('x'*100000);print('report')"],5)
        self.assertEqual((code,data),(0,b"report\n"))
        self.assertEqual(len(diagnostics),MAX_DIAGNOSTIC_BYTES)

    def test_real_empty_trivy_shape_is_a_dependency_gap_and_not_a_crash(self):
        from chainguard.model import ScanStatus
        blob=pack([("snapshot/pyproject.toml",'[project]\ndependencies=["example>=1"]\n'),
                   ("snapshot/app.py","value=1\n")])
        report={"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"ReportID":"example",
                "ArtifactName":"/src","ArtifactType":"filesystem"}
        with tempfile.TemporaryDirectory() as d:
            cache=Path(d)/"cache";(cache/"db").mkdir(parents=True)
            (cache/"db"/"trivy.db").touch()
            env={f"CG_{s}_IMAGE":"example/scanner@sha256:"+"a"*64 for s in ("TRIVY","SEMGREP","GITLEAKS")}
            env["CG_TRIVY_CACHE"]=str(cache)
            replies=[(0,b"[]",b""),(0,b'{"results":[],"errors":[]}',b""),
                     (0,json.dumps(report).encode(),b"Number of language-specific files num=0")]
            with patch.dict(os.environ,env),patch("chainguard.external.shutil.which",return_value="/bin/docker"), \
                    patch("chainguard.external._run",side_effect=replies),patch("chainguard.external.subprocess.run"):
                result=scan_source(blob,"production","integrated")
        stage=next(s for s in result["scans"] if s["scanner"]=="trivy")
        self.assertEqual(stage["status"],ScanStatus.INCOMPLETE)
        self.assertEqual(stage["diagnostic"],"dependency_inventory_missing")
        self.assertEqual(stage["manifest_families"],["python"])
        self.assertEqual(stage["packages"],0)
        self.assertEqual(result["outcome"],"DENY")
        self.assertIn("scanner incomplete: trivy",result["reasons"])
        self.assertFalse(result["coverage"]["dependency_vulnerability_database"])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name)/"jobs.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_claim_and_finish(self):
        identifier=self.store.enqueue("project","production","baseline",make_scan_fixture(False))
        self.assertTrue(process_one(self.store))
        self.assertFalse(process_one(self.store))
        job=self.store.get(identifier)
        self.assertEqual(job["status"],"completed")
        self.assertEqual(job["result"]["outcome"],"ALLOW")
        with self.store.connect() as conn:
            self.assertIsNone(conn.execute("SELECT source FROM jobs WHERE id=?",(identifier,)).fetchone()[0])

    def test_restart_blocks_interrupted_job(self):
        identifier=self.store.enqueue("project","production","baseline",make_scan_fixture(False))
        self.store.claim()
        self.store.recover()
        self.assertEqual(self.store.get(identifier)["result"]["outcome"],"DENY")

    def test_duplicate_delivery(self):
        event={"repository":"a/b","installation":1,"commit":"a"*40}
        first=self.store.enqueue("a/b","production","integrated",None,event,"delivery-one")
        second=self.store.enqueue("a/b","production","integrated",None,event,"delivery-one")
        self.assertEqual(first,second)

    def test_github_integration_hygiene(self):
        event={"repository":"a/b","installation":1,"commit":"a"*40}
        identifier=self.store.enqueue("a/b","production","integrated",None,event,"event-2")
        with patch("chainguard.worker.github.report_status") as status, patch("chainguard.worker.github.fetch_archive",return_value=make_scan_fixture(False)), patch("chainguard.external.shutil.which",return_value=None):
            self.assertTrue(process_one(self.store))
        self.assertEqual([call.args[1] for call in status.call_args_list], ["pending","failure"])
        self.assertEqual(self.store.get(identifier)["result"]["outcome"],"DENY")

    def test_failed_delivery_retried_and_not_repeated(self):
        from chainguard.worker import retry_deliveries
        event = {"repository": "a/b", "installation": 1, "commit": "a"*40}
        identifier = self.store.enqueue("a/b", "production", "integrated", None, event, "try")
        self.store.claim()
        self.store.finish(identifier, {"outcome": "DENY", "github_status": "delivery failed"})
        with patch("chainguard.worker.github.report_status") as report:
            self.assertEqual(retry_deliveries(self.store), 1)
            self.assertEqual(retry_deliveries(self.store), 0)
        report.assert_called_once_with(event, "failure", "Source assessment only: DENY")

    def test_stale_delivery_cannot_overwrite_newer_assessment(self):
        event = {"repository": "a/b", "installation": 1, "commit": "a"*40}
        old = self.store.enqueue("a/b", "production", "integrated", None, event, "old")
        self.store.claim()
        self.store.finish(old, {"outcome": "DENY", "github_status": "delivery failed"})
        self.store.enqueue("a/b", "production", "integrated", None, event, "new")
        self.assertEqual(self.store.undelivered_statuses(), [])

    def test_unsigned_allow_cannot_publish_success(self):
        from chainguard.worker import deliver
        event = {"repository": "a/b", "installation": 1, "commit": "a"*40}
        with patch("chainguard.worker.github.report_status") as report:
            self.assertIn("failure", deliver(event, {"outcome": "ALLOW"}))
        report.assert_called_once_with(event, "failure", "Source assessment only: DENY")


class APITests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=Store(Path(self.temp.name)/"jobs.sqlite3")
        self.client=TestClient(create_app(self.store, "a"*40))
        self.headers={"Authorization":"Bearer "+"a"*40}

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def test_auth(self):
        self.assertEqual(self.client.get("/api/jobs").status_code,401)
        self.assertEqual(self.client.get("/api/jobs",headers=self.headers).status_code,200)

    def test_dashboard_hardening(self):
        response=self.client.get("/")
        self.assertEqual(response.status_code,200)
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"],"no-store")

    def test_full_api_flow(self):
        response=self.client.post("/api/scans?project=test&environment=production&profile=baseline",headers={**self.headers,"Content-Type":"application/zip"},content=make_scan_fixture(True))
        self.assertEqual(response.status_code,202)
        identifier=response.json()["id"]
        self.assertTrue(process_one(self.store))
        result=self.client.get("/api/jobs/"+identifier,headers=self.headers).json()
        self.assertEqual(result["result"]["outcome"],"DENY")

    def test_upload_rejects_non_zip(self):
        response=self.client.post("/api/scans?project=test&environment=production&profile=baseline",headers={**self.headers,"Content-Type":"application/zip"},content=b"not zip")
        self.assertEqual(response.status_code,422)

    def test_webhook_auth_and_replay(self):
        secret="s"*40
        event={"repository":{"full_name":"a/b"},"installation":{"id":7},"after":"a"*40,"ref":"refs/heads/main"}
        body=json.dumps(event).encode()
        headers={"X-Hub-Signature-256":"sha256="+hmac.new(secret.encode(),body,hashlib.sha256).hexdigest(),
                 "X-GitHub-Delivery":"example-123","X-GitHub-Event":"push"}
        with patch.dict(os.environ,{"CG_WEBHOOK_SECRET":secret,"CG_GITHUB_REPOSITORIES":'{"a/b":7}'}):
            self.assertEqual(self.client.post("/api/webhooks/github",content=body).status_code,401)
            first=self.client.post("/api/webhooks/github",content=body,headers=headers)
            second=self.client.post("/api/webhooks/github",content=body,headers=headers)
        self.assertEqual(first.status_code,202)
        self.assertEqual(first.json()["id"],second.json()["id"])


class GitHubTests(unittest.TestCase):
    def test_installation_token_uses_rs256_and_scoped_permissions(self):
        import jwt
        import httpx
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from chainguard.github import _token
        with tempfile.TemporaryDirectory() as tmp:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path = Path(tmp) / "key.pem"
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            def token_request(request):
                self.assertEqual(request.url.path, "/app/installations/12/access_tokens")
                claims = jwt.decode(request.headers["Authorization"].split(" ", 1)[1],
                                    key.public_key(), algorithms=["RS256"])
                self.assertEqual(claims["iss"], "123")
                self.assertLessEqual(claims["exp"] - claims["iat"], 600)
                self.assertEqual(json.loads(request.content), {"repositories": ["repo"],
                    "permissions": {"contents": "read", "statuses": "write"}})
                return httpx.Response(201, json={"token": "temporary-test-value"})
            with patch.dict(os.environ, {"CG_GITHUB_APP_ID": "123", "CG_GITHUB_PRIVATE_KEY_FILE": str(path),
                                         "CG_GITHUB_REPOSITORIES": '{"owner/repo":12}'}):
                with httpx.Client(transport=httpx.MockTransport(token_request)) as client:
                    self.assertEqual(_token(client, {"repository": "owner/repo", "installation": 12}),
                                     "temporary-test-value")

    def test_hmac(self):
        body=b"payload"
        signature="sha256="+hmac.new(b"secret", body,hashlib.sha256).hexdigest()
        self.assertTrue(verify(body,signature,"secret"))
        self.assertFalse(verify(body+b"!",signature,"secret"))

    def test_allowlist_mismatch(self):
        with self.assertRaises(GitHubError):
            parse_push(json.dumps({"repository":{"full_name":"a/b"},"installation":{"id":1},"after":"a"*40,"ref":"refs/heads/main"}).encode(), {"a/b":2})



class EvidenceTests(unittest.TestCase):
    def test_signature_and_tamper(self):
        from chainguard.evidence import generate, sign, verify
        with tempfile.TemporaryDirectory() as temp:
            private,public=Path(temp)/"private.pem",Path(temp)/"public.pem"
            generate(private,public)
            envelope=sign({"outcome":"DENY","source_sha256":"a"*64,"release_authorized":False},private)
            self.assertTrue(verify(envelope,public))
            envelope["payload"]["outcome"]="ALLOW"
            self.assertFalse(verify(envelope,public))

    def test_signed_job_export(self):
        from chainguard.evidence import generate, verify
        with tempfile.TemporaryDirectory() as temp:
            private,public=Path(temp)/"private.pem",Path(temp)/"public.pem"
            generate(private,public)
            store=Store(Path(temp)/"jobs.sqlite3")
            job=store.enqueue("sample","production","baseline",make_scan_fixture(False))
            with patch.dict(os.environ,{"CG_EVIDENCE_PRIVATE_KEY_FILE":str(private)}):
                process_one(store)
            with TestClient(create_app(store,"t"*40)) as client:
                response=client.get("/api/jobs/"+job+"/evidence",headers={"Authorization":"Bearer "+"t"*40})
                self.assertEqual(response.status_code,200)
                self.assertTrue(verify(response.json(),public))

if __name__=="__main__":
    unittest.main()
