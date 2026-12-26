"""Image-gate contract tests. No Docker daemon or network required."""
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import tarfile
import unittest

from scripts.image_gate import (
    ARTIFACT_FILES, SCANNER, SCANNER_SHA256, GateError, assess, json_bytes, verify_candidate,
)

REPOSITORY = "owner/project"
COMMIT = "a" * 40
RUN = "1234"
NOW = datetime(2026, 12, 24, 12, tzinfo=timezone.utc)


def write_json(directory, name, obj):
    (directory / name).write_bytes(json_bytes(obj))


def fixture(directory, *, user="10001:10001", severity=None, variant="legacy", cloud_inventory=True):
    """Minimal synthetic archive contract, not a runnable image or real Trivy evidence."""
    diff_ids = ["sha256:" + "e" * 64]
    config = json_bytes({
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "os": "linux", "architecture": "amd64",
        "config": {"User": user, "Labels": {
            "org.opencontainers.image.revision": COMMIT,
            "org.opencontainers.image.source": "https://github.com/" + REPOSITORY,
            "org.chainguard.variant": variant}},
    })
    image_id = "sha256:" + hashlib.sha256(config).hexdigest()
    files = {"config.json": config, "layer.tar": b"synthetic-layer",
             "manifest.json": json_bytes([{"Config": "config.json",
                                            "RepoTags": ["chainguard:" + COMMIT],
                                            "Layers": ["layer.tar"]}])}
    with tarfile.open(directory / "image.tar", "w") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    write_json(directory, "build.json", {
        "repository": REPOSITORY, "commit": COMMIT, "run_id": RUN, "variant": variant, "daemon_image_id": "sha256:" + "c"*64,
        "rootfs_diff_ids": diff_ids,
        "base_image": "python@sha256:" + "b" * 64, "scanner": SCANNER,
        "scanner_sha256": SCANNER_SHA256, "database_sha256": "f" * 64,
    })
    packages = [{"Name": p, "Version": "1.0"} for p in ("fastapi", "uvicorn", "PyJWT", "cryptography")]
    if variant=="cloud" and cloud_inventory:
        packages.extend({"Name":p,"Version":"1.0"} for p in ("psycopg","psycopg-binary"))
    findings = [{"VulnerabilityID": "TEST-001", "Severity": severity}] if severity else []
    write_json(directory, "trivy.json", {
        "SchemaVersion": 2, "ArtifactType": "container_image",
        "Metadata": {"ImageID": image_id, "OS": {"Family": "debian", "Name": "13"}},
        "Results": [
            {"Class": "os-pkgs", "Packages": [{"Name": "libc", "Version": "1.0"}]},
            {"Class": "lang-pkgs", "Packages": packages, "Vulnerabilities": findings},
        ],
    })
    write_json(directory, "sbom.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"name": p["Name"], "version": p["Version"]} for p in packages]})
    write_json(directory, "db-metadata.json", {"Version": 2, "UpdatedAt": NOW.isoformat()})


class ImageGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        fixture(self.directory)
        self.addCleanup(self.temp.cleanup)

    def evaluate(self):
        return assess(self.directory, REPOSITORY, COMMIT, RUN, NOW)

    def edit(self, name, fn):
        path = self.directory / name
        value = json.loads(path.read_bytes())
        fn(value)
        write_json(self.directory, name, value)

    def test_cloud_variant_requires_cloud_inventory_and_identity(self):
        fixture(self.directory,variant="cloud")
        result=assess(self.directory,REPOSITORY,COMMIT,RUN,NOW,variant="cloud")
        self.assertEqual(result["outcome"],"ALLOW")
        self.assertEqual(result["variant"],"cloud")
        self.assertEqual(self.evaluate()["outcome"],"DENY")
        fixture(self.directory,variant="cloud",cloud_inventory=False)
        self.assertEqual(assess(self.directory,REPOSITORY,COMMIT,RUN,NOW,variant="cloud")["outcome"],"DENY")

    def test_allowed_candidate_contains_all_hashes(self):
        result = self.evaluate()
        self.assertEqual(result["outcome"], "ALLOW")
        self.assertFalse(result["deployment_authorized"])
        self.assertEqual(set(result["sha256"]), set(ARTIFACT_FILES))
        write_json(self.directory, "image-assessment.json", result)
        self.assertEqual(verify_candidate(self.directory, REPOSITORY, COMMIT, RUN, NOW), result)

    def test_blocking_severity(self):
        for severity in ("CRITICAL", "HIGH", "UNKNOWN", "Unrecognized"):
            with self.subTest(severity=severity):
                fixture(self.directory, severity=severity)
                self.assertEqual(self.evaluate()["outcome"], "DENY")
        fixture(self.directory, severity="MEDIUM")
        self.assertEqual(self.evaluate()["outcome"], "ALLOW")

    def test_missing_image(self):
        (self.directory / "image.tar").unlink()
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_missing_inventory(self):
        self.edit("trivy.json", lambda p: p["Results"][1].pop("Packages"))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_missing_os_scan(self):
        self.edit("trivy.json", lambda p: p["Results"].pop(0))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_incomplete_sbom(self):
        self.edit("sbom.cdx.json", lambda p: p["components"].pop())
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_stale_database(self):
        self.edit("db-metadata.json", lambda p: p.update(UpdatedAt=(NOW-timedelta(days=3)).isoformat()))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_future_database(self):
        self.edit("db-metadata.json", lambda p: p.update(UpdatedAt=(NOW+timedelta(days=1)).isoformat()))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_wrong_trivy_image(self):
        self.edit("trivy.json", lambda p: p["Metadata"].update(ImageID="sha256:"+"c"*64))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_wrong_build_identity(self):
        self.edit("build.json", lambda p: p.update(commit="d"*40))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_mutable_base(self):
        self.edit("build.json", lambda p: p.update(base_image="python:3.12-slim"))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_root_runtime(self):
        fixture(self.directory, user="0")
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_wrong_daemon_layer_identity(self):
        self.edit("build.json", lambda p: p.update(rootfs_diff_ids=["sha256:"+"d"*64]))
        self.assertEqual(self.evaluate()["outcome"], "DENY")

    def test_tampered_scan_after_allow(self):
        write_json(self.directory, "image-assessment.json", self.evaluate())
        self.edit("trivy.json", lambda p: p.update(ArtifactName="different"))
        with self.assertRaises(GateError):
            verify_candidate(self.directory, REPOSITORY, COMMIT, RUN, NOW)

    def test_forged_allow(self):
        fixture(self.directory, severity="CRITICAL")
        result = self.evaluate()
        result["outcome"] = "ALLOW"
        write_json(self.directory, "image-assessment.json", result)
        with self.assertRaises(GateError):
            verify_candidate(self.directory, REPOSITORY, COMMIT, RUN, NOW)
