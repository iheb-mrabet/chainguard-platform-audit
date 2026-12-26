from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile

from chainguard.evidence import generate
from scripts.image_gate import GateError, assess
from scripts.promote_image import (
    FILES, authorize, candidate_snapshot, payload, verify_authorization,
)
from test_image_gate import COMMIT, NOW, REPOSITORY, RUN, fixture, write_json


class PromotionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        fixture(self.directory)
        write_json(self.directory, "image-assessment.json",
                   assess(self.directory, REPOSITORY, COMMIT, RUN, NOW))
        self.bundle = self.directory / "candidate.zip"
        with zipfile.ZipFile(self.bundle, "w") as archive:
            for name in sorted(FILES):
                archive.write(self.directory / name, name)
        self.digest = hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        self.private = self.directory / "promote-private.pem"
        self.public = self.directory / "promote-public.pem"
        generate(self.private, self.public)
        with candidate_snapshot(self.bundle, self.digest) as directory:
            self.expected = payload(directory, self.digest, REPOSITORY, COMMIT, RUN, NOW)
        self.envelope = authorize(self.expected, self.private, NOW)

    def test_correct_signature(self):
        self.assertTrue(verify_authorization(self.envelope, self.expected, self.public, NOW))

    def test_tampered_signature_payload(self):
        self.envelope["payload"]["target"] = "production"
        self.assertFalse(verify_authorization(self.envelope, self.expected, self.public, NOW))

    def test_wrong_artifact(self):
        wrong = dict(self.expected, artifact_sha256="b" * 64)
        self.assertFalse(verify_authorization(self.envelope, wrong, self.public, NOW))

    def test_expired(self):
        self.assertFalse(verify_authorization(self.envelope, self.expected, self.public,
                                              NOW + timedelta(hours=25)))

    def test_wrong_signing_key(self):
        other = self.directory / "other-public.pem"
        generate(self.directory / "other-private.pem", other)
        self.assertFalse(verify_authorization(self.envelope, self.expected, other, NOW))

    def test_assessment_schema_not_promotion(self):
        self.envelope["schema"] = "chainguard.scan-assessment.v1"
        self.assertFalse(verify_authorization(self.envelope, self.expected, self.public, NOW))

    def test_bad_zip_hash(self):
        with self.assertRaises(GateError), candidate_snapshot(self.bundle, "0"*64):
            self.fail("unexpected snapshot")

    def test_unexpected_member(self):
        with zipfile.ZipFile(self.bundle, "a") as archive:
            archive.writestr("../unexpected", "unexpected")
        digest = hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        with self.assertRaises(GateError), candidate_snapshot(self.bundle, digest):
            self.fail("unexpected snapshot")
