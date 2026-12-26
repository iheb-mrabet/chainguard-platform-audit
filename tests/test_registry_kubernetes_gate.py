"""Registry digest and staging authorization contract tests."""
from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from chainguard.evidence import generate
from scripts.image_gate import GateError, json_bytes
from scripts.registry_gate import MANIFEST_TYPES, REGISTRY, REPOSITORY, SCHEMA, assert_private, validate_manifest
from scripts.kubernetes_gate import (
    DENIAL, NAMESPACE, admission, expected_payload, namespace, pod_spec, render, sign,
    verify_record, verify_signature, workload,
)
from scripts.kubernetes_smoke import verify_running_pod
from test_image_gate import NOW

COMMIT = "a"*40
RUN = "12345"
IMAGE_ID = "sha256:"+"b"*64
RAW = json_bytes({"schemaVersion": 2, "mediaType": sorted(MANIFEST_TYPES)[0],
                  "config": {"digest": IMAGE_ID}, "layers": [{"digest": "sha256:"+"c"*64, "size": 20}]})
DIGEST = "sha256:"+hashlib.sha256(RAW).hexdigest()
REF = REGISTRY+"@"+DIGEST


class RegistryTests(unittest.TestCase):
    def test_exact_remote_digest_and_config(self):
        self.assertEqual(validate_manifest(RAW, DIGEST, IMAGE_ID), RAW)

    def test_appended_cli_newline(self):
        self.assertEqual(validate_manifest(RAW+b"\n", DIGEST, IMAGE_ID), RAW)

    def test_different_image_config(self):
        with self.assertRaises(GateError):
            validate_manifest(RAW, DIGEST, "sha256:"+"d"*64)

    def test_different_manifest(self):
        with self.assertRaises(GateError):
            validate_manifest(RAW+b"x", DIGEST, IMAGE_ID)

    def test_public_package_preflight_denied(self):
        with patch("scripts.registry_gate.get", return_value=(200, b'{"visibility":"public"}')):
            with self.assertRaises(GateError):
                assert_private("test")

    def test_private_package_anonymous_denial(self):
        with patch("scripts.registry_gate.get", side_effect=[(404, b"{}"), (403, b"{}")]):
            assert_private("test", DIGEST)

    def test_known_private_metadata_and_anonymous_denial(self):
        with patch("scripts.registry_gate.get", side_effect=[(200, b'{"visibility":"private"}'), (403, b"{}")]) as get:
            assert_private("test", DIGEST)
            self.assertEqual(get.call_args_list[0].args[2]["Authorization"], "Bearer test")
            self.assertEqual(get.call_args_list[1].args[0], "ghcr.io")

    def test_uncertain_metadata_denied(self):
        with patch("scripts.registry_gate.get", return_value=(403, b"{}")):
            with self.assertRaises(GateError):
                assert_private("test")

    def test_anonymous_manifest_access_denied(self):
        with patch("scripts.registry_gate.get", side_effect=[
            (404, b"{}"), (200, b'{"token":"test"}'), (200, RAW),
        ]):
            with self.assertRaises(GateError):
                assert_private("test", DIGEST)


class KubernetesGateTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.directory = Path(td.name)
        self.record = {
            "schema": SCHEMA, "repository": REPOSITORY, "commit": COMMIT, "run_id": RUN, "run_attempt": "1",
            "registry_ref": REF, "image_id": IMAGE_ID, "deployment_authorized": False,
            **{name: "d"*64 for name in ("candidate_artifact_sha256", "image_assessment_sha256",
                                         "image_archive_sha256", "sbom_sha256", "trivy_sha256")},
            "db_updated_at": NOW.isoformat(),
        }
        (self.directory/"registry-manifest.json").write_bytes(RAW)
        body = json_bytes(self.record)
        (self.directory/"registry-release.json").write_bytes(body)
        self.sha = hashlib.sha256(body).hexdigest()
        self.private = self.directory/"sign-private.pem"
        self.public = self.directory/"sign-public.pem"
        generate(self.private, self.public)
        self.expected = expected_payload(self.record, self.sha, "ci-staging")

    def test_registry_record(self):
        self.assertEqual(verify_record(self.directory, self.sha, COMMIT, RUN, NOW), self.record)

    def test_stale_registry_record(self):
        with self.assertRaises(GateError):
            verify_record(self.directory,self.sha,COMMIT,RUN,NOW+timedelta(days=3))

    def test_tampered_registry_record(self):
        with self.assertRaises(GateError):
            verify_record(self.directory,"e"*64,COMMIT,RUN,NOW)

    def test_signature_and_target(self):
        signed = sign(self.expected, self.private, NOW)
        self.assertTrue(verify_signature(signed,self.expected,self.public,NOW))
        self.assertFalse(verify_signature(signed,dict(self.expected,target="local-kubernetes-staging"),self.public,NOW))

    def test_wrong_digest_signature(self):
        signed = sign(self.expected,self.private,NOW)
        self.assertFalse(verify_signature(signed,dict(self.expected,registry_ref=REGISTRY+"@sha256:"+"d"*64),self.public,NOW))

    def test_expired_signature(self):
        signed = sign(self.expected,self.private,NOW)
        self.assertFalse(verify_signature(signed,self.expected,self.public,NOW+timedelta(hours=25)))

    def test_wrong_key(self):
        signed = sign(self.expected,self.private,NOW)
        other = self.directory/"other-pub.pem"
        generate(self.directory/"other-private.pem",other)
        self.assertFalse(verify_signature(signed,self.expected,other,NOW))

    def test_production_target_not_supported(self):
        with self.assertRaises(GateError):
            expected_payload(self.record,self.sha,"production")

    def test_admission_fail_closed_and_namespace_bound(self):
        pol, binding = admission(REF)["items"]
        self.assertEqual(pol["spec"]["failurePolicy"],"Fail")
        self.assertEqual(binding["spec"]["validationActions"],["Deny"])
        self.assertEqual(binding["spec"]["matchResources"]["namespaceSelector"]["matchLabels"]
                         ["kubernetes.io/metadata.name"],NAMESPACE)
        checks = pol["spec"]["validations"]
        self.assertEqual(len(checks),3)
        self.assertTrue(all(REF in c["expression"] and c["message"]==DENIAL for c in checks))
        self.assertIn("pods/ephemeralcontainers",pol["spec"]["matchConstraints"]["resourceRules"][0]["resources"])

    def test_mutable_image_ref_rejected(self):
        with self.assertRaises(GateError):
            admission(REGISTRY+":mutable")

    def test_staging_workload_restricted(self):
        spec = pod_spec(REF)
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertTrue(spec["securityContext"]["runAsNonRoot"])
        for c in spec["containers"]:
            self.assertEqual(c["image"], REF)
            self.assertEqual(c["imagePullPolicy"], "Always")
            self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
            self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(workload(REF)["items"][1]["spec"]["type"],"ClusterIP")
        self.assertEqual(namespace()["metadata"]["labels"]["pod-security.kubernetes.io/enforce"],"restricted")

    def test_rendered_bundle(self):
        out = self.directory/"bundle"
        render(REF,out)
        self.assertEqual({p.name for p in out.iterdir()}, {"namespace.json","admission.json","workload.json"})


class RuntimeIdentityTests(unittest.TestCase):
    def setUp(self):
        self.record = {"registry_ref": REF, "image_id": IMAGE_ID}
        self.pod = {"spec": pod_spec(REF), "status": {"containerStatuses": [
            {"name": name, "ready": True, "state": {"running": {}},
             "image": REGISTRY+":runtime-normalized", "imageID": identity}
            for name, identity in (("api", "containerd://"+IMAGE_ID), ("worker", REF))
        ]}}

    def test_normalized_name_with_exact_runtime_digest(self):
        self.assertTrue(verify_running_pod(self.pod, REF, self.record))

    def test_unknown_runtime_digest_rejected(self):
        self.pod["status"]["containerStatuses"][0]["imageID"] = "sha256:"+"e"*64
        with self.assertRaises(GateError):
            verify_running_pod(self.pod, REF, self.record)

    def test_mutable_requested_image_rejected(self):
        self.pod["spec"]["containers"][0]["image"] = REGISTRY+":latest"
        with self.assertRaises(GateError):
            verify_running_pod(self.pod, REF, self.record)

    def test_nonrunning_container_rejected(self):
        self.pod["status"]["containerStatuses"][0]["state"] = {"waiting": {}}
        with self.assertRaises(GateError):
            verify_running_pod(self.pod, REF, self.record)

    def test_duplicate_statuses_rejected(self):
        self.pod["status"]["containerStatuses"][1]["name"] = "api"
        with self.assertRaises(GateError):
            verify_running_pod(self.pod, REF, self.record)

    def test_unrelated_release_record_rejected(self):
        self.record["registry_ref"] = REGISTRY+"@sha256:"+"e"*64
        with self.assertRaises(GateError):
            verify_running_pod(self.pod, REF, self.record)
