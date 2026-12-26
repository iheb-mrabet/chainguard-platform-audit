"""Generate digest-only staging Kubernetes policy/workload after separate signed authorization."""
import argparse
import base64
from datetime import timedelta
import hashlib
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chainguard.evidence import canonical, fingerprint, generate
from scripts.image_gate import COMMIT, SHA, GateError, checked_file, file_digest, json_bytes, read_json, require, timestamp, utcnow
from scripts.registry_gate import DIGEST, REGISTRY, REPOSITORY, SCHEMA as RECORD_SCHEMA, validate_manifest

SCHEMA = "chainguard.registry-promotion.v1"
NAMESPACE = "chainguard-staging"
POLICY = "chainguard-approved-image"
TARGETS = {"ci-staging", "local-kubernetes-staging"}
DENIAL = "ChainGuard image digest is not authorized"


def verify_record(directory, record_sha, commit, run_id, now):
    require(SHA.fullmatch(record_sha) and COMMIT.fullmatch(commit) and run_id.isdecimal(),
            "trusted release identity required")
    record_path = directory / "registry-release.json"
    require(file_digest(record_path) == record_sha, "registry record checksum mismatch")
    record = read_json(record_path)
    require(record.get("schema") == RECORD_SCHEMA and record.get("repository") == REPOSITORY
            and record.get("commit") == commit and record.get("run_id") == run_id
            and record.get("deployment_authorized") is False, "unexpected registry candidate identity")
    ref = record.get("registry_ref", "")
    require(isinstance(ref, str) and ref.startswith(REGISTRY+"@")
            and DIGEST.fullmatch(ref.split("@")[-1]), "expected approved registry digest")
    for field in ("candidate_artifact_sha256", "image_assessment_sha256", "image_archive_sha256",
                  "sbom_sha256", "trivy_sha256"):
        require(isinstance(record.get(field), str) and SHA.fullmatch(record[field]), "incomplete candidate evidence")
    updated = timestamp(record["db_updated_at"])
    require(now-timedelta(hours=48) <= updated <= now+timedelta(minutes=5), "candidate assessment is stale")
    validate_manifest(checked_file(directory / "registry-manifest.json", 2*1024*1024).read_bytes(),
                      ref.split("@")[-1], record["image_id"])
    return record


def expected_payload(record, record_sha, target):
    require(target in TARGETS, "unsupported staging target")
    return {"target": target, "namespace": NAMESPACE, "repository": record["repository"],
            "commit": record["commit"], "run_id": record["run_id"], "registry_ref": record["registry_ref"],
            "registry_record_sha256": record_sha, "image_id": record["image_id"]}


def sign(expected, key_path, now):
    require(not key_path.is_symlink() and (key_path.stat().st_mode & 0o077) == 0,
            "private key must have restricted permissions")
    key = serialization.load_pem_private_key(checked_file(key_path, 16384).read_bytes(), password=None)
    require(isinstance(key, Ed25519PrivateKey), "Ed25519 release key required")
    payload = dict(expected, issued_at=now.isoformat(), expires_at=(now+timedelta(hours=24)).isoformat())
    return {"schema": SCHEMA, "algorithm": "Ed25519", "key_id": fingerprint(key.public_key()),
            "payload": payload, "signature": base64.b64encode(
                key.sign(SCHEMA.encode()+b"\x00"+canonical(payload))).decode("ascii")}


def verify_signature(envelope, expected, key_path, now):
    try:
        key = serialization.load_pem_public_key(checked_file(key_path, 16384).read_bytes())
        require(isinstance(key, Ed25519PublicKey) and envelope.get("schema") == SCHEMA
                and envelope.get("algorithm") == "Ed25519" and envelope.get("key_id") == fingerprint(key),
                "untrusted registry promotion signing key")
        body = envelope["payload"]
        issued, expires = timestamp(body["issued_at"]), timestamp(body["expires_at"])
        require(issued <= now+timedelta(minutes=5) and issued < expires and now < expires
                and expires-issued <= timedelta(hours=24), "expired registry authorization")
        require(body == dict(expected, issued_at=body["issued_at"], expires_at=body["expires_at"]),
                "authorization identity mismatch")
        key.verify(base64.b64decode(envelope["signature"], validate=True),
                   SCHEMA.encode()+b"\x00"+canonical(body))
        return True
    except (ValueError, KeyError, TypeError, AttributeError, OSError, InvalidSignature):
        return False


def namespace():
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE, "labels": {
        "pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "v1.35",
        "pod-security.kubernetes.io/audit": "restricted", "pod-security.kubernetes.io/warn": "restricted"}}}


def admission(ref):
    require(isinstance(ref, str) and ref.startswith(REGISTRY+"@")
            and DIGEST.fullmatch(ref.split("@")[-1]), "invalid digest-only admission reference")
    # Namespace name label is set by Kubernetes. Cluster admins remain the trust authority.
    match = {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
                              "resources": ["pods", "pods/ephemeralcontainers"]}]}
    checks = [
        f"object.spec.containers.all(c, c.image == '{ref}')",
        f"!has(object.spec.initContainers) || object.spec.initContainers.all(c, c.image == '{ref}')",
        f"!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, c.image == '{ref}')",
    ]
    policy = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
              "metadata": {"name": POLICY}, "spec": {"failurePolicy": "Fail", "matchConstraints": match,
              "validations": [{"expression": expr, "message": DENIAL} for expr in checks]}}
    binding = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
               "metadata": {"name": POLICY}, "spec": {"policyName": POLICY, "validationActions": ["Deny"],
               "matchResources": {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}}}}}
    return {"apiVersion": "v1", "kind": "List", "items": [policy, binding]}


def container(name, ref):
    c = {"name": name, "image": ref, "imagePullPolicy": "Always",
         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                             "capabilities": {"drop": ["ALL"]}},
         "env": [{"name": "CG_DATA_DIR", "value": "/data"}],
         "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "tmp", "mountPath": "/tmp"}],
         "resources": {"requests": {"cpu": "50m", "memory": "64Mi"},
                       "limits": {"cpu": "500m", "memory": "384Mi"}}}
    if name == "api":
        c["env"].append({"name": "CG_ADMIN_TOKEN", "valueFrom": {"secretKeyRef": {
            "name": "chainguard-admin", "key": "token"}}})
        c["ports"] = [{"name": "http", "containerPort": 8000}]
        c["readinessProbe"] = {"httpGet": {"path": "/healthz", "port": "http",
                             "httpHeaders": [{"name": "Host", "value": "localhost"}]},
                             "initialDelaySeconds": 2, "periodSeconds": 3}
        c["livenessProbe"] = {"httpGet": {"path": "/healthz", "port": "http",
                            "httpHeaders": [{"name": "Host", "value": "localhost"}]},
                            "initialDelaySeconds": 10, "periodSeconds": 10}
    else:
        c["command"] = ["python", "-m", "chainguard.worker"]
    return c


def pod_spec(ref):
    return {"automountServiceAccountToken": False, "imagePullSecrets": [{"name": "chainguard-registry"}],
            "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [container("api", ref), container("worker", ref)],
            "volumes": [{"name": "data", "emptyDir": {"sizeLimit": "256Mi"}},
                        {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}]}


def workload(ref):
    # Shared SQLite emptyDir is purposeful for ephemeral staging only.
    labels = {"app.kubernetes.io/name": "chainguard"}
    deploy = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "chainguard", "namespace": NAMESPACE},
              "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": labels},
                       "template": {"metadata": {"labels": labels}, "spec": pod_spec(ref)}}}
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "chainguard", "namespace": NAMESPACE},
               "spec": {"type": "ClusterIP", "selector": labels, "ports": [{"name": "http", "port": 8000, "targetPort": "http"}]}}
    return {"apiVersion": "v1", "kind": "List", "items": [deploy, service]}


def render(ref, directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, obj in (("namespace.json", namespace()), ("admission.json", admission(ref)),
                      ("workload.json", workload(ref))):
        (directory / name).write_bytes(json_bytes(obj))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("private", type=Path)
    keygen.add_argument("public", type=Path)
    for action in ("authorize", "render"):
        cmd = sub.add_parser(action)
        cmd.add_argument("record_dir", type=Path)
        cmd.add_argument("--record-sha256", required=True)
        cmd.add_argument("--commit", required=True)
        cmd.add_argument("--run-id", required=True)
        cmd.add_argument("--target", choices=sorted(TARGETS), required=True)
        cmd.add_argument("--key", type=Path, required=True)
        cmd.add_argument("--authorization", type=Path, required=True)
        if action == "render":
            cmd.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "keygen":
            generate(args.private, args.public)
            return 0
        now = utcnow()
        record = verify_record(args.record_dir, args.record_sha256, args.commit, args.run_id, now)
        expected = expected_payload(record, args.record_sha256, args.target)
        if args.action == "authorize":
            with args.authorization.open("xb") as stream:
                stream.write(json_bytes(sign(expected, args.key, now)))
            print("AUTHORIZED staging target", args.target)
        else:
            require(verify_signature(read_json(args.authorization), expected, args.key, now),
                    "missing, expired or untrusted registry promotion authorization")
            render(record["registry_ref"], args.output)
            print("RENDERED exact digest staging bundle", record["registry_ref"])
        return 0
    except (GateError, ValueError, TypeError, KeyError, AttributeError, OSError):
        import sys
        exc = sys.exc_info()[1]
        print("DENY:", str(exc) if isinstance(exc, GateError) else "invalid release authorization or evidence")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
