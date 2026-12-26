"""Operator-controlled local-staging image import; never secrets or deployment in CI."""
import argparse
import base64
from contextlib import contextmanager
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chainguard.evidence import canonical, fingerprint, generate
from scripts.image_gate import (
    ARTIFACT_FILES, MAX_IMAGE, MAX_JSON, SHA, GateError, checked_file,
    file_digest, inspect_archive, json_bytes, read_json, require, timestamp, utcnow, verify_candidate,
)

SCHEMA = "chainguard.image-promotion.v1"
TARGET = "local-staging"
MAX_ZIP = 1024 * 1024 * 1024
FILES = set(ARTIFACT_FILES) | {"image-assessment.json"}


@contextmanager
def candidate_snapshot(bundle, expected_sha256):
    """Authenticate raw ZIP digest from trusted GitHub metadata before unpacking."""
    require(isinstance(expected_sha256, str) and SHA.fullmatch(expected_sha256),
            "expected artifact SHA-256 required")
    with tempfile.TemporaryDirectory(prefix="cg-promotion-") as temp:
        directory = Path(temp)
        snapshot = directory / "candidate.zip"
        digest = hashlib.sha256()
        total = 0
        with checked_file(bundle, MAX_ZIP).open("rb") as source, snapshot.open("xb") as dest:
            while chunk := source.read(1024 * 1024):
                total += len(chunk)
                require(total <= MAX_ZIP, "candidate ZIP too large")
                digest.update(chunk)
                dest.write(chunk)
        require(digest.hexdigest() == expected_sha256, "artifact digest mismatch")
        with zipfile.ZipFile(snapshot) as archive:
            entries = archive.infolist()
            require(len(entries) == len(FILES) and {e.filename for e in entries} == FILES,
                    "unexpected candidate archive contents")
            for entry in entries:
                limit = MAX_IMAGE if entry.filename == "image.tar" else MAX_JSON
                mode = entry.external_attr >> 16
                require(not entry.is_dir() and not stat.S_ISLNK(mode) and 0 < entry.file_size <= limit,
                        "unsafe or oversized candidate member")
                copied = 0
                with archive.open(entry) as source, (directory / entry.filename).open("xb") as dest:
                    while chunk := source.read(1024 * 1024):
                        copied += len(chunk)
                        require(copied <= limit, "candidate member too large")
                        dest.write(chunk)
                require(copied == entry.file_size, "candidate archive length mismatch")
        snapshot.unlink()
        yield directory


def payload(directory, artifact_sha256, repository, commit, run_id, now):
    assessment = verify_candidate(directory, repository, commit, run_id, now)
    return {
        "target": TARGET, "repository": repository, "commit": commit, "run_id": run_id,
        "artifact_sha256": artifact_sha256, "image_id": assessment["image_id"],
        "image_archive_sha256": assessment["sha256"]["image.tar"],
        "image_assessment_sha256": file_digest(directory / "image-assessment.json"),
        "sbom_sha256": assessment["sha256"]["sbom.cdx.json"],
        "trivy_sha256": assessment["sha256"]["trivy.json"],
    }


def authorize(expected, private_key, now):
    require(not private_key.is_symlink() and (private_key.stat().st_mode & 0o077) == 0,
            "private promotion key permissions must be restricted")
    key = serialization.load_pem_private_key(checked_file(private_key, 16 * 1024).read_bytes(), password=None)
    require(isinstance(key, Ed25519PrivateKey), "Ed25519 promotion key required")
    body = dict(expected, issued_at=now.isoformat(), expires_at=(now + timedelta(hours=24)).isoformat())
    return {"schema": SCHEMA, "algorithm": "Ed25519", "key_id": fingerprint(key.public_key()),
            "payload": body,
            "signature": base64.b64encode(key.sign(SCHEMA.encode() + b"\x00" + canonical(body))).decode()}


def verify_authorization(envelope, expected, public_key, now):
    try:
        key = serialization.load_pem_public_key(checked_file(public_key, 16 * 1024).read_bytes())
        require(isinstance(key, Ed25519PublicKey) and envelope.get("schema") == SCHEMA
                and envelope.get("algorithm") == "Ed25519" and envelope.get("key_id") == fingerprint(key),
                "unexpected promotion signer")
        body = envelope["payload"]
        issued = timestamp(body["issued_at"])
        expires = timestamp(body["expires_at"])
        require(issued <= now + timedelta(minutes=5) and issued < expires
                and expires - issued <= timedelta(hours=24) and now < expires,
                "authorization expired or invalid")
        require(body == dict(expected, issued_at=body["issued_at"], expires_at=body["expires_at"]),
                "authorization does not match exact candidate")
        key.verify(base64.b64decode(envelope["signature"], validate=True),
                   SCHEMA.encode() + b"\x00" + canonical(body))
        return True
    except (GateError, ValueError, TypeError, KeyError, AttributeError, OSError, InvalidSignature):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("private", type=Path)
    keygen.add_argument("public", type=Path)
    for action in ("authorize", "verify", "load"):
        cmd = sub.add_parser(action)
        cmd.add_argument("bundle", type=Path)
        cmd.add_argument("--artifact-sha256", required=True)
        cmd.add_argument("--repository", required=True)
        cmd.add_argument("--commit", required=True)
        cmd.add_argument("--run-id", required=True)
        cmd.add_argument("--authorization", type=Path, required=True)
        cmd.add_argument("--key", type=Path, required=True,
                         help="separate private promotion key for authorize, trusted public key otherwise")
    args = parser.parse_args()
    try:
        if args.action == "keygen":
            generate(args.private, args.public)
            print("Created local-staging promotion keypair; keep private key separate from CI.")
            return 0
        now = utcnow()
        with candidate_snapshot(args.bundle, args.artifact_sha256) as directory:
            expected = payload(directory, args.artifact_sha256, args.repository, args.commit, args.run_id, now)
            if args.action == "authorize":
                envelope = authorize(expected, args.key, now)
                with args.authorization.open("xb") as stream:
                    stream.write(json_bytes(envelope))
                print("AUTHORIZED local-staging image import only:", expected["image_id"])
                return 0
            require(verify_authorization(read_json(args.authorization), expected, args.key, now),
                    "missing, expired, wrong-target or invalid promotion signature")
            if args.action == "load":
                # Load only the same private snapshot already verified; do not start a container.
                subprocess.run(["docker", "image", "load", "--input", str(directory / "image.tar")],
                               check=True, timeout=180)
                reexported = directory / "loaded-image.tar"
                subprocess.run(["docker", "image", "save", "--output", str(reexported),
                                "chainguard:" + expected["commit"]], check=True, timeout=180)
                actual = inspect_archive(reexported, read_json(directory / "build.json"))
                require(actual == expected["image_id"], "loaded image configuration mismatch")
                print("IMPORTED approved image:", actual)
            else:
                print("VERIFIED local-staging promotion:", expected["image_id"])
            return 0
    except (ValueError, KeyError, OSError, TypeError, AttributeError, zipfile.BadZipFile,
            RuntimeError, subprocess.SubprocessError) as exc:
        print("DENY:", str(exc) if isinstance(exc, GateError) else "promotion verification or import failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
