"""Sign scan assessments, not deployable artifacts. Ed25519 with pinned verifier key."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

SCHEMA = "chainguard.scan-assessment.v1"


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def generate(private: Path, public: Path):
    if private.exists() or public.exists():
        raise FileExistsError("key already exists")
    key = Ed25519PrivateKey.generate()
    private_bytes = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())
    public_bytes = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    fd = os.open(private, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(private_bytes)
    with public.open("xb") as stream:
        stream.write(public_bytes)


def fingerprint(key: Ed25519PublicKey) -> str:
    return hashlib.sha256(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()


def sign(payload: dict, private: Path, *, schema=SCHEMA) -> dict:
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 signing key required")
    # Domain separation prevents a scan decision signature being confused with artifact signing.
    message = schema.encode() + b"\x00" + canonical(payload)
    return {"schema": schema, "algorithm": "Ed25519", "key_id": fingerprint(key.public_key()),
            "payload": payload, "signature": base64.b64encode(key.sign(message)).decode("ascii")}


def verify(envelope: dict, public: Path, *, schema=SCHEMA) -> bool:
    try:
        key = serialization.load_pem_public_key(public.read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            return False
        if envelope["schema"] != schema or envelope["algorithm"] != "Ed25519" or envelope["key_id"] != fingerprint(key):
            return False
        if not isinstance(envelope["payload"], dict) or envelope["payload"].get("release_authorized") is not False:
            return False
        payload = envelope["payload"]
        if "assessment" in payload:
            expected = hashlib.sha256(canonical(payload["assessment"])).hexdigest()
            if payload.get("result_sha256") != expected or payload["assessment"].get("outcome") != payload.get("outcome"):
                return False
        message = schema.encode() + b"\x00" + canonical(payload)
        key.verify(base64.b64decode(envelope["signature"], validate=True), message)
        return True
    except (ValueError, KeyError, TypeError, AttributeError, OSError, InvalidSignature):
        return False


def main():
    parser = argparse.ArgumentParser(description="Generate or verify ChainGuard assessment keys")
    sub = parser.add_subparsers(dest="action", required=True)
    for action, args in (("keygen", ("private", "public")), ("verify", ("evidence", "public"))):
        command = sub.add_parser(action)
        for arg in args:
            command.add_argument(arg, type=Path)
    args = parser.parse_args()
    if args.action == "keygen":
        generate(args.private, args.public)
        print("Created local assessment keypair.")
        return 0
    try:
        if args.evidence.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("evidence too large")
        envelope = json.loads(args.evidence.read_bytes())
        valid = verify(envelope, args.public)
    except (ValueError, OSError):
        valid = False
    print("VALID assessment signature (not release authorization)" if valid else "INVALID assessment signature")
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
