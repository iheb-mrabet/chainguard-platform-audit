"""Publish only the assessed main image to private GHCR; bind OCI digest to scan evidence."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from scripts.image_gate import (
    COMMIT, SHA, GateError, file_digest, inspect_archive, json_bytes, read_json,
    require, timestamp, utcnow, verify_candidate,
)

REPOSITORY = "example-owner/chainguard-platform"
PACKAGE = "example-owner/chainguard-platform-candidate"
REGISTRY = "ghcr.io/" + PACKAGE
SCHEMA = "chainguard.registry-candidate.v1"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def get(host, path, headers=None):
    connection = http.client.HTTPSConnection(host, timeout=30)
    try:
        connection.request("GET", path, headers={"User-Agent": "ChainGuard-CI", **(headers or {})})
        response = connection.getresponse()
        data = response.read(2 * 1024 * 1024 + 1)
        require(len(data) <= 2 * 1024 * 1024, "registry response oversized")
        return response.status, data
    finally:
        connection.close()


def assert_private(github_token, reference=None):
    """Reject publicly readable pre-existing package or pushed exact manifest."""
    # GitHub's package metadata REST endpoint requires authentication even for public packages.
    require(isinstance(github_token, str) and github_token, "missing scoped package metadata token")
    status, body = get("api.github.com", "/users/example-owner/packages/container/chainguard-platform-candidate",
                       {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + github_token,
                        "X-GitHub-Api-Version": "2022-11-28"})
    if status == 200:
        require(json.loads(body).get("visibility") == "private", "pre-existing registry package is not private")
    else:
        require(status == 404, f"package visibility lookup uncertain (HTTP {status})")
    status, body = get("ghcr.io", "/token?service=ghcr.io&scope=repository:" + PACKAGE + ":pull")
    if status in {401, 403, 404}:
        return
    require(status == 200, "anonymous registry token lookup uncertain")
    token = json.loads(body).get("token")
    require(isinstance(token, str) and token, "anonymous token response malformed")
    target = "/v2/" + PACKAGE + ("/manifests/" + reference if reference else "/tags/list")
    status, _ = get("ghcr.io", target, {
        "Authorization": "Bearer " + token,
        "Accept": ", ".join(sorted(MANIFEST_TYPES)),
    })
    accepted = {401, 403} if reference else {401, 403, 404}
    require(status in accepted, "registry accessible anonymously or privacy uncertain")


def validate_manifest(raw, manifest_digest, image_id):
    require(DIGEST.fullmatch(manifest_digest) and DIGEST.fullmatch(image_id),
            "invalid manifest or configuration identity")
    # buildx --raw may append a newline; retain only bytes matching the registry digest.
    if "sha256:" + hashlib.sha256(raw).hexdigest() != manifest_digest and raw.endswith(b"\n"):
        raw = raw[:-1]
    require("sha256:" + hashlib.sha256(raw).hexdigest() == manifest_digest,
            "remote manifest digest mismatch")
    manifest = json.loads(raw)
    require(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") in MANIFEST_TYPES,
            "expected single-platform image manifest")
    config = manifest.get("config") or {}
    require(config.get("digest") == image_id, "registry config differs from scanned image")
    layers = manifest.get("layers")
    require(isinstance(layers, list) and layers and all(isinstance(layer, dict) and
            isinstance(layer.get("digest"), str) and DIGEST.fullmatch(layer["digest"])
            and isinstance(layer.get("size"), int) and layer["size"] > 0 for layer in layers),
            "registry layers missing or malformed")
    return raw


def release_record(candidate, commit, run_id, attempt, artifact_sha, manifest_digest, raw, now=None):
    require(COMMIT.fullmatch(commit) and run_id.isdecimal() and attempt.isdecimal()
            and SHA.fullmatch(artifact_sha), "invalid CI candidate identity")
    assessment = verify_candidate(candidate, REPOSITORY, commit, run_id, now)
    raw = validate_manifest(raw, manifest_digest, assessment["image_id"])
    return {
        "schema": SCHEMA, "repository": REPOSITORY, "commit": commit, "run_id": run_id, "run_attempt": attempt,
        "registry_ref": REGISTRY + "@" + manifest_digest, "image_id": assessment["image_id"],
        "candidate_artifact_sha256": artifact_sha,
        "image_assessment_sha256": file_digest(candidate / "image-assessment.json"),
        "image_archive_sha256": assessment["sha256"]["image.tar"],
        "sbom_sha256": assessment["sha256"]["sbom.cdx.json"], "trivy_sha256": assessment["sha256"]["trivy.json"],
        "db_updated_at": assessment["db_updated_at"], "deployment_authorized": False,
    }, raw


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=300, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--assessment-sha256", required=True)
    parser.add_argument("--artifact-sha256", required=True)
    args = parser.parse_args()
    try:
        commit, run_id, attempt = (os.environ.get(k, "") for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
        require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
                and os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF") == "refs/heads/main",
                "registry publication is restricted to this repository main push")
        require(COMMIT.fullmatch(commit) and run_id.isdecimal() and attempt.isdecimal(), "invalid run identity")
        artifact_sha = args.artifact_sha256.removeprefix("sha256:")
        require(SHA.fullmatch(args.assessment_sha256) and SHA.fullmatch(artifact_sha),
                "missing trusted upstream digest")
        assessment = verify_candidate(args.candidate, REPOSITORY, commit, run_id)
        require(file_digest(args.candidate / "image-assessment.json") == args.assessment_sha256,
                "candidate differs from image gate output")
        token = os.environ.get("REGISTRY_TOKEN", "")
        actor = os.environ.get("GITHUB_ACTOR", "")
        require(token and actor, "missing scoped CI authentication")
        assert_private(token)
        source_tag = "chainguard:" + commit
        target_tag = REGISTRY + ":sha-" + commit + "-run-" + run_id + "-" + attempt
        with tempfile.TemporaryDirectory(prefix="cg-registry-") as tmp:
            docker_env = dict(os.environ, DOCKER_CONFIG=tmp)
            # Never include the registry token in command arguments or stdout.
            docker_env.pop("REGISTRY_TOKEN", None)
            run("docker", "login", "ghcr.io", "--username", actor, "--password-stdin",
                input=token.encode(), env=docker_env, stdout=subprocess.DEVNULL)
            run("docker", "image", "load", "--input", str(args.candidate / "image.tar"), env=docker_env)
            reexport = Path(tmp) / "loaded.tar"
            run("docker", "image", "save", "--output", str(reexport), source_tag, env=docker_env)
            require(inspect_archive(reexport, read_json(args.candidate / "build.json")) == assessment["image_id"],
                    "imported config differs from assessment")
            run("docker", "image", "tag", source_tag, target_tag, env=docker_env)
            pushed = run("docker", "image", "push", "--platform", "linux/amd64", target_tag,
                         env=docker_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            match = re.findall(r"\bdigest: (sha256:[a-f0-9]{64})\s+size:", pushed.stdout)
            require(len(set(match)) == 1, "push did not return a unique manifest digest")
            digest = match[-1]
            raw = run("docker", "buildx", "imagetools", "inspect", "--raw", REGISTRY + "@" + digest,
                      env=docker_env, stdout=subprocess.PIPE).stdout
            record, raw = release_record(args.candidate, commit, run_id, attempt,
                                         artifact_sha, digest, raw)
            assert_private(token, digest)
        args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
        (args.output / "registry-manifest.json").write_bytes(raw)
        (args.output / "registry-release.json").write_bytes(json_bytes(record))
        print("PRIVATE REGISTRY CANDIDATE:", record["registry_ref"])
        print("Registry record SHA-256:", file_digest(args.output / "registry-release.json"))
        return 0
    except (GateError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError,
            http.client.HTTPException):
        # Do not echo token-bearing HTTP responses or commands.
        import sys
        exc = sys.exc_info()[1]
        print("DENY:", str(exc) if isinstance(exc, GateError) else "registry verification or publication failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
