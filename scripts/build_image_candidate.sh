#!/usr/bin/env bash
# Execute only on an isolated CI build runner; no release credentials.
set -euo pipefail
umask 077
: "${CG_EXPECTED_SHA:?missing commit}"
: "${GITHUB_REPOSITORY:?missing repository}"
: "${GITHUB_RUN_ID:?missing run}"
: "${RUNNER_TEMP:?missing isolated runner temp directory}"
[[ "$(git rev-parse HEAD)" == "$CG_EXPECTED_SHA" ]]
[[ "$CG_EXPECTED_SHA" =~ ^[a-f0-9]{40}$ ]]
[[ "$GITHUB_REPOSITORY" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]]
[[ "$GITHUB_RUN_ID" =~ ^[0-9]+$ ]]
out="$RUNNER_TEMP/cg-image-evidence"
tool_dir="$RUNNER_TEMP/cg-trivy"
mkdir -p "$out" "$tool_dir"
# Resolve and use the exact base digest within this build. A future run may select a newer base.
docker pull --platform linux/amd64 python:3.12-alpine
base="$(docker image inspect python:3.12-alpine --format '{{index .RepoDigests 0}}')"
[[ "$base" =~ ^(docker.io/library/)?python@sha256:[a-f0-9]{64}$ ]]
tag="chainguard:$CG_EXPECTED_SHA"
variant="${CG_IMAGE_VARIANT:-legacy}"
case "$variant" in
    legacy) dockerfile=Dockerfile ;;
    cloud) dockerfile=deploy/cloud/Dockerfile ;;
    *) echo "Unsupported image variant" >&2; exit 1 ;;
esac
docker build --platform linux/amd64 --pull --build-arg "BASE_IMAGE=$base" \
    --label "org.opencontainers.image.revision=$CG_EXPECTED_SHA" \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.chainguard.variant=$variant" --file "$dockerfile" --tag "$tag" .
# Exercise the exact image with the same restrictive runtime properties as the baseline.
if [[ "$variant" == cloud ]]; then
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --pids-limit 128 --memory 384m --tmpfs /tmp:rw,noexec,nosuid,size=64m \
        --entrypoint python "$tag" -c 'import psycopg; from fastapi.testclient import TestClient; from cryptography.fernet import Fernet; from chainguard.cloud.config import Config; from chainguard.cloud.api import create_app; from chainguard.cloud import ingress, worker; c=Config("http://127.0.0.1:8002","Iv1_example","example-client-credential","example-app",Fernet(Fernet.generate_key()),True); client=TestClient(create_app(c,object(),object()),base_url=c.origin); assert client.get("/healthz").json()["plane"]=="cloud-control"; assert client.get("/").status_code==200; assert client.get("/assets/cloud.js").status_code==200; assert client.get("/api/jobs").status_code==404; print("Cloud control plane container smoke passed")'
else
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 128 --memory 384m --tmpfs /tmp:rw,noexec,nosuid,size=64m \
    --env CG_DATA_DIR=/tmp/cg-smoke --entrypoint python "$tag" -c     'import secrets, sqlite3, cryptography, jwt; from fastapi.testclient import TestClient; from chainguard.api import create_app; token = secrets.token_urlsafe(36); client = TestClient(create_app(token=token)); assert client.get("/healthz").json() == {"status": "ok"}; assert client.get("/api/jobs").status_code == 401; assert client.get("/api/jobs", headers={"Authorization": "Bearer " + token}).status_code == 200; print("Container runtime health and authentication passed")'
fi
image_id="$(docker image inspect "$tag" --format '{{.Id}}')"
rootfs_ids="$(docker image inspect "$tag" --format '{{json .RootFS.Layers}}')"
docker image save --output "$out/image.tar" "$tag"
# Immutable upstream GitHub release asset, checksum pinned in repository.
trivy_sha=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --max-time 180 \
    https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
    --output "$tool_dir/trivy.tgz"
printf '%s  %s\n' "$trivy_sha" "$tool_dir/trivy.tgz" | sha256sum --check --strict
tar -xzf "$tool_dir/trivy.tgz" --directory "$tool_dir" trivy
# No repository-supplied scanner configuration, ignore file or suppression.
cd "$tool_dir"
: > empty.ignore
./trivy --cache-dir "$tool_dir/cache" image --download-db-only --skip-version-check
cp "$tool_dir/cache/db/metadata.json" "$out/db-metadata.json"
db_sha="$(sha256sum "$tool_dir/cache/db/trivy.db" | cut -d' ' -f1)"
./trivy --cache-dir "$tool_dir/cache" image --input "$out/image.tar" \
    --skip-db-update --skip-java-db-update --offline-scan --skip-version-check \
    --ignorefile "$tool_dir/empty.ignore" --scanners vuln --list-all-pkgs \
    --format json --output "$out/trivy.json" --exit-code 0
./trivy convert --format cyclonedx --output "$out/sbom.cdx.json" "$out/trivy.json"
python3 - "$out/build.json" "$base" "$image_id" "$trivy_sha" "$db_sha" "$rootfs_ids" <<'PYBUILD'
import json
import os
from pathlib import Path
import sys
Path(sys.argv[1]).write_text(json.dumps({
    "repository": os.environ["GITHUB_REPOSITORY"],
    "commit": os.environ["CG_EXPECTED_SHA"],
    "run_id": os.environ["GITHUB_RUN_ID"],
    "base_image": sys.argv[2],
    "daemon_image_id": sys.argv[3],
    "rootfs_diff_ids": json.loads(sys.argv[6]),
    "scanner": "trivy-0.77.0",
    "variant": os.environ.get("CG_IMAGE_VARIANT", "legacy"),
    "scanner_sha256": sys.argv[4],
    "database_sha256": sys.argv[5],
}, indent=2) + "\n")
PYBUILD
