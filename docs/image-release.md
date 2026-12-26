# Image candidate and signed local-staging import

The CI pipeline now independently gates the executable image, after the exact GitHub App source assessment and tests. The runner is GitHub-hosted and isolated; repository code is not executed in the ChainGuard control plane. PR builds assess the exact same-repository head; only a push to main may publish a passing image candidate. The existing source-candidate artifact is separate and not a runnable release.

## Build and policy

- Resolve the official Python Alpine base to a registry digest and pass that digest to Docker. Build a single Linux/amd64 image from the exact assessed SHA with OCI source and revision labels and numeric non-root user.
- Save the image as a Docker archive. Run the verified, checksum-pinned Trivy v0.77.0 distribution on the archive, not on a mutable registry tag. Fetch its vulnerability database once, record the database digest and freshness metadata, then scan offline without repository-provided configuration, ignore rules, or severity filters.
- Generate CycloneDX from the same package inventory. Verify actual image configuration digest against Trivy and daemon-observed layer identities, source labels, platform, non-root user, Trivy identity, OS and application package coverage, expected application components in the SBOM, database age (48 hours maximum), and SHA-256 of every input.
- HIGH, CRITICAL, UNKNOWN or malformed/incomplete evidence denies the candidate. Unfixed vulnerabilities are not suppressed. A denied run preserves its JSON/SBOM evidence but does not publish an executable image candidate.
- Before main-branch candidate publication, recheck the current trusted source status and verify every image-evidence digest and the policy result again.

The first Debian image assessment identified 53 HIGH and 19 UNKNOWN finding instances. The runtime moved to official Alpine Python with package upgrades and binary-only dependency installation; unnecessary packaging tools are removed. A restricted container health/authentication smoke test runs before image scanning. No vulnerabilities or unfixed findings are ignored.

The archive SHA-256 is distinct from the Docker configuration ID and from a future OCI registry manifest digest. The base is resolved immutably within each build but may change between builds; Alpine security packages may also change between builds; exact pip versions are pinned but hash-locked wheels and reproducible builds remain future work.

## Candidate artifact

From the exact successful main-branch Actions run, download the private artifact named `image-candidate-<commit>-<attempt>`. It contains `image.tar`, `build.json`, `trivy.json`, `sbom.cdx.json`, `db-metadata.json`, and `image-assessment.json`. GitHub exposes the artifact SHA-256 through its authenticated Actions artifact metadata. Keep the original ZIP; do not repackage it. Obtain the expected digest, repository, commit and run ID independently from the authenticated GitHub Actions run (not from the ZIP or an untrusted message). Verify that the run was successful, the image-gate job passed and the artifact name refers to its exact commit and attempt. The artifact digest authenticates bytes only if obtained from that trusted source.

## Explicit promotion

A passing image candidate never automatically authorizes deployment. An operator can separately authorize import into a local staging Docker daemon after checking the trusted workflow and its artifact digest. Create a separate promotion key, never the existing assessment signing key. Keep it outside the repository, CI and data directory. A dedicated signer or KMS is recommended for higher assurance.

```bash
mkdir -p ~/.config/chainguard/promotion
chmod 700 ~/.config/chainguard/promotion
python -m scripts.promote_image keygen \
  ~/.config/chainguard/promotion/private.pem \
  ~/.config/chainguard/promotion/public.pem

# Supply trusted values from the authenticated successful run.
export CANDIDATE="$HOME/Downloads/image-candidate.zip"
export ARTIFACT_SHA256="<64 hexadecimal characters, without sha256:>"
export REPOSITORY="example-owner/chainguard-platform"
export COMMIT="<40 hexadecimal commit SHA>"
export RUN_ID="<numeric Actions run ID>"

python -m scripts.promote_image authorize "$CANDIDATE" \
  --artifact-sha256 "$ARTIFACT_SHA256" --repository "$REPOSITORY" \
  --commit "$COMMIT" --run-id "$RUN_ID" \
  --key ~/.config/chainguard/promotion/private.pem \
  --authorization "$HOME/promotion.json"

python -m scripts.promote_image load "$CANDIDATE" \
  --artifact-sha256 "$ARTIFACT_SHA256" --repository "$REPOSITORY" \
  --commit "$COMMIT" --run-id "$RUN_ID" \
  --key ~/.config/chainguard/promotion/public.pem \
  --authorization "$HOME/promotion.json"
```

Use `verify` instead of `load` for offline verification without Docker. Authorizations use a distinct Ed25519 signature domain, expire after 24 hours, and bind the original ZIP, exact image archive/config ID and evidence hashes to the repository, SHA, run and local-staging target. The verifier checks the trusted public key, freshness, re-evaluates policy and re-hashes the files, then imports only the same private snapshot, re-exports it and checks the loaded configuration digest (Docker 29 daemon IDs can be index digests). It never starts a container. Do not treat this as Kubernetes admission or production deployment authority; a maintainer with direct Docker access can bypass this local tool. A future production gate needs a private registry digest, separately isolated signing authority and enforced admission policy.

## Operational limits

CI relies on trusted repository workflow code, the source App, GitHub-hosted runner, official base, PyPI, Trivy release and database distribution. Private plan limitations still apply to branch protection. The image policy is intentionally specific to this Python application; it is not a universal scan completeness guarantee. No external registry, public transparency log, cloud account or signing secret is used.
