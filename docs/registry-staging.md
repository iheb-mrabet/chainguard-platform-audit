# Registry and Kubernetes staging

## Pipeline trust boundaries

The only package-writing job is `registry-publish`, triggered by a push to main after the source gate, unit/HTTP integration tests, the actual image scan, and the Kubernetes API-server admission integration tests succeed. PR workflows never receive a registry writer. The job downloads the same run's passing image candidate, checks the upstream assessment digest and re-evaluates all evidence, rechecks the trusted App's latest exact-commit source verdict, then imports, re-exports and verifies the image configuration before pushing to GHCR. It does not rebuild. Its tag contains the exact source SHA, run and attempt; tags are not used for deployments.

The package `ghcr.io/example-owner/chainguard-platform-candidate` is intended to be private, linked to the private repository by its OCI source label. GitHub's initial package visibility is private; the publisher refuses a publicly readable package before publication and checks anonymous denial again for the exact published digest. A privacy check that is uncertain fails closed. The authenticated raw registry manifest must have the recorded SHA-256 digest and contain the configuration digest from the scanned archive. The output registry record binds the manifest digest, exact source SHA, assessment/archive/SBOM/report digests and run identity. It is a candidate, not deployment approval.

The private package uses short-lived job-scoped GitHub tokens, not long-lived credentials. Registry storage and bandwidth are currently free according to GitHub's container-registry billing documentation; GitHub Actions runner usage remains subject to account quotas.

## Signed staging authorization and admission

The `staging-validation` job uses a separate ephemeral Ed25519 key and a new signature domain `chainguard.registry-promotion.v1`. Its target is explicitly `ci-staging` and the authorization expires in 24 hours. The private key is destroyed before deployment; the retained public key proves only the CI validation signature, not production authority. The renderer verifies expected trusted record checksum, manifest digest, exact run and commit, database freshness and the signature. It emits declarative namespace, admission policy/binding, Deployment and ClusterIP Service. Secrets are created separately and excluded from the artifact.

Kubernetes ValidatingAdmissionPolicy uses CEL to permit only one full registry digest for regular, init and ephemeral containers in the `chainguard-staging` namespace. The binding denies rather than warns, and policy failures deny. The workflow tests the actual API server using dry-run Pods: allowed digest, denied mutable tag, denied unknown digest, denied init-container bypass. In the deployed test, an unauthorized ephemeral-container update must also be rejected. Pod Security Admission restricted policy applies; non-root UID, read-only root, dropped capabilities, seccomp, resource limits and disabled service-account token mounts are explicit. Both API and baseline worker must be ready and the runtime-reported image identity must match. Real HTTP health and authenticated/unauthenticated requests are checked via a loopback port-forward.

The shared SQLite emptyDir is purposeful in this isolated one-replica validation cluster and is lost when the cluster is deleted. This workload is not a persistent production deployment, and there is no public ingress. No GitHub App key is placed into the staging cluster.

## Local operator and GitOps

For a separate local Kubernetes staging deployment, obtain the successful registry-candidate artifact and its expected release-record SHA-256 from the authenticated GitHub Actions run. Use the record digest from the registry job's output, not an untrusted file. Generate a separate local promotion keypair outside the repository:

```bash
mkdir -p ~/.config/chainguard/registry-promotion
chmod 700 ~/.config/chainguard/registry-promotion
python -m scripts.kubernetes_gate keygen \
  ~/.config/chainguard/registry-promotion/private.pem \
  ~/.config/chainguard/registry-promotion/public.pem
```

With the extracted registry artifact directory, expected record checksum, exact commit and Actions run ID:

```bash
python -m scripts.kubernetes_gate authorize "$RECORD_DIR" \
  --record-sha256 "$RECORD_SHA" --commit "$COMMIT" --run-id "$RUN_ID" \
  --target local-kubernetes-staging --key ~/.config/chainguard/registry-promotion/private.pem \
  --authorization "$HOME/staging-authorization.json"

python -m scripts.kubernetes_gate render "$RECORD_DIR" \
  --record-sha256 "$RECORD_SHA" --commit "$COMMIT" --run-id "$RUN_ID" \
  --target local-kubernetes-staging --key ~/.config/chainguard/registry-promotion/public.pem \
  --authorization "$HOME/staging-authorization.json" --output "$HOME/chainguard-staging-bundle"
```

A trusted cluster operator provisions scoped registry read and admin credentials as Kubernetes Secrets named `chainguard-registry` and `chainguard-admin` (key `token`) in the namespace; never commit them. Apply the namespace and policy first and verify deny behavior before applying workload manifests. The verified declarative bundle can be committed to a protected private GitOps repository for a controlled sync; the repository does not yet provision or configure an Argo CD controller.

**Trust limits:** the cluster administrator can modify admission configuration, and the policy enforces the rendered allowed digest, not live signature verification on each Pod request. The signed renderer is the authorization boundary, not a production continuous verification system. An admission-policy change requires independent cluster-admin controls. Authorization expiry is checked during rendering; admission policy does not automatically expire after that. No public transparency-log upload, cloud credentials, paid cluster, or production namespace is used. Branch protection remains subject to the private repository's current GitHub plan.
