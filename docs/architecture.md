# Architecture — target design and implementation boundaries

## Target architecture

```mermaid
flowchart TD
    DEV[Developer] --> UI[React web UI]
    UI --> API[FastAPI control plane]
    GH[GitHub App / events] --> API
    API --> DB[(PostgreSQL)]
    API --> Q[Redis / job queue]
    Q --> W[Isolated workers]
    W --> N[Normalize evidence]
    N --> P[Policy engine]
    P --> DB
    P --> STATUS[GitHub required status]
    STATUS --> BUILD[Trusted build and provenance]
    BUILD --> REG[Registry / signed artifact]
    REG --> CD[GitOps promotion]
    CD --> K[Kyverno admission]
    K --> RUN[Kubernetes workloads]
    RUN --> OBS[Falco / monitoring]
    OBS --> API
```

The authentication and integration path is a proposed GitHub App installation
flow with repository selection. Receive signed webhooks, verify delivery authenticity
and replay protection, map installation and repository IDs to an authorized tenant,
then enqueue a job against the exact commit SHA. A worker obtains short-lived,
minimum-permission credentials to fetch that commit. It never trusts a repository's
workflow or scripts for the security gate. Decisions are versioned and bound to the
commit; branch/ruleset configuration makes the check required. Gate output explains
blocking rules.

The build path must remain separate from the admission decision: a trusted builder
produces a digest, SBOM, signature and provenance; the deployment repository records
the digest, Argo CD reconciles it, and an admission policy verifies trusted evidence.
A signature alone does not establish that the specific build passed policy.

## Historical implementation status — v0.1.0

Implemented: manifest inventory, report import, normalized model, environment-specific
policy, local CLI, tests. External reports are trusted local inputs, not verified evidence.
At v0.1.0 everything else in the target design was planned. See the v0.2.0 delta below.

## Boundaries

1. Control plane: authentication, RBAC, tenant-scoped state, event dispatch.
2. Scan plane: isolated, bounded jobs; scanner configuration maintained by platform;
   no access to control-plane secrets or unrelated tenant data.
3. Trust plane: signing and evidence verification, independent policy at admission.
4. Runtime plane: detection and telemetry; automated containment deferred until it
   can be safely authorized and tested.

## Data model (next phase)

Tenant -> installation -> repository -> commit -> scan job -> scanner result ->
finding -> versioned policy decision. Every result includes source, scanner version,
configuration digest, job status, timing, commit SHA and evidence digest. A release
adds artifact digest, builder identity, SBOM digest and provenance reference.

## Decision record

Start with a modular monolith and worker boundary, not many networked services.
See ADR-001. Choose local development before cloud provisioning.

## Implemented architecture — v0.2.0

```mermaid
flowchart TD
    DASH[Web dashboard] -->|Bearer token / ZIP| API[FastAPI]
    GH[GitHub push] -->|HMAC / allowlist| API
    API -->|enqueue| SQL[(SQLite durable job queue)]
    SQL -->|transactional claim| W[Separate local worker]
    W --> ARCH[Bounded ZIP extraction]
    ARCH --> BASE[Native baseline rules]
    ARCH --> OCI[Optional offline OCI scanners]
    BASE --> P[Normalized evidence + policy]
    OCI --> P
    P --> SIGN[Ed25519 assessment signer]
    SIGN --> SQL
    SQL --> DASH
    W --> GHSTATUS[GitHub source-assessment status]
```

The single-node implementation keeps the domain core independent from the HTTP
layer and worker. SQLite replaceable persistence, transactional claims and
a single worker lease are sufficient for local validation; migration to PostgreSQL
and a distributed queue remains a deliberate follow-on. No untrusted code is run.
The optional scanner worker has no runtime network access inside its OCI scanners;
the native scanner currently runs as the local worker user, not in a separate sandbox.
The signer is local and not a production trust boundary. The UI shows assessment
outcomes only; release_authorized is always false.

Archive bytes are retained only until completion, or an interrupted job is recovered.
The DB is private and uses SQLite secure_delete; this is not a guarantee of
forensic erasure of filesystem backups, journals or storage media. Local operator is
responsible for data retention. The queue is capped to 20 pending and 500 total jobs;
there is no retention administration interface yet.
