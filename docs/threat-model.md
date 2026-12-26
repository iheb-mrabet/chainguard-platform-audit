# Threat model — v0.1 design baseline

## Assets and trust boundaries

- Repository content and webhook data are untrusted.
- Scanner reports in v0.1 are trusted operator-supplied files only; a fabricated
  clean report can defeat this prototype. Do not expose the CLI as a remote gate.
- Credentials, policy definitions and signing identities must remain outside
  worker-controlled environments.
- Tenant findings and source code must not cross tenant boundaries.
- An approved decision must eventually bind to the exact commit and artifact digest.

| Threat | Required treatment | Status |
|---|---|---|
| Repository code execution | Read-only inventory now; isolated workers with resource, egress and filesystem limits later | Partial |
| Symlink escape and oversized inventory | Skip symlinks, bound entry count | Implemented for stable local directory; race-hardening deferred |
| Malformed/oversized report | Schema checks, byte and finding limits, fail closed | Implemented subset |
| Secret leakage in report | Exclude raw snippets, paths, Secret and Match fields from output; later secure report retention | Partial |
| Forged webhook / replay | Signature verification, delivery deduplication, installation ownership | Planned |
| Forged scan / missing scan coverage | Gate on trusted worker exit/coverage, compute evidence digest, bind to commit | Planned; missing report denied now |
| Cross-tenant read/write | Tenant-scoped authorization and isolation tests | Planned |
| Untrusted dependency/build scripts | Sandboxing, no privileged mounts or host credentials, controlled egress | Planned |
| Artifact substitution | Digest-pinned deployment and trusted signature/provenance checks | Planned |
| Policy tampering | Authorized changes, audit log and versioned policy | Planned |
| Scanner supply chain compromise | Pinned and verified scanner/builder images, controlled updates | Planned |
| Service exhaustion | Job quotas, deadlines and limits | Planned |

## Non-goals of v0.1

Production deployment, automated remediation, cloud credential use, processing
untrusted remote repositories, full scanner compatibility and claims of compliance.

## Acceptance checkpoints for future production claims

Verify webhook authenticity, cross-tenant access denial, job isolation, scan failure
behavior, trusted evidence, required check enforcement, image digest substitution
denial, unsigned image rejection and audit trail integrity using controlled fixtures.

## v0.2.0 implementation delta

- ZIP intake: rejects path traversal, absolute paths, backslashes, links, special files,
  encryption, duplicate paths and size/count limits. It uses a fresh temporary directory.
- Control plane: one bearer credential, hash comparison, trusted host allowlist,
  no-store and CSP headers; local loopback by default. Not multi-tenant OAuth.
- Queue: durable transactions, exclusive single-worker lease, fail-closed restart recovery.
- GitHub: HMAC signature, installation/repository allowlist, delivery deduplication;
  exact commit requested; bounded archive download from allowlisted GitHub host.
  Live configuration and lifecycle/revocation tests remain outstanding.
- External scanner path: approved digest-pinned OCI images, no network,
  read-only filesystem and source bind, no-new-privileges, no mounted secret/socket,
  CPU/PID/memory/time/output limits. Docker is a trusted host dependency; actual
  runtime isolation, scanner coverage and database freshness must be verified.
- Assessment signature: Ed25519 + domain-separated message, includes source digest and
  signed decision data. Does not verify build provenance or image identity.
- Remaining risks: repository-controlled suppression behavior in external tools,
  vulnerable scanner versions, parser/CPU exhaustion, source/archive omissions,
  single-account local key exposure, DB retention and host trust. Restrict to
  controlled lab repositories until these are resolved; no public multi-tenant use.
