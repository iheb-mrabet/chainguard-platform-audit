# ChainGuard Cloud — SaaS evolution

Status: target architecture and staged migration from the validated v0.6.0
single-tenant release. The v0.7 AI advisor is independently gated; the hosted
control plane below is not yet a deployed multi-tenant service.

## Identity and onboarding

1. GitHub App user authorization (web flow, state, PKCE, exact registered callback)
   establishes the user's immutable GitHub account ID. An opaque, expiring,
   server-side session uses Secure, HttpOnly, SameSite cookies and CSRF protection.
2. The user selects a personal or organization workspace. Membership and role
   checks are resolved server-side, never accepted from a request body.
3. The user installs the GitHub App and selects repositories on GitHub itself.
   The installation callback is an untrusted hint, not authorization.
4. The server verifies installation and repository IDs with the authenticated
   user's GitHub access token. Only appropriately authorized administrators can
   enroll repositories. Use immutable IDs and current membership, not mutable
   login names, repository strings, or installation IDs supplied by the browser.
5. The GitHub App's worker-side installation token is minted for a single
   enrolled repository and minimal permissions. It expires; the signing key
   stays outside the web frontend. No personal access token or .pem upload by
   individual developers.
6. Signed push, pull-request and installation lifecycle webhooks drive
   exact-commit scan jobs. Deduplicate deliveries, reconcile authorization
   regularly, revoke access on uninstall/repository removal, and reject
   untrusted fork PRs until explicitly supported. Keep polling as recovery only.

## Control plane, workers and release controls

Target PostgreSQL with tenant-scoped schema, constraints and row-level
security; explicit tenant IDs on repositories, scans, findings, policy versions,
audit events, and AI advisory records. Require a tenant context on every query;
test cross-tenant ID substitution, missing context, role escalation and revocation.
Use Redis-backed durable asynchronous work with idempotent jobs, bounded retries,
leases and per-tenant concurrency/size quotas. Redis is not the audit record.
Object storage uses scoped access and retention limits; worker sandboxes never
execute source repository code. Separate GitHub credentials, signing service,
web/API, scan workers and outbound-only AI provider gateway.

CI checks are specific to enrolled repositories. A required check is enforced
only after the repository administrator configures a supported branch ruleset.
Protected default branches use immutable SHA, approved scanner configuration
and separately verified image/SBOM/provenance evidence. Runtime deployment
policy remains separate from source analysis.

## AI where it adds value: evidence-to-remediation

Input: signed assessment, normalized findings, opaque occurrence groups and
dependency metadata. AI correlates related findings, produces reviewable ordered
work items and verification instructions, and identifies uncertainty. AI output
is separately stored, evidence-hash-bound and validated against provided IDs;
severity-driven priority cannot be lowered, findings cannot be omitted, and the
deterministic security verdict cannot be altered. A failed AI request cannot
interrupt ordinary scanning or turn a denial into an approval.

Next, with repository-specific operator opt-in, a minimal code context retriever
can provide the exact affected functions to a model for a small suggested patch.
No secrets, unrestricted repository upload, agent shell, external tools or
automatic merge. Patch text is untrusted, validated and reviewed in a separate
PR; test and rescan the resulting new commit. Only fresh independent scanner
evidence can change an ALLOW/DENY decision. AI never grants deployment
authorization. Runtime exploitability is not inferred as fact without evidence.

## Delivery sequence

- v0.7: advisory remediation from signed source evidence (implemented behind
  explicit consent and provider configuration; actual provider validation awaits
  a configured API credential).
- SaaS identity and onboarding: OAuth registration, personal/organization
  workspaces, session and membership controls, verified installation mapping.
- Tenant-safe storage, queue and signed webhook migration with two-tenant
  isolation tests, OAuth callback tests and lifecycle/revocation tests.
- Hosted HTTPS staging deployment and operational controls: backup/restore,
  monitoring, rate limits, secret management, worker isolation and review.
- AI context/patch work items only after the tenant and repository access
  boundaries have been validated.

References: GitHub App user authorization and installation authentication
(official GitHub documentation); OpenAI Responses structured outputs
(official OpenAI developer documentation). API usage requires separate
configuration, and redacted metadata is still customer data.

## Implementation milestone

See [SaaS control plane](saas-control-plane.md) for the PostgreSQL onboarding implementation and remaining deployment gates.
