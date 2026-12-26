# ADR-001 — Modular core first

Status: accepted for MVP.

Context: a semester project must demonstrate original policy and orchestration
engineering while remaining executable and testable without cloud costs.

Decision: a pure Python domain core and CLI first, followed by FastAPI/PostgreSQL and
isolated asynchronous workers. Keep scanner adapters independent from policy and
UI. Never execute arbitrary repository content in the control plane.

Alternatives: a separate microservice for each scanner increases deployment burden
and network trust boundaries without helping the MVP. A single CI workflow alone
does not satisfy the reusable multi-repository platform objective.

Consequences: deterministic tests and local operation now; tenant state, API,
worker isolation and authenticated evidence remain explicit future milestones.
