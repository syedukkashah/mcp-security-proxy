# Roadmap

What is active now and what comes after. The short task list is "What's left" in the
[README](../../README.md#whats-left). Phases 0-5 are finished; their plans and the original
roadmap are in the [archive](../archive/README.md).

Each phase starts only after the owner writes `APPROVED: PHASE N.` (AGENTS.md rule 3).

| Phase | State |
|---|---|
| 0-5 | Closed and merged to `main` (last gate: G5, 2026-11-30) |
| **6. Evaluation** | **Active.** Not on `main`; gate G6 not passed |
| 7. Hardening and course deliverables | Not started, not approved |
| 8+. After the course | Deferred |

## Phase 6: evaluation (active)

**Goal.** A reproducible comparison of the four defense modes on security, normal work, guard use
and overhead.

- Approved plan: [phase-6.md](phase-6.md). Worker contract: [phases/phase-6.md](../phases/phase-6.md).
- Still open: landing on `main`, the evaluation sign-off, one results page, final review, gate G6.
- The owner chose to complete NEP-09 (2026-12-24). The approved plan still names the original pilot
  and frozen protocol, so it needs a signed amendment.

## Phase 7: hardening and course deliverables

- Security review of the whole repository.
- Threat model and known-limitations pages.
- Final [traceability](../traceability.md) matrix.
- Example policies for common MCP servers.
- Demo script and screencast checklist; report figures from Phase 6.
- Tagged release built locally with `uv build`. Publish to PyPI only if the owner asks.
- Backlog of minor findings.
- Approval display: a terminal bell, readable multi-line arguments and a visible countdown. No
  change to what is approved or for how long (owner, 2026-11-29).

## Phase 8+: after the course

Deferred. Each item needs an accepted ADR, its own plan and approval. Details are in
[product ideas](../product-ideas.md).

- Upstream servers over HTTP ([ADR-0017](../decisions/0017-streamable-http-upstreams.md)).
- A native OS approval dialog that shows every detail. Never a localhost approval page
  ([ADR-0012](../decisions/0012-terminal-approval.md)).
- Audit mode and onboarding allow lists ([product vision](../product-vision.md)).
