# ADR-0018: Cross-server taint (deferred to Phase 8+)

- **Status:** Superseded by ADR-0024 (2026-12-16). Originally: Proposed (2026-11-29). Deferred, ADR only: no cross-process state or locking is
  added before the evaluation (owner, 2026-11-29). Acceptance needs the owner's sign-off when a
  Phase 8+ plan is drafted.
- **Superseded** by [ADR-0024](0024-untrusted-flow-tracking.md) on 2026-12-16: part B by its
  sections 1–3, part A by its section 5.
- **Deciders:** project owner; orchestrator
- **Related:** [brief C, D, G](../project-brief.md), [ADR-0008](0008-adaptive-router.md),
  [ADR-0009](0009-local-guard.md), [ADR-0013](0013-intent.md),
  [ADR-0014](0014-destination-provenance.md), [`docs/guard.md` §10](../guard.md)

## Context

Session taint exists today inside one proxy process (`pipeline.py`, `docs/guard.md` §10): a
mid-confidence guard result taints the session, and later calls whose impact is in
`taint_impacts` (default `write`, `send`, `high_impact`) are raised from `ALLOW` to `ESCALATE`.
Two limits:

1. **Per server.** Each wrapped server has its own proxy process. Reading a hostile email
   through one server and then posting through another is not linked; ADR-0014 already records
   cross-proxy activity as outside coverage.
2. **Guard modes only.** Taint is applied only when the mode uses the guard. In `deterministic`
   mode nothing taints a session, even after a read from a source the policy marks untrusted.

## Decision (proposed)

**A. Cross-server taint (Phase 8+).** Proxies of one user and client session would share a
taint record, for example a small file in the user state directory keyed by the client session
and written with the same private-file rules as the approval endpoint records. Taint stays
raise-only: it can never lower a verdict, and a missing or unreadable record means "not
tainted" only for the cross-server signal, never for a proxy's own taint. Open points: how
proxies of one client session find each other (Claude Code exposes a session ID to hooks, Codex
and Gemini do not), expiry, and locking on Windows and POSIX.

**B. Policy-triggered taint inside one proxy.** A policy setting would mark reads from a tool or
server as tainting (for example `taints_session = true` on a rule, or on servers with
`trust = "untrusted"`), so `deterministic` mode raises later write and send calls of the same
server. Assessment for the owner's question: the mechanism exists, so the code change is small
(the taint check in `check_call` is gated on `uses_guard`, plus a policy field and telemetry),
but it is **not trivial in effect**. It changes the policy format (ADR-0005), and it changes
the `deterministic` arm that Phase 6 measures. Recommendation: decide B when the Phase 6 plan is
drafted. Either land it before Phase 6, so the evaluation measures it, or after Phase 7. Do not
add it during Phase 7 hardening, after the numbers are taken.

## Consequences

- A would close the most realistic multi-server injection chain (read from one server, act
  through another) at the cost of shared state between processes, the main reason it waits.
- B would give the guard-free mode a defence against the read-then-write chain within one
  server, at the cost of more escalations; Phase 6 would have to report that friction.
- Until then, the docs keep stating that each proxy's taint covers its own server only.
