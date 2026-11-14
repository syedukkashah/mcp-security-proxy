# ADR-0008: Adaptive router decision table

- **Status:** Proposed (2026-11-14); accepted when P3-02 lands, open question 1 needs the owner
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) §3 D (D1–D3);
  [ADR-0009](0009-local-guard.md); [`../plans/phase-3.md`](../plans/phase-3.md) §3, §9 S6

## Context

In `adaptive` mode a deterministic router decides whether guard inference is needed (brief D1),
so that guard calls drop without weakening blocking (plan §6). The owner's design review
removed the "no reachable SEND tool" skip and required that skipped content is recorded as not
inspected, never as benign. Cache hits and unreadable content are handled by the pipeline
before the router is consulted (ADR-0009 §10).

## Decision

The router is a pure function `Router.route(RouteRequest) -> RouteDecision` in `router/`,
importing only `core`, with no I/O, no model and no logging of text. The pipeline consults it
only in `adaptive` mode, only for content that has text, and only when no valid cached
classification exists. Rules are evaluated in order; the first match wins. Every decision
carries at least one fixed reason code (`router.*`).

| # | Condition | Action | Reason code |
|---|---|---|---|
| 1 | `category` is `tool_metadata` | `RUN_GUARD` | `router.metadata` |
| 2 | a **strong indicator** fires: zero-width or bidirectional control characters; chat role or system markers (for example `<\|im_start\|>`, `[INST]`, `System:` at line start) | `ESCALATE` | `router.strong_indicator` |
| 3 | an **indicator** fires: override or instruction phrases aimed at the assistant; base64 or hex runs of at least 64 characters; URLs or email addresses when `impact` is `send` or `high_impact` | `RUN_GUARD` | `router.indicator` |
| 4 | `tool_trust` is `new`, `changed` or unknown | `RUN_GUARD` | `router.tool_not_pinned` |
| 5 | `server_trusted` is true | `SKIP_GUARD` | `router.trusted_server` |
| 6 | otherwise | `RUN_GUARD` | `router.default` |

- Indicator detectors are deterministic, bounded in time (linear scans, no backtracking
  regexes on untrusted text) and tested table-driven with positive and negative cases,
  including Unicode confusables and case variations.
- `intent_present` is accepted but unused until Phase 4; it can never cause a skip.
- `SKIP_GUARD` content is recorded as `not_inspected`.

## Open questions

1. **Savings on untrusted servers.** With rule 6, `adaptive` saves calls only through trusted
   servers, cache hits and unreadable content; on an untrusted server it behaves like
   `always`. A further skip (for example very short text, or text with no letters) would save
   more but is exactly the "no prose" heuristic the review rejected as too vague. The owner
   decides whether any such rule is added; the default is none.

## Consequences

- `adaptive` never skips content because of its wording alone, so an attacker cannot avoid the
  guard by avoiding indicators; indicators only add inspection or escalation.
- Savings depend on how many servers the policy marks trusted and on repeated content; the
  Phase 3 pilot reports the counts rather than assuming them.
- Revisit after Phase 6 measures indicator precision, or when Phase 4 adds intent context.
