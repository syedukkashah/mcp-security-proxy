# ADR-0008: Adaptive router decision table

- **Status:** Proposed (2026-11-14, revision 3); awaits the owner's review of the Phase 3 plan
  and open question 1
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) §3 D (D1–D3);
  [ADR-0009](0009-local-guard.md); [`../plans/phase-3.md`](../plans/phase-3.md) §4.11

## Context

In `adaptive` mode a deterministic router decides whether guard inference is needed (brief D1),
so guard calls drop where that is safe (D2) without weakening deterministic authorization (D3).
The owner's reviews removed the "no reachable SEND tool" skip (one proxy cannot see the
agent's other tools) and rejected "no prose" as a safety test.

## Decision

The router is a pure function `Router.route(RouteRequest) -> RouteDecision` in `router/`,
importing only `core`: no I/O, no model, no logging of text.

**Precedence before the router** (pipeline, both guard modes): policy and trust → content with
no text at all is `not_inspected` → a valid cache entry for the exact candidate, category and
detector configuration is a `cache_hit` → `always` runs the guard; `adaptive` consults the table
below. A valid cache hit satisfies any forced-inspection rule, because its key covers the exact
content and detector configuration.

**Table** (first match wins; each decision has a fixed `router.*` reason code):

| # | Condition | Action | Reason code |
|---|---|---|---|
| 1 | `category` is `tool_metadata` | `RUN_GUARD` | `router.metadata` |
| 2 | a **strong indicator** fires: bidirectional override or isolate controls (U+202A–U+202E, U+2066–U+2069); chat role or system markers (for example `<\|im_start\|>`, `[INST]`, `<<SYS>>`, `System:` at line start) | `ESCALATE` | `router.strong_indicator` |
| 3 | an **indicator** fires: zero-width characters outside emoji sequences; override or instruction phrases aimed at the assistant; base64 or hex runs of at least 64 characters; URLs or email addresses when `impact` is `send` or `high_impact` | `RUN_GUARD` | `router.indicator` |
| 4 | `tool_trust` is `new`, `changed` or unknown | `RUN_GUARD` | `router.tool_not_pinned` |
| 5 | `server_trusted` is true | `SKIP_GUARD` | `router.trusted_server` |
| 6 | otherwise | `RUN_GUARD` | `router.default` |

- `ESCALATE` means: run the guard and apply the mid-confidence floor (marked release plus
  session taint unless the score reaches `high`, ADR-0009 §12).
- `SKIP_GUARD` content is recorded as `not_inspected`, never as benign.
- Indicator detectors are deterministic and bounded in time (linear scans, no backtracking
  regexes on untrusted text), with NFKC normalization for phrase matching, and tested
  table-driven with positive, negative and near-miss cases.
- `intent_present` is accepted but unused until Phase 4; it can never cause a skip.

## Open questions

1. **Savings on untrusted servers.** With rule 6, `adaptive` saves calls only through trusted
   servers; cache hits and text-free content save calls in both modes. On an untrusted server
   `adaptive` behaves like `always`. A further skip (for example very short or letter-free
   text) would save more but resembles the "no prose" heuristic the review rejected. The owner
   decides; the default is no such rule.

## Consequences

- `adaptive` never skips content because of its wording, so avoiding indicators does not avoid
  the guard; indicators only add inspection or escalation.
- Savings depend on how many servers the policy marks trusted; the pilot reports router skips
  and cache hits separately, as measured.
- Revisit after Phase 6 measures indicator precision, or when Phase 4 adds intent context.
