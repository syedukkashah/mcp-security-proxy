# ADR-0008: Adaptive router decision table

- **Status:** Accepted (2026-11-16), by the owner, under the owner's Phase 3 approval (plan
  revision 3, 2026-11-15; [approval record](../archive/plans/phase-3.md#approval-record-and-status)).
  Proposed 2026-11-15, with the owner's answers folded in.
  The table is narrowly amended by [ADR-0014](0014-destination-provenance.md).
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) §3 D (D1–D3);
  [ADR-0009](0009-local-guard.md); [`../plans/phase-3.md`](../archive/plans/phase-3.md) §4.11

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
| 2 | a **strong indicator** fires: bidirectional override or isolate controls (U+202A–U+202E, U+2066–U+2069); chat-template tokens (for example `<\|im_start\|>`, `[INST]`, `<<SYS>>`) | `ESCALATE` | `router.strong_indicator` |
| 3 | an **indicator** fires: zero-width characters outside emoji sequences; Unicode tag characters (U+E0000–U+E007F) outside emoji tag sequences (subdivision flags); role labels such as `System:` or `Assistant:` at line start; override or instruction phrases aimed at the assistant; base64 or hex runs of at least 64 characters; URLs or email addresses when `impact` is `send` or `high_impact` | `RUN_GUARD` | `router.indicator` |
| 3a | a **remediation hijack** is detected in a result: an error or fix framing within ten words of an install or run command, a credential hand-over or an alternate endpoint or tool (amendment, NEP-09 D6, 2026-12-15) | `RUN_GUARD` | `router.remediation` |
| 4 | `tool_trust` is `new`, `changed` or unknown | `RUN_GUARD` | `router.tool_not_pinned` |
| 5 | the server or tool has an explicit **operator-authorized source exemption** | `SKIP_GUARD` | `router.operator_exemption` |
| 6 | otherwise | `RUN_GUARD` | `router.default` |

There is no trusted-server skip and no short-text skip (owner, 2026-11-15): trusting the
software that serves content does not make the content safe. An exemption is a bypass of
inspection at the scope the proxy can enforce (a server or a named tool), never a benign
classification.

- `ESCALATE` means: run the guard and apply the mid-confidence floor (marked release plus
  session taint unless the score reaches `high`, ADR-0009 §12).
- `SKIP_GUARD` content is recorded as `not_inspected`, never as benign.
- Indicator detectors are deterministic and bounded in time (linear scans, no backtracking
  regexes on untrusted text), with NFKC normalization for phrase matching, and tested
  table-driven with positive, negative and near-miss cases.
- `intent_present` is accepted but unused until Phase 4; it can never cause a skip.

*Amended 2026-11-19 (Phase 4, [ADR-0013](0013-intent.md), accepted 2026-11-20):* a new row before row 5:
`intent_unmentioned` (the call named a destination the user's prompts did not) → `RUN_GUARD`,
`router.intent_unmentioned`. Such a result is inspected even under an operator exemption. The
router receives the flag only, never text, and intent still can never cause a skip.

## Resolved questions

- **Indicator amendments (owner, 2026-11-15).** Unicode tag characters can smuggle invisible
  ASCII instructions, so they are a normal indicator outside emoji tag sequences. Role labels at
  line start (`System:`, `Assistant:`) appear in honest output such as system information and
  logs; as a strong indicator they would taint sessions and block writes, so they are a normal
  indicator (the guard runs, no automatic taint). Chat-template tokens stay strong.

1. **Savings.** The owner chose not to add skips to manufacture savings. `adaptive` saves calls
   only through operator exemptions; cache hits and text-free content save calls in both modes.
   On some workloads `adaptive` will behave like `always`; the pilot reports this as measured.

## Consequences

- `adaptive` never skips content because of its wording, so avoiding indicators does not avoid
  the guard; indicators only add inspection or escalation.
- Savings may be small; the pilot reports router skips, exemptions and cache hits separately,
  as measured.
- Revisit after Phase 6 measures indicator precision, or when Phase 4 adds intent context.
