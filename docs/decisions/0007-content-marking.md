# ADR-0007: Content marking of untrusted tool results

- **Status:** Accepted (2026-11-13)
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) H2 ("lightweight deterministic
  controls and content marking"); [ADR-0006](0006-mcp-transport-surface.md);
  [`../plans/phase-2.md`](../archive/plans/phase-2.md)

## Context

The `deterministic` defense configuration combines policy with **content marking**: tool output
is delimited and labelled as untrusted data before the agent sees it ("spotlighting"), so the
model has a chance to treat embedded instructions as data. Marking is a prompt-level
mitigation. A model may ignore it, and it gives no guarantee.

A naive fixed delimiter can be forged: tool output that contains the closing marker can appear
to end the untrusted region and continue as if it came from somewhere else.

## Decision

We will implement marking as a pure function module `src/mcp_security_proxy/marking.py`, which
imports only `core` and is reusable by the Phase 6 evaluation harness.

- **Interface:** a class implementing the `core.ResultMarker` protocol,
  `marker(result, *, server_id, tool_name) -> ToolResult`, constructed once per session with a
  boundary token. A factory creates the token with `secrets.token_hex(8)` (16 lowercase hex
  characters); tests may pass a fixed token.
- **Format.** Each text item's text becomes:
  ```
  [untrusted tool output | server=<server_id> | tool=<tool_name> | boundary=<token>]
  <original text>
  [end untrusted tool output | boundary=<token>]
  ```
  `server_id` and `tool_name` are already validated identifiers (ADR-0006), so they cannot
  inject markup.
- **Collision.** If any text item contains the session token, every text item in that result is
  replaced with the fixed text
  `[untrusted tool output withheld: it contained this session's content-marking boundary]`,
  itself wrapped in the markers. Forging the boundary can only remove content, never escape the
  marking. No content is logged.
- **Scope.** Text items are marked, and so are `resource` items that carry text (embedded text
  resources), which the agent reads like text (*amended 2026-11-13, P2-06 review*). Both take
  part in the collision check. Images, audio, blob resources and links pass unchanged.
  The marker itself leaves `structured` untouched. *Amended 2026-11-13 (P2-08 finding F1):*
  Claude Code shows `structuredContent` to the model, which would bypass marking, so in
  `deterministic` mode the transport converts structured output to a text item and drops
  `structuredContent` before the marker runs (ADR-0006 §4–§5). Everything the model sees from a
  tool in that mode is therefore marked; clients lose typed structured output there. *F1
  refinement:* structured data that no text item repeats is appended as a marked text item
  (capped at 50,000 characters), so it is marked rather than lost.
- **One collision check.** `would_withhold(result)` is the marker's single collision check:
  `__call__` uses it, and the transport calls it on the exact result it will send (after the
  structured part was appended and capped), so the event's
  `result.marking_collision_withheld` code always matches what happened. Appended JSON is
  attacker-controlled text and takes part in the check.
- **Order.** *Amended 2026-11-13 (P2-09 m4):* the transport marks and rebuilds before
  `check_result`, and passes `check_result` the upstream result as received, so the event's
  content digest still identifies the upstream's original text and every result has exactly one
  event (ADR-0006 §5). The marked result is sent only on `ALLOW`.
- **Non-text blocks.** *Amended 2026-11-13 (P2-09 M1):* resource links and `text/*` blobs are
  turned into text and marked; MIME types and URIs of other blocks are bounded (ADR-0006 §5).
  This corrects the claim above that everything the model sees from a tool is marked: it holds
  for text after this amendment, except bounded URIs and binary image and audio data.
- `is_error` and `call_id` are preserved.

## Consequences

- Marking is deterministic and testable (Hypothesis properties: every marked text begins with the
  opening marker and ends with the closing marker for the session token; no input can produce an
  unmarked text item).
- The token is per session, not per result, so an attacker who sees one marked result in a
  session (for example through a tool that echoes its input) could learn the token. The collision
  rule limits the damage to removing content. A per-result token is a possible later hardening
  step.
- Marked results are longer, which counts against client output limits (Claude Code's
  default is 25,000 tokens, S3).
- Phase 3 can measure whether marking alone changes attack success, since `none` and
  `deterministic` differ only in policy and marking.
