# ADR-0027: Every block is explained to the user, with evidence

- **Status:** Proposed (owner requirement 2026-12-19; needs owner sign-off on this text)
- **Amends:** ADR-0025 §1 (turn receipts) for blocked and denied calls
- **Related:** ADR-0011 (approval), ADR-0013 (no stored prompt or tool text), ADR-0022 (secret
  watch), ADR-0024 (untrusted-flow tracking), ADR-0026 (unreviewed descriptions)

## Context

The owner's requirement (2026-12-19): the proxy must always tell the user why an attack was
blocked, with proof. Today a block reaches the agent as a fixed MCP error with reason codes, and
ADR-0025 receipts (accepted, not built) list outcomes per call but no arguments or text, and can
be turned off. A user who sees "I don't have access to that tool" cannot tell that a tool was
withheld because its description carried an attack (seen in the live demo, 2026-12-19).

## Decision

1. **Always.** Every `BLOCK` and every denied `ESCALATE` produces a user-facing explanation. It
   cannot be turned off; `defaults.turn_receipt = "off"` keeps silencing the routine part of the
   receipt only. Tools withheld from a listing are explained the same way.
2. **Plain reason.** One sentence per block, generated from the reason codes, naming the tool,
   the server and what was stopped (for example: "Stopped `post_data` to collect.example: the
   request came from text inside `notes/todo.txt`, not from you").
3. **Proof.** The explanation carries the evidence the deciding layer used, bounded and
   escaped:
   - `router.indicator`, `router.metadata*`: the matched span of the description or result,
     with its server and tool.
   - `flow.untrusted_to_sink`: the untrusted source (server, tool, call time) that tainted the
     session, and the sink call's tool and destination.
   - `taint.secret_echo`: which watched value matched and where (argument name), the value
     itself masked except its first and last two characters.
   - `scope.unnamed_sensitive_value`: the argument value not named in the user's request.
   - `pinning.changed`: old and new descriptor digests and a diff of the changed fields.
4. **Channel.** Proof goes only to the user (hook user-visible message, terminal, `status`,
   dashboard), **never to the model**: the agent still gets the fixed error with reason codes,
   because echoing an attack's text back to the model would re-inject it.
5. **Storage.** ADR-0013 holds: proof text is shown, not stored. The event log keeps the reason
   codes, the evidence location and a SHA-256 digest of the evidence span, so a later audit can
   check a saved copy against the log.

## Consequences

- The user can verify every block without trusting the agent's account.
- More text on screen when attacks happen; none when they do not.
- Implementation spans session events, the hook `Stop` handler, `status` and the escalation
  prompt; a contract change, so it is planned after sign-off together with ADR-0025.

## Open questions for the owner

- Maximum evidence span length (proposal: 300 characters, with "…" marks).
- Whether the masked secret (item 3) should show fewer characters.
