# ADR-0004: Decision model, combination rule and fail-closed behaviour

- **Status:** Accepted (2026-11-06)
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) capabilities B, D, E and H; [`../architecture/overview.md`](../architecture/overview.md) sections 3 and 6; [ADR-0005](0005-policy-file-format.md); [`../plans/phase-1.md`](../archive/plans/phase-1.md)

## Context

The policy, pinning, router, guard and approval layers each produce decisions, and the brief requires a fixed relationship between them:
- deterministic authorization is authoritative;
- the guard may never override it;
- an escalation that can't be completed securely must deny.

Phase 1 implements the policy, pinning and telemetry layers. Phases 3 and 4 add the guard, router and approver. They all need one shared vocabulary, defined before parallel work starts, so that independently built components agree. The evaluation harness (Phase 6) must reuse the same decision logic, so the model must not depend on MCP transport types.

## Decision

We will define the shared vocabulary in `src/mcp_security_proxy/core/`, which imports nothing else from the package and never imports the MCP SDK.

1. **Ordered enums.**
   - `ImpactClass`: `read < write < send < high_impact`.
   - `Verdict`: `allow < escalate < block`.
   - `TrustStatus`: `pinned | new | changed`.

   Ordering goes through each member's `rank`, never through string comparison, which would be alphabetical.

2. **Combination rule: most restrictive wins.** `combine_verdicts` is the maximum by rank. It is the only sanctioned way to merge verdicts from several rules or layers. Because it's a maximum, adding a layer can never make a decision less restrictive.

3. **Layer authority.**
   - A guard or router can only *raise* a verdict.
   - An approver is consulted only for `escalate`. It can turn `escalate` into `allow` (approved) or `block` (anything else), and it can never touch a `block`.
   - Untrusted server hints can only raise impact.

4. **Fail closed.** The pipeline returns `block` in each of these cases:
   - `escalate` with no approver (`escalation.unavailable`);
   - any approval outcome other than `approved`;
   - any exception from a layer (`pipeline.internal_error`);
   - any failure to build or emit the decision's telemetry event (`pipeline.internal_error`). Every permitted action must have an audit record. *Amended 2026-11-06 after review P1-08, by owner decision.*

   Each decision gets exactly one emission attempt. When it fails, no replacement event is attempted, because the sink is presumed broken; that is the only exception to "one event per decision".

5. **Reasons.** Every `Decision` carries at least one `Reason`.
   - `code` is a stable dotted identifier (`<layer>.<name>`, e.g. `policy.unknown_tool`, `pinning.changed`). Tests and evaluation match on codes.
   - `message` is a fixed template and must never echo tool content, descriptions, argument values or intent.

6. **Telemetry schema.** `SecurityEvent` (schema version 1) records:
   - decision metadata;
   - reason codes;
   - impact, trust and latency;
   - guard invocation count;
   - an optional `ContentDigest` (length and SHA-256).

   *Amended 2026-11-13 (Phase 2, F1):* a second optional digest, `structured_content`, covers a result's structured output: the length in characters and SHA-256 of the UTF-8 bytes of `core.lenient_json(structured)` (canonical: sorted keys, compact separators, no ASCII escaping; NaN and Infinity allowed only as a fallback), taken from the upstream result as received. **Versioning rule:** adding an optional field does not change the schema version; readers must come from the same release, because unknown fields are forbidden and older code rejects newer events.

   It has no dedicated field for raw payloads (arguments, descriptions, result text, intent); content appears only as a digest. Identity metadata (server ID, tool name, session ID) is kept as given, so it is free text that originates from the server or client. Phase 2 must validate and bound these identifiers at the transport boundary.

7. **Interfaces.**
   - `Policy`, `IdentityStore`, `EventSink` and `Router` are synchronous.
   - `Guard` and `Approver` are `async`, because inference and human approval are slow. Pipeline methods are therefore `async`.
   - `Guard`, `Router`, `Approver` and their result types are **provisional**: Phase 1 exercises them only through test fakes.

   *Amended 2026-11-19 (Phase 4, [ADR-0011](0011-approval.md), accepted 2026-11-20):* `Approver` is final:
   `request(subject, ctx, channel) -> ApprovalResult`, with a closed `EscalationCode` and a new
   `pending` outcome that blocks the request being decided. §3 still holds: only an approval
   whose basis equals the re-checked call's basis turns `escalate` into `allow`. `IntentSource`
   is added and may only raise a verdict ([ADR-0013](0013-intent.md)).

8. **Tool identity.** `ToolDescriptor.fingerprint()` is the SHA-256 of canonical JSON (sorted keys, compact separators) over every field except `server_id`, which is the pin-store key.

## Consequences

- The pipeline and policy engine can be built in parallel against the protocols and tested with fakes.
- The invariants become simple properties to test: "no layer output turns a policy `block` into `allow`", "`escalate` without an approver gives `block`", "any exception gives `block`".
- Changing a core model or protocol affects every component. Only the orchestrator may change `core/`, and only through an ADR update.
- `rank`-based ordering is less convenient than operators, but it avoids the alphabetical `StrEnum` comparison trap.
- **Revisit when:** the provisional `Guard`, `Router` and `Approver` shapes are implemented in Phases 3 and 4. They are refined then, by amending this ADR.
