# ADR-0015: Interim terminal-only compatibility for the tested Claude deployment

- **Status:** Accepted by the owner, 2026-11-23; mechanical recording delegated by the
  orchestrator under task `task_a61932dcabd8`.
- **Deciders:** project owner; orchestrator. Architectural ownership remains with the orchestrator.
- **Narrowly supersedes:** [ADR-0011](0011-approval.md) sections 4, 6 and 8 only insofar as
  advertised form capability was sufficient to describe this deployment as supported.
  Complete disclosure and all approval invariants remain mandatory.
- **Related:** [brief E2/E3](../project-brief.md#e-approval-and-escalation),
  [ADR-0012](0012-terminal-approval.md), [ADR-0014](0014-destination-provenance.md),
  [Phase 4 exit criteria](../archive/plans/phase-4.md#7-exit-criteria),
  [dated evidence and checks](../archive/worklogs/phase-4/P4-display-compatibility.md).

## Context

The owner/coordinator reported an isolated Claude Code 2.1.330 smoke against frozen candidate
`b7336c78da73c0af96ff5562d160585a29931269`. The form showed the code/server and a clipped
instruction, with a `(+10 more lines)` marker. Tool, impact, reasons, descriptor fingerprint,
arguments and the end marker were hidden. Ctrl+O exposed tool arguments, not the missing
server-owned disclosure. Correct-code actions executed; wrong-code and close/Esc denied.
These outcomes do not establish informed disclosure. **Complete in-chat form display failed**;
the failed result is retained, not converted into a pass by this decision.

The coordinator separately reported one terminal-approved upstream execution with
`in_chat = false`. Full terminal subject/provenance-evidence visibility, unavailable-terminal
denial and named/unnamed hook-reason observations still need their native acceptance record;
this documentation worker did not perform those observations.

Downstream `approval_channel = input_required` identifies the modern 2026-07-28 path with the
installed SDK registry. The upstream fixture independently negotiated 2025-11-25; that does
not identify Claude's downstream protocol. Installed binary version 2.1.330 is known separately;
actual wire `clientInfo` name/version is unavailable in existing safe events/fixtures.

The installed MCP/mcp-types 2.3.0 public source exposes optional
`ServerSession.client_params` (`mcp/server/session.py:65`). Modern requests carry capabilities
per request; `Connection.from_envelope` (`mcp/server/connection.py:260`) synthesizes client
params when valid identity and capabilities are supplied. The modern wire type
(`mcp_types/_v2026_07_28/__init__.py:2822`) describes identity as optional, self-reported and
unsuitable for security decisions. No handshake-capability substitution or version guard is
justified. The form request/result API provides message/schema and action/content, with no
complete-rendering attestation. The proxy's 16,384-character message and 4,096-character value
limits bound serialization, not actual UI visibility.

The [open firsthand upstream issue #102766](https://github.com/anthropics/claude-code/issues/102766),
read 2026-11-23, reports three-line truncation, long-line clipping, field-title/description
limits and Ctrl+O exposing tool arguments only. It corroborates the symptom; it does not prove
the cause of this local defect or establish a fixed version.

On 2026-11-23, responding to the concrete terminal-only proposal, the owner approved:

> for now, yes. Keep in memory that a lot of my decisions are based towards the final UX, i
> would like ease of use, conenience and security to be emphasised so even a layman who has
> programming experience but hasn't used a proxy before to feel like it's smooth integration
> with his desktop app agents/llms

## Decision

Support this tested deployment temporarily through existing explicit policy settings:

```toml
[approval]
mode = "terminal-only"
in_chat = false
terminal = true
runtime_downgrade = "deny"
```

The explicit channel fields survive preset selection. Operators validate their policy, select
the pending entry with `mcp-security-proxy approve`, read the complete escaped subject through
the end of its bounded pages, confirm once, then repeat the exact call in the same session.
Unavailable, incomplete or expired terminal approval denies. There is no clipped-form
alternative, automatic weakening, or automatic second question after a declined/failed answer.
Tool arguments cannot replace server-owned reasons or provenance evidence.

This is a support/configuration decision, not automatic client detection. Source form support
remains for other deployments conditional on actual complete rendering being verified. Unknown
or unverified rendering is not evidence of safe form support; use terminal-only or keep
approval off. No future/newer binary is presumed fixed, and no self-reported `clientInfo`
security decision is introduced. Shortening, flattening or relocating disclosure does not
prove completeness. A callback or typed code proves neither human presence nor informed consent.

The owner-approved Phase 4 manual accommodation substitutes complete terminal disclosure and
unavailable-terminal denial for the failed complete-form display on this deployment. Preserve
the already observed correct-code and wrong-code/closed-form results, verify terminal single
use and named/unnamed hook reasons, and record unobserved full-subject/evidence visibility
honestly. CI fixture coverage of both eras and every security invariant stays mandatory.
This adds no physical Linux, resizing or model-context acceptance gate.

Policy remains authoritative; intent/provenance only raise protection. Retain one merged
question and shared prompt budget, complete bounded escaped display, fresh single-use
evidence-bound consent, mode-revision invalidation, fail-closed behavior and local-first
operation. ADR-0012's channel protections and same-user residual risk remain in force.
Brief E2/E3, source, interfaces, policy schema and optional-approval defaults do not change.

## Consequences

The extra terminal and exact-call retry cost convenience. This is an interim accommodation,
not the intended final UX. Ease of use, convenience and security together should guide smooth
desktop-agent/LLM integration for programmers who are new to proxies. Revisit support after
complete rendering is safely verified or separately approved UI work. This decision establishes
no native-integration feasibility and authorizes no desktop popup, configuration app, installer,
onboarding framework, cloud broker, new dependency or Phase 5 work.

Waiting for an upstream fix would leave the original form gate open. An identity/version guard
cannot reliably cover the observed deployment with the available evidence. The chosen settings
provide an existing local path without claiming a complete-form fix. Remaining native smoke,
the final independent Astra whole-phase review, owner merge and G4 remain separate gates;
this decision does not close Phase 4.
