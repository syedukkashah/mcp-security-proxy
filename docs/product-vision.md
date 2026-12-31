# Product vision

> Owner's direction of 2026-11-29. It guides priorities, wording and later phases. It does not
> add requirements: [`project-brief.md`](project-brief.md) stays the single source of truth and
> wins on any conflict, and design changes still need an ADR and the owner's sign-off
> (AGENTS.md rule 11). Items for later phases are **planned**, not implemented.
>
> **Scope note, 2026-12-24:** the current focus is protecting weaker models; see the
> [README](../README.md#how-the-scope-pivoted). The desktop and non-technical-user items below are
> parked.

## Positioning

A local, open-source, auditable, fail-closed security proxy for MCP-enabled desktop apps and
CLI coding agents: Claude Desktop (local servers), Claude Code, Codex CLI and Gemini CLI, on
Windows and Linux. It reduces indirect prompt-injection risk for the MCP traffic routed through
it. It is a research prototype: no formal guarantees, and no figure is quoted until Phase 6 has
measured it.

## Who it is for

- **Everyday desktop users** who connect an assistant to their email, files and chat, and want
  a setup they can finish in minutes (onboarding is Phase 5).
- **Developers** who run one or more coding agents and want one auditable policy and audit
  trail across them.

## The workflows that matter most

Servers that bring untrusted outside content into the agent carry the most risk: email (incoming
mail), file storage such as Google Drive (shared documents), issue trackers such as GitHub
(public issues and pull requests), team chat such as Slack, web fetch, and the local filesystem.
Phase 6 evaluates these with fixture servers, and Phase 7 ships opt-in example policies for them.

## How it should feel

- **Low friction, without unsafe defaults.** The intended steady state: reads flow, and a human
  is asked only when an action crosses a side-effect boundary (sending outside, sharing
  publicly, merging, deleting) or follows an untrusted read (taint). Out of the box, `protect`
  stays deny-by-default with no allow rules (ADR-0005); users get to the low-friction state by
  copying an example policy built around destinations and arguments (trusted recipient domains,
  approved channels, sharing scopes, blocked secret paths), never around tool-name heuristics.
- **Two approval surfaces, one core.** In-chat and out-of-band approval share the same
  single-use, exact-call, fail-closed core, and both show complete arguments and reasons before
  approval (ADR-0011, ADR-0015). Through Phase 7 the terminal approver is primary. Later: a
  native OS dialog; never a localhost web page (ADR-0012 note of 2026-11-29).
- **Honest about its boundary.** Only MCP traffic routed through the local proxy is protected.
  Connectors hosted by the agent's vendor (for example inside claude.ai or ChatGPT) never reach
  the user's machine and are not covered; `discover` and `status` say so.

## Invariants that do not change

Policy is authoritative (guard, intent and taint only tighten); escalation fails closed;
approvals are single-use and bound to the exact call; no prompt text is stored; telemetry holds
IDs, verdicts and reason codes, never content; no cloud or external inference APIs.

## Phases

- **5:** onboarding for all four clients (Claude Desktop after its spike, P5-00s2).
- **6:** matched-arm evaluation of the four modes on the workflows above.
- **7:** hardening, terminal approval UX (bell, readable arguments, countdown), example
  policies, course deliverables.
- **8+ (planned, each needs an ADR):** Streamable HTTP upstreams (ADR-0017); native OS approval
  dialog; compact in-chat summary with full disclosure reachable; guided setup of vetted local
  email and file-storage servers (candidates named by the owner, to be evaluated: Google's
  Workspace MCP tooling and `taylorwilsdon/google_workspace_mcp`); cross-server taint for the guard. A shared untrusted-content marker already exists
  ([ADR-0024](decisions/0024-untrusted-flow-tracking.md), which replaced ADR-0018).

## From deny-by-default to low friction (direction for Phase 8+)

"Reads flow silently" and "no allow rules by default" pull against each other: with the starter
policy, every tool of a newly protected server asks for terminal approval until the user adopts
a policy. A server's own read-only hints cannot be trusted to allow calls, because a hostile
server could mislabel a send tool as read-only. Owner's direction (2026-11-29), to be recorded
in the Phase 8+ non-technical-user ADR: `protect` offers the matching example policy (with a
diff to review) for servers it recognises, and an explicit per-tool allow checklist for the
rest, where `readOnlyHint` is only an informational label and unchecked tools stay denied. A
proposed audit (dry-run) mode would let a cautious user see what would have been blocked or
escalated, from content-free events, before enforcing.
