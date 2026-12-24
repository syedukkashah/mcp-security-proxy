# Phase 4 plan: approval and optional intent hooks (capabilities E, G)

> **Status: complete (gate G4 passed, 2026-11-29).** Revision 2, 2026-11-19. `APPROVED: PHASE 4.`
> was given on 2026-11-19 with every section 12 recommendation accepted, except as recorded at
> the end of this file (Q11, Q17). Revision 1 was drafted by a Claude Fable 5.2 design session;
> models are now chosen per AGENTS.md rule 11. All task pull requests are merged to `main`
> (through #94, `fb2a26e`), and the owner closed the phase after the final Astra review.

Base: `ff6f5a0` (`main` @ `7f84629`, Phase 3 merged, plus its status note). Sources: brief §3 D, E, G, H, §5, §7, §9; roadmap
Phase 4 and its carry-forwards; [S3](../research/S3-client-capabilities.md) C3-C5, X3-X5,
G3-G4; [PX-01](../research/PX-01-product-ux-proposal.md) (signed off 2026-11-15);
[PX-02](../research/PX-02-detection-quality-proposal.md) (pending sign-off); ADR-0004, -0006,
-0008, -0009; the installed SDK, in
[P4-00 SDK evidence](../research/phase-4/P4-00-elicitation-sdk-evidence.md) ("SDK note" below).

Contents: 1 Objective · 2 Facts · 3 Architecture · 4 Decisions explained · 5 Work and owners ·
6 Execution order · 7 Exit criteria · 8 Risks and residual risk · 9 Out of scope ·
10 Follow-ups from Phase 3, PX-01 and PX-02 · 11 Brief amendments · 12 Owner questions.

## 1. Objective

- **E (approval).** An `ESCALATE` verdict can become a real question to the person at the
  client, in the chat where the client can show a form and in a second terminal everywhere.
  One approval permits one exact call. Every other outcome blocks, as today.
- **G (intent).** An optional hook records, locally, which destinations the user named in
  their own prompts. The proxy uses that as one more reason to ask, never as permission.

Without the new policy sections nothing changes: every `ESCALATE` is still denied
(`escalation.unavailable`), and no intent is read.

## 2. Verified facts that shape the design

From the installed SDK (`mcp` 2.3.0; read and probed 2026-11-16, details in the SDK note):

1. **There are two ways to ask, one per protocol era.** In the handshake era the proxy awaits
   `elicitation/create` inside its `tools/call` handler. In the 2026-07-28 era server-to-client
   requests do not exist: the handler returns `InputRequiredResult`, and the client sends
   `tools/call` again with the answer. Each path fails on the other era's connection.
2. **The capability is per request in the modern era.** There is no `initialize`; the
   roadmap's "declared at `initialize`" describes only the old era.
3. **A modern-era approval spans two requests,** so two `call_id`s and two `call_checked`
   events. The retry and its `requestState` are built by the client.
4. **The SDK's `requestState` sealing rejects forged state and changed arguments but accepts a
   replay** (probe). Single use must come from the proxy.
5. **A form cannot verify a secret:** string fields have length limits and no `pattern`.
6. Both paths run against the SDK's in-process client with an elicitation callback, so CI
   needs no real client.

From the repository:

7. `Approver` is provisional (ADR-0004 §7; `core/protocols.py:271-290`). It receives no
   handle to the client, so it cannot prompt as it stands.
8. `check_call` can consult the approver twice for one call, once for a policy `ESCALATE` and
   once for session taint (`pipeline.py`, taint step after `_escalate`).
9. The transport already blocks every verdict that is not `ALLOW`
   (`transport/server_side.py`, `_call_tool`), so an unanswered escalation fails closed.
10. `DecisionContext.intent` and `RouteRequest.intent_present` exist and are unused; the
    router states that intent "can never cause a skip" (ADR-0008).
11. Nothing in `src/` sets file permissions today.
12. No threat-model document exists yet; the roadmap schedules it for Phase 7.

From S3 and PX-01 (client behaviour; **not re-verified, no client was run**):

13. Claude Code shows elicitation forms and is reported to negotiate 2026-07-28 by default. A
    user-configured `Elicitation` hook can answer a form without a dialog.
14. Codex auto-accepts empty-schema forms under `never` with full access, declines non-empty
    forms under `never`, and a configured reviewer may answer. Tool timeout is 60 s.
15. Gemini CLI has no elicitation.
16. Session link for intent: Claude Code sets `CLAUDE_CODE_SESSION_ID` in a stdio server's
    environment, equal to the hook's `session_id`, drifting after `/clear` or `--continue`.
    Codex sends an undocumented `_meta.sessionId`. Gemini has no link.
17. Claude Code's `UserPromptSubmit` also fires for prompts the user did not type (subagent
    reports, scheduled tasks), adds hook stdout to the context, and allows 30 s.

## 3. Architecture

### 3.1 Components and ownership

| Package | New in Phase 4 | Imports |
|---|---|---|
| `core/` | final `Approver`, `ApprovalChannel`, `IntentSource`; settings, reason codes, event fields | nothing new |
| `escalation/` (new) | prompt text, basis digest, approval table, typed code, `DenyApprover`, `ElicitationApprover`, `TerminalApprover`, the local endpoint | `core` |
| `intent/` (new) | destination extraction, the hook entry point, the per-session store | `core` |
| `pipeline.py` | one merged escalation, re-check after the wait, the intent step | `core` |
| `transport/` | the two SDK channels behind `ApprovalChannel` | `pipeline`, SDK |
| `policy/` | optional `[approval]` and `[intent]` sections | `core` |
| `cli.py` | wiring; `approve`; `hook user-prompt` | all |

ADR-0006 stays in force: only `transport/` imports the SDK. `escalation/` never sees an SDK
type; it asks through `ApprovalChannel`, which `transport/` implements once per request.

### 3.2 Call path with approval

```text
tools/call -> policy, pin, guard tool state -> intent step -> taint step     (each may only raise)
  BLOCK    -> blocked result
  ALLOW    -> upstream (unchanged)
  ESCALATE -> basis = digest(server, tool, arguments, descriptor fingerprint, impact, reason codes)
              approver.request(...)                                          (one call, all reasons)
     handshake form : await the answer -> recompute the basis -> equal: ALLOW, else BLOCK (stale)
     modern form    : PENDING -> InputRequiredResult; the retry is checked from the start and
                      its answer is accepted only for an identical basis
     terminal       : PENDING -> fixed "approval pending" block; after `approve`, a retry with
                      an identical basis runs once
     anything else  : BLOCK
```

One `call_checked` event per `tools/call` request, as now. The two requests of a modern or
terminal approval share a random `approval_ref`.

### 3.3 Contract changes (task P4-00c; shapes are a sketch until the ADRs are accepted)

> **Implemented 2026-11-19 (P4-00c).** Final shapes are in ADR-0011 §2 and ADR-0013 §2. They
> differ from this sketch in three ways: the approver receives an `ApprovalSubject`, whose
> `basis()` lives in `core` so the pipeline can recompute it; `Decision.approval` tells the
> transport that a block is a pending question; and `IntentSource.assess(call, ctx)` returns an
> `IntentState` instead of the session's digests, so destination extraction stays in `intent/`.

- `Approver.request(decision, call, ctx, channel)` returns the outcome, a fixed reason code
  and the channel kind. `ApprovalOutcome` gains `PENDING`. Only `APPROVED` permits a call.
- `ApprovalChannel` (per request): its kind (`elicitation` or `input_required`), the answer
  this request carried, if any, and `ask(prompt)`. No channel means `UNAVAILABLE`.
- `DefensePipeline.check_call(call, ctx, *, received_at=None, channel=None)`.
- `IntentSource.mentions(ctx)` returns the session's destination digests, or nothing.
- New reason codes: `escalation.pending`, `.stale`, `.prompt_limit`, `.oversize`;
  `intent.destination_unmentioned`. New `DecisionLayer.INTENT`.
- Additive optional event fields (no schema bump, ADR-0004): `approval_outcome`,
  `approval_channel`, `approval_wait_ms`, `approval_ref`, `intent_state`.
- Policy file (ADR-0005, version stays 1, like `[guard]`):

```toml
[approval]                  # absent: every ESCALATE is denied, as in Phases 2 and 3
in_chat = true              # form with a typed code, where the client declares elicitation
terminal = true             # second-terminal `mcp-security-proxy approve`
terminal_only = []          # impact classes a form may not approve, e.g. ["high_impact"]
oversize = "terminal"       # arguments that do not fit the form: "terminal" or "truncate"
timeout_s = 120             # form wait; also how long a terminal grant stays usable
max_prompts = 20            # per session; afterwards deny

[intent]                    # absent: no intent is read
ttl_s = 43200
```

## 4. Decisions explained

Each has **Choice**, **Why** and **Tests**. ADR numbering is in 4.9.

### 4.1 One approver, two delivery paths

**Choice.** `ElicitationApprover` supports both eras through `ApprovalChannel`. Handshake:
`transport` calls `ctx.session.elicit_form(..., related_request_id=ctx.request_id)` and awaits.
Modern: the approver returns `PENDING`; `transport` returns `InputRequiredResult` with one form
request and the approval ID as `requestState`; the retry carries the answer. The capability is
read from the current request: `elicitation` present with `form`, or present and empty (the
older form-only shape). A URL-only capability counts as unsupported. `InputRequiredResult` is
never returned on a handshake connection.

**Why.** Facts 1-3. A handshake-only approver would never prompt in Claude Code if fact 13
holds. Reading the capability per request is correct in both eras.

**Tests.** Both eras end to end with the SDK client: approve, decline, cancel, no capability,
URL-only capability, a capability that differs between two requests.

### 4.2 An approval is bound to one call and used once

**Choice.** `escalation/` keeps an in-memory table per proxy process. An entry holds a random
approval ID, the basis digest (3.2), the typed code, the channel, a deadline and a state
(`pending`, `granted`, `consumed`). An answer is accepted only if the entry exists, is not
expired or consumed, and its basis equals the basis **recomputed for the request being
decided**. The entry is consumed by the first answer, right or wrong. Nothing in
`requestState` is trusted except the ID. The SDK's `RequestStateBoundary` is not used.

**Why.** Fact 4: sealing does not stop a replay, and the table gives forgery, changed-argument
and replay protection by itself. Recomputing the basis means an approval covers exactly what
the form showed: if the descriptor, the taint state or the reasons changed while the user was
reading, the call is blocked as stale and can be asked again. It also replaces the double
consultation of fact 8 with one prompt that lists every reason.

**Tests.** Retry with changed arguments, another tool, an unknown ID, an expired ID; a second
use; an answer attached to a call that was never asked; taint set during the wait; a
descriptor change during the wait; a property test that no sequence of answers yields more
upstream calls than approvals granted.

### 4.3 The form: a typed code, a fixed layout, bounded arguments

**Choice.** The schema has one required string field with fixed length and no default. The
message is a fixed template: the code first, then server, tool, impact, the fixed reason
texts, then the arguments. The code is six characters from an alphabet without look-alikes,
made with `secrets` and compared in constant time after trimming and upper-casing; one attempt.
Arguments are shown one per line, JSON-escaped, with every non-ASCII or control character as
an escape, each value and the whole message bounded. If anything had to be cut, the default is
that the form cannot approve the call (4.5 takes over, else deny with `escalation.oversize`).
There is no "always allow" and no remembered approval.

**Why.** Fact 5 and fact 14: an empty or default accept must not approve, so the proxy
compares a value the client could only get from the message. Arguments are text chosen by the
agent, possibly under an attacker's influence; a fixed layout with the code first and escaped
values keeps them from imitating the proxy's own lines or hiding a destination behind
look-alike or direction-changing characters. Approving a send whose body the user could not
read is not explicit approval (E2).

**Tests.** Accept without content, with a wrong, empty or over-long code, with extra fields;
arguments containing newlines, the template's own labels, bidirectional controls and a fake
code; oversize arguments under both settings; no argument text or code in any event or log.

### 4.4 What a form approval does not prove

**Choice.** State it, do not hide it. A correct code proves the client returned the code, not
that a person typed it. A Claude Code `Elicitation` hook or a Codex reviewer can read the
message and answer. Under Codex `approval_policy = never` a non-empty form is declined, so the
form always denies there. Gemini CLI never shows one. Operators who need more set
`terminal_only` or `in_chat = false`. Recorded in ADR-0011 (residual risk), the operator
guide's limits section, the architecture overview and §8 here; the later threat-model
document (fact 12) takes it from there.

**Why.** Brief E2 asks for "a reliable terminal interaction, if the host workflow supports
one". The form is reliable against tool output, which is the brief's threat; it is not
reliable against the user's own client configuration. Saying so lets the operator choose.

**Tests.** Tool output or tool arguments that contain an approval-looking message, a code or a
fake `input_responses` block never approve (the answer is read only from the client's
elicitation response for a pending ID).

### 4.5 Terminal channel: `mcp-security-proxy approve` (in scope)

**Choice.** In Phase 4, as PX-01 decision 1 already settled. When a call needs approval and no
form may be used, the proxy records a pending entry and returns a fixed block: approval is
pending, the user can run `approve`, the agent may then repeat the call. `approve` connects to
the proxy over a user-only local endpoint (Unix socket in a `0700` directory; named pipe on
Windows), authenticates with a per-session token read from a user-only file, lists pending
approvals with their **full** arguments, and grants one. It requires an interactive terminal
and has no `--yes`. A grant is bound like any approval (4.2), usable once within `timeout_s`.
Standard library only; messages are length-prefixed JSON, never pickled.

**Why.** It is the only channel a client hook or reviewer cannot answer (4.4), the only one
for Gemini CLI, and the place for calls too large for a form. "Repeat the call" instead of
holding it open avoids the clients' own timeouts (60 s in Codex) and works in every era.

**Limit.** An agent with an unrestricted native shell as the same user can run `approve` in a
pseudo-terminal, or edit the policy. That is brief §2, stated in the docs.

**Tests.** Grant then retry runs once; a retry with other arguments does not; no terminal,
wrong token, expired entry, two proxies at once; the endpoint refuses a non-owner (POSIX);
Windows and Linux in CI. The exact IPC mechanism is confirmed by a small spike inside P4-01c.

### 4.6 Defaults, limits and timing

**Choice.** `DenyApprover` unless `[approval]` is present. Any timeout, cancellation, decline,
malformed answer, missing capability or internal error denies. At most one open form at a
time; other escalations wait within their own timeout. After `max_prompts` approvals in a
session, deny (`escalation.prompt_limit`). Time spent waiting for a person does not count
against the Phase 3 guard request deadline. A client cancelling `tools/call` withdraws the
form and the upstream is never called. Approval never clears session taint (ADR-0009).

**Why.** E3 and "approval must never be assumed". The cap and the single form limit prompt
flooding, which leads to rubber-stamping.

**Tests.** The state machine as a table (approve, deny, timeout, cancel, unavailable, pending,
stale, limit); the deadline test with a slow approver; cancellation.

### 4.7 Intent capture: destinations only, nothing printed, never blocking

**Choice.** `mcp-security-proxy hook user-prompt --client claude-code` reads the hook's JSON
from standard input, extracts the destinations the prompt names (email addresses, hosts, URLs,
with the policy engine's destination grammar), and stores their digests with a timestamp under
the proxy's state directory, in a file named from a digest of client and session ID. **The
prompt text is not stored.** The hook prints nothing, always exits 0, reads a bounded input
and does not import the SDK or the guard. Files are created `0600` in a `0700` directory; a
record that others can read or that the user does not own is ignored. On Windows the per-user
profile directory's default access control is relied on, and the docs say so. Records older
than `ttl_s` are ignored and removed.

**Why.** G2, G3 and brief §7: the only Phase 4 consumer needs to know which destinations were
named, so storing prose would keep private text for no use. Hook output would enter the
agent's context, and a failing hook would block the user's prompt (fact 17).

**Tests.** No prompt text in the file, the logs or the events; permissions; TTL; two sessions
never see each other's record; malformed, huge or hostile input exits 0 and stores nothing; an
architecture test that the hook path does not import `mcp`.

### 4.8 Matching a record to the session, and using it

**Choice.** *Matching:* Claude Code only, through `CLAUDE_CODE_SESSION_ID` read once from the
proxy's own environment. After `/clear` or `--continue` the IDs differ and intent is simply
absent. Codex only if the kickoff spike re-verifies `_meta.sessionId` on the current release,
as a separate small task. Gemini CLI: not supported. *Use:* for a call the policy allowed with
impact `send` or `high_impact`, whose arguments contain a destination not named in the
session's record, the verdict is raised to `ESCALATE` (`intent.destination_unmentioned`), which
is also shown as a reason in the approval form. *Router:* one new row, a call with that
mismatch always gets its result inspected, even under an operator exemption; the router
receives a flag, never text. *Invariant:* for every possible record, the verdict is at least
as restrictive as with no record. A record never lowers anything, including taint.

**Why.** G4 and G5. A forged, missing or drifted record can at worst return the proxy to its
behaviour without intent, so the weak link (fact 16) and the non-user prompts (fact 17) cannot
be turned into permission. D1 names intent as a router input; the row satisfies it without
ever causing a skip.

**Tests.** A Hypothesis property over records, calls and policies for the invariant; absent,
expired, mismatched-session and unreadable records behave as "no intent"; the router row.

### 4.9 Records and numbering

**Choice.** ADR-0010 stays reserved for the parked validation v2 ADR, which exists only on
`syedukkashah/p3-validation-v2-contract`. Phase 4 uses ADR-0011 (approval; finalizes
`Approver`, amends ADR-0004 §7 and ADR-0006 §1 and §8), ADR-0012 (terminal channel) and
ADR-0013 (intent; amends ADR-0008). Amendments are dated notes in the amended ADR.

**Why.** Reusing 0010 would force a rename if the parked work is ever merged, and every
existing reference to "ADR-0010" would become ambiguous.

## 5. Work decomposition and owners

Each task is one pull request of about 1,000 changed lines or less, with its own tests and
docs. Workers escalate design questions; they do not answer them.

| ID | Owner | Scope and exclusive files | Depends on |
|---|---|---|---|
| P4-00 | Fable design session (done) | this plan, the SDK note | - |
| P4-00s | Orchestrator, owner | kickoff spike in throwaway client configurations (SDK note §6), Claude Code first, Codex later; result in `docs/research/phase-4/` | approval |
| P4-00c | Orchestrator | ADR-0011, -0012, -0013 and dated amendments; `core/` contract (3.3); fakes in `tests/unit/fakes.py`; `tests/unit/test_architecture.py` rules for the new packages | approval |
| P4-01a | Worker A | `src/.../escalation/` except the endpoint: prompt, basis, table, code, `DenyApprover`, `ElicitationApprover`; `tests/unit/escalation/` | P4-00c |
| P4-01b | Worker C | `pipeline.py` (merged escalation, re-check, deadline), `transport/` channels, `policy/` `[approval]`, `cli.py` wiring; pipeline and transport tests in both eras | P4-01a |
| P4-01c | Worker A | `escalation/endpoint*`, `TerminalApprover`, the `approve` command; tests on Windows and Linux | P4-01b |
| P4-02 | Worker B | `src/.../intent/`, the `hook user-prompt` command, `policy/` `[intent]`; `tests/unit/intent/` | P4-00c |
| P4-04 | Worker B | intent step in `pipeline.py`, router row, `cli.py` session link; property tests | P4-02, P4-01b |
| P4-03 | Worker D | cross-cutting adversarial suite through the real proxy process and fixture servers (spoofing, replay, flooding, isolation); the scripted manual-check helper | P4-01c, P4-04 |
| P4-05 | Worker D | `docs/approval.md`, `docs/intent.md` (hook installation by hand, with PowerShell equivalents), overview, traceability, README, roadmap text | P4-03 |
| P4-06 | Fresh read-only review session, orchestrator, owner | final whole-phase review, fixes, manual check, gate G4 | all |

`pipeline.py` and `cli.py` have one writer at a time (P4-01b, then P4-01c for `cli.py`, then
P4-04; P4-02 adds its command after P4-01c or hands the `cli.py` lines to that writer). The
roadmap gave P4-04 to the orchestrator; the orchestrator owns its ADR and a worker writes the
code, because the orchestrator delegates implementation.

## 6. Execution order

P4-00s and P4-00c first, in parallel. Then two lanes: approval (P4-01a, P4-01b, P4-01c) and
intent (P4-02). P4-04 joins them. P4-03, P4-05, P4-06 close the phase. At most three writers.
A spike result that contradicts facts 13-16 returns to a design call before the affected task.

## 7. Exit criteria

In CI, with no real client and no model:

1. With `[approval]` and a client that declares form elicitation, a fixture high-impact call
   prompts, runs once on the right code, and is blocked on a wrong code, decline, cancel and
   timeout, in **both** protocol eras.
2. Without the capability, or without `[approval]`, the call is blocked with a clear fixed
   message, and with `terminal = true` the message names `approve`.
3. The replay, changed-argument, stale-basis, spoofing and prompt-limit tests of 4.2-4.6 pass.
4. `approve` grants exactly one call on Windows and Linux, and refuses without a terminal.
5. The intent tests of 4.7 and 4.8 pass, including the monotonicity property.
6. No argument text, code, prompt text or destination appears in any event or log line.
7. A policy file without the new sections behaves exactly as at the end of Phase 3.
8. Format, Ruff, mypy and the full test matrix pass; the architecture test covers the new
   import rules.

Manual, by the owner, like the Phase 3 smoke run: one Claude Code session in an isolated
folder with its own `CLAUDE_CONFIG_DIR` and `--strict-mcp-config`, fixture servers only.
The original expectation was complete form display, one execution with the right code,
wrong-code/closed-form denial, terminal approval with `in_chat = false`, and named/unnamed
hook-reason behavior. **Complete in-chat display FAILED on the observed Claude Code 2.1.330
deployment**: clipped server-owned disclosure was not exposed by Ctrl+O. Correct-code execution
and wrong-code/close/Esc denial were reported separately and remain evidence of those outcomes
only. They do not establish informed disclosure.

On 2026-11-23 the owner approved [ADR-0015](../../decisions/0015-form-display-compatibility.md):
temporary terminal-only support using existing explicit `mode = "terminal-only"`,
`in_chat = false`, `terminal = true`, `runtime_downgrade = "deny"`. For this deployment,
the manual display criterion is complete terminal disclosure of server, tool, impact, all fixed
reasons, fingerprint, every argument and applicable first-observation evidence through the end
of the bounded escaped pages before confirmation. Verify unavailable/incomplete/expired
terminal approval denies, with no clipped-form alternative; verify one exact-call single-use
execution through terminal approval. One terminal-approved execution was reported, but complete
subject/provenance-evidence visibility and unavailable-terminal denial still require the native
acceptance record. Preserve the observed form negatives and failed display history. With the
hook added to the throwaway configuration by hand, verify an unnamed destination adds its
reason and a named destination does not add that reason; other protections may still escalate.
Record actual remaining observations and limitations rather than infer passes.

This accommodation leaves all CI criteria above mandatory, including both protocol eras and
all security invariants. It adds no physical Linux, resize or model-context gate. Other
deployments' form support requires actual complete rendering; no future-version fix or
clientInfo-based security guard is assumed. No real client configuration is read or modified.
The revised owner smoke (2026-11-23), the final Astra whole-phase review (2026-11-23, APPROVE
MERGING), the owner merge (through #94) and G4 (2026-11-29) are now complete. The failed
complete-form display is not relabeled as passed.

## 8. Risks and residual risk

| Risk | Handling | What remains |
|---|---|---|
| A client hook or reviewer answers the form | typed code; `terminal_only`; stated limits (4.4) | accepted where the operator keeps in-chat approval |
| Agent with a native shell runs `approve` or edits the policy | interactive terminal required, no `--yes` | brief §2; documented |
| Arguments written to mislead the reader | fixed layout, escaping, no partial approval by default | a person can still approve a harmful call they misread |
| Prompt fatigue | one call per approval, cap, no "always allow" | measured in Phase 6 (PX-02 decision 11) |
| Client behaviour differs from S3 and PX-01 | kickoff spike before the affected tasks | Codex and Gemini are not tested live in CI |
| Modern-era retry not performed by a client | the call stays blocked (fail closed) | approval unusable there until fixed |
| Local endpoint as a new attack surface | user-only, token, JSON only, off unless enabled | same-user processes (brief §2) |
| Intent record forged, stale or from a non-user prompt | raise-only invariant (4.8) | intent adds little against a same-user attacker |
| Windows file permissions not set by the proxy | profile directory default; stated | weaker than POSIX `0600` on shared machines |
| Phase size | terminal channel and intent are separate lanes; §10 pull-ins are separable | - |

## 9. Out of scope for Phase 4

Editing or reading any client configuration, and automatic hook installation (a plugin is a
Phase 7 stretch, PX-01 decision 10); relaying an upstream server's own elicitation or
`InputRequiredResult` (still an upstream failure, ADR-0006); URL-mode elicitation;
`anthropic/requiresUserInteraction` (the proxy cannot confirm it was honoured); OS dialogs and
tray apps; remembered or blanket approvals; approving a `BLOCK`, a hidden tool or a
quarantined result; `status` (Phase 5); storing prompt text; intent for Codex without a
re-verified link, and for Gemini CLI; any model-based judgement of intent.

## 10. Follow-ups from Phase 3, PX-01 and PX-02

P4-07's source-attribution design was accepted in [ADR-0014](../../decisions/0014-destination-provenance.md)
on 2026-11-21 and reaffirmed on 2026-11-22. Its implementation remains opt-in. Human
acceptance, combined verification and the independent whole-phase review remain separate gates.

| Item | Recommendation |
|---|---|
| PX-01 §4: both delivery paths, binding, per-request capability, typed code, prompt cap, `approve` in core, next free ADR number, extra tests, kickoff spike | **In** (4.1-4.6, 4.9, P4-00s) |
| PX-02 R1, destination provenance (a send to a destination first seen in tool output asks) | **Pull in as a separable task P4-07** after P4-04, with its own ADR; it reuses the destination extractor. One change to PX-02's text: a destination named in the intent record does **not** switch it off, because of fact 17 |
| PX-02 decision 11, interruption budget | **In part:** Phase 4 records prompts per session (3.3); the number N is set from Phase 6 data |
| PX-02 R3, releasing a quarantined result through `approve` | **Leave for Phase 5**, with `status`; it amends ADR-0009 and shows attacker text to the user. The endpoint protocol is versioned so it can be added |
| PX-02 R2, descriptor rules (observe-only) | **Leave for Phase 6**, where they are measured; unrelated to E and G |
| P3-07 OPTIONAL 8, 11, 12 (and 10, skipped) | **Leave** for Phase 7 with the Phase 2 items; none touches approval or intent |
| P3-07 MINOR 2, true coalescing of `tools/list_changed` | **Leave**; the owner chose the documentation fix |

## 11. Proposed brief amendments

None is required. Two points are interpretations to confirm rather than amendments: G ("may
capture the user's original request") is met by reading the request in the hook and keeping
only the destinations it names (4.7); and D1's intent input is met by the router row in 4.8.
If the owner wants prompt text kept, that is a design change, not a brief change.

## 12. Owner questions

Each needs a decision; my recommendation is in bold.

**Design**

1. Approve the two-path approver, with the capability read per request (4.1)? **Yes.**
2. Bind each approval to a recomputed basis, single use, and block as stale when anything
   shown has changed (4.2)? **Yes.**
3. When arguments do not fit the form, refuse in-chat approval and use the terminal channel,
   with `oversize = "truncate"` as an opt-out (4.3)? **Yes.**
4. Keep approval off unless the policy has `[approval]` (roadmap: `DenyApprover` default),
   leaving it to the Phase 5 starter policy to switch it on? **Yes.**
5. Terminal channel as "approve, then the agent repeats the call", not a held-open call
   (4.5)? **Yes.**
6. Provisional numbers: form timeout 120 s, 20 prompts per session, six-character code, intent
   TTL 12 hours. **Accept as provisional; revisit after the spike and Phase 6.**
7. Store only destination digests from the user's prompts, no prompt text (4.7, §11)? **Yes.**
8. Intent for Claude Code only in Phase 4; Codex only if the spike re-verifies its session
   link, as a separate task; Gemini CLI not supported (4.8)? **Yes.**
9. Intent may only raise a verdict, including in the router (4.8)? **Yes.**
10. ADR numbers 0011-0013, leaving 0010 reserved for the parked ADR (4.9)? **Yes.**
11. Run the kickoff spike (P4-00s) with Claude Code and current Codex in throwaway
    configurations, before the tasks it affects? **Yes.** It needs the owner at the keyboard.
12. PX-02 is still pending sign-off. Pull destination provenance in as P4-07, without the
    intent switch-off; leave R2 and R3 for later phases (§10)? **Yes to all three.**
13. Record residual approval risks in ADR-0011, the operator guide and the overview now, and
    leave the dedicated threat-model document to its roadmap phase? **Yes.**

**Process**

14. One pull request per task, opened against `main` when the task is done and reviewed; the
    owner merges on GitHub; agents never merge to `main`; no slicing at the end of the phase.
    **Yes.** New behaviour stays off without `[approval]` and `[intent]`, so `main` stays safe
    between merges. This changes CONTRIBUTING.md's branch flow, which needs the owner's word.
15. If question 14 is accepted, drop `phase-N/integration` branches. If they are kept instead,
    also run CI on pushes to `phase-*/integration` (one line in `.github/workflows/ci.yml`).
    **Drop them; otherwise add the line.**
16. Review model: CI plus an orchestrator read of each pull request before the owner merges,
    and one fresh, read-only, whole-phase Fable review before gate G4, as in Phase 3; no Codex
    review. **Yes.**
17. AGENTS.md rule 11 (design calls reasoned by Fable 5.2) lapses after 2026-11-16, before
    Phase 4 work can start. Renew it for Phase 4, or name who makes design calls? **Renew.**
18. For the later open-source snapshot: should new Phase 4 code comments and docstrings avoid
    internal task IDs and plan-section references and point at ADRs and docs instead, with
    task IDs kept to branch names, pull requests, plans and worklogs? Existing code is not
    changed for this. **Yes.**

## Approval record and status

- 2026-11-16: revision 1 drafted (P4-00).
- 2026-11-19: **`APPROVED: PHASE 4.`** by the owner. Section 12 answers:
  - Q1-Q10, Q12-Q16, Q18: the recommendation, as written.
  - Q11 (spike): Claude Code now; Codex later, when the owner can run it. Until then Codex form
    behaviour stays as S3 reports it, and the Codex intent task does not start (4.8).
  - Q14/Q15: one pull request per task against `main`; `phase-4/integration` is not used (it
    is not deleted). CONTRIBUTING.md updated.
  - Q16: the whole-phase review before G4 is a fresh, read-only Claude Opus 5.5 session.
  - Q17: superseded. The orchestrator makes design calls, which take effect with the owner's
    sign-off (AGENTS.md rule 11). Where this plan says "Fable", read "orchestrator" for design
    and "fresh review session" for review.
- 2026-11-20: the owner set the model convention now in AGENTS.md rule 11: Opus 5.5 by
  default and for all design, security, protocol and review work; Haiku only for read-only
  search and test runs; Sonnet only for mechanical work with a known answer. Every
  implementation task in section 5 is Opus.
- 2026-11-23: the final independent Astra whole-phase review returned APPROVE MERGING with two
  nonblocking documentation findings; the revised owner smoke is complete.
- 2026-11-29: **gate G4 passed; Phase 4 complete.** All task pull requests are merged to
  `main` (through #94, `fb2a26e`). The owner confirmed the phase is complete. Open follow-up:
  the Astra review report and its two documentation findings are not in the repository.
