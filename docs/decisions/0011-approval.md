# ADR-0011: Approval of escalated calls

- **Status:** Accepted (2026-11-20), by the owner: every P4-00d and P4-00e owner question answered on 2026-11-20 (recommendations accepted, with the adjustments recorded below). Proposed 2026-11-19.
  Composition and evidence binding are narrowly amended by [ADR-0014](0014-destination-provenance.md).
  Form-support applicability for the tested Claude deployment is narrowly superseded by
  [ADR-0015](0015-form-display-compatibility.md), accepted 2026-11-23; the body and complete-display invariants are preserved.
- **P4-00e owner decisions (2026-11-20):** runtime weakening denied by default with opt-in `runtime_downgrade = "confirm"` (same-user limit accepted only by that opt-in); 5-minute lease (30-900 s) back to the preceding stronger state; three modes with startup `mode` and explicit-field overrides; `mode` command and `m` key; revision-based invalidation; fixed control events with audit failure latching dispatch closed.
- **Revised:** Revised 2026-11-20 by the P4-00d design session.
  These revisions remain proposed; changes to approved plan choices need owner sign-off.
  Options, rationale and worker deltas: [P4-00d](../archive/research/phase-4/P4-00d-design-decisions.md).
- **Owner decisions (2026-11-20):** accepted `terminal_only = ["send", "high_impact"]` as the
  default, `oversize = "deny"` replacing `"truncate"`, user-only Windows access with no weak
  fallback (ADR-0012), the provisional numbers, and the look-alike-free alphabet (§6).
  **Settled by P4-00e (below):** switching approval modes must be very simple (one command or one key, from the
  tool's own interface or a keyboard binding), not editing several policy lines. The recipe
  table was the interim answer; proposed §§1a-1d now supply P4-00e for owner review.
- **Revised:** Revised 2026-11-20 by P4-00e. Runtime modes below were accepted by the owner on 2026-11-20.
  [Options, implementation handoff and owner questions](../archive/research/phase-4/P4-00e-mode-switching.md).
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) §3 E (E1-E3), §5;
  [ADR-0004](0004-decision-model.md) §3, §4, §7; [ADR-0006](0006-mcp-transport-surface.md) §1,
  §5, §8; [ADR-0009](0009-local-guard.md) (session taint); [ADR-0012](0012-terminal-approval.md);
  [ADR-0013](0013-intent.md); [`../plans/phase-4.md`](../archive/plans/phase-4.md);
  [P4-00 SDK evidence](../archive/research/phase-4/P4-00-elicitation-sdk-evidence.md)

## Context

Since Phase 1 an `ESCALATE` verdict has blocked (`escalation.unavailable`), because no approver
existed and `Approver` was provisional (ADR-0004 §7). Brief E asks for real approval where the
client can ask the user, and for a block everywhere else.

Verified in the installed SDK (`mcp` 2.3.0, 2026-11-16, SDK note §1-§5):

- The two protocol eras ask for input in incompatible ways. In the handshake era the server
  awaits `elicitation/create` inside the `tools/call` handler. In the 2026-07-28 era a server
  cannot send requests: the handler returns `InputRequiredResult` and the client sends
  `tools/call` again with the answer and the echoed `requestState`. Each path fails on the
  other era's connection.
- In the modern era the client capability arrives with every request; there is no
  `initialize`.
- The SDK's `RequestStateBoundary` rejects forged state and changed arguments but accepts a
  replay.
- A form string field can carry length limits but no `pattern`, so a form cannot check a secret.
- Both paths run against the SDK's in-process client, so CI needs no real client.

Reported in S3 and PX-01, not re-verified (the Claude Code spike is P4-00s; Codex later):
Claude Code shows forms and negotiates the 2026-07-28 era by default, and an `Elicitation` hook
can answer a form without a dialog; Codex can auto-accept empty-schema forms or decline
non-empty forms depending on configuration (see the S3 qualification in §8); Gemini CLI has
no elicitation in the version S3 examined.

## Decision

### 1. Off unless configured

Without an `[approval]` policy section no approver is built and every `ESCALATE` blocks with
`escalation.unavailable`, exactly as in Phases 2 and 3. The section parses into
`core.ApprovalSettings`:

| Field | Default | Meaning |
|---|---|---|
| `in_chat` | `true` | a form with a typed code, where the request declares form elicitation |
| `terminal` | `true` | the second-terminal `approve` command (ADR-0012) |
| `terminal_only` | `["send", "high_impact"]` | impacts requiring the terminal; allowed values: `read`, `write`, `send`, `high_impact` |
| `oversize` | `"terminal"` | full form does not fit: `"terminal"` or `"deny"`; replaces `"truncate"` |
| `timeout_s` | `120` | finite seconds, `0 < value <= 3600`; queue plus pending-form lifetime, terminal pending lifetime, and separately terminal grant lifetime |
| `max_prompts` | `20` | integer `1..1000`; new questions per proxy session across all channels; afterwards deny |

A section with both channels off is a configuration error. The numbers are provisional, to be
revisited after the spike and Phase 6. The policy file version stays 1, as with `[guard]`
(ADR-0005).

`in_chat` and `terminal` accept booleans. An empty `terminal_only` allows forms for
every known impact; `in_chat = false` requires the terminal for all escalations. Unknown
impact (`None`) is terminal-only regardless of this list. A required terminal that is
disabled or unavailable means a block, never fallback to a form. A decline, cancellation,
wrong code or timeout never automatically starts a second question on another channel.

### 1a. Named approval modes (P4-00e, proposed)

This replaces P4-00d D14's recipe-only answer. Modes select approval channels, never
deterministic policy, defense mode, guard thresholds, intent settings or approval invariants.
The UI labels and TOML/CLI values are:

| Mode | Value | Preset `in_chat` | Preset `terminal_only` |
|---|---|---|---|
| Secure | `"secure"` | `true` | `["send", "high_impact"]` |
| Terminal only | `"terminal-only"` | `false` | `["send", "high_impact"]` |
| In-chat convenience | `"in-chat"` | `true` | `[]` |

All three presets keep `terminal = true`, `oversize = "terminal"`, `timeout_s = 120`
and `max_prompts = 20`. Unknown impact still requires terminal approval. There is no
"off", "allow all" or evaluation-`none` approval mode.

Add these startup policy fields to `[approval]` (runtime selection changes only the active mode):

| Field | Default | Allowed values |
|---|---|---|
| `mode` | `"secure"` | the three values above |
| `runtime_downgrade` | `"deny"` | `"deny"` or `"confirm"` |
| `mode_lease_s` | `300` | integer `30..900`; duration of an opted-in weaker mode |

Resolve a policy once at startup: selected preset defaults, then explicitly supplied existing
fields override them. Track source-field presence separately from resolved defaults: an omitted
`terminal_only` is not an explicit override. Freeze these explicit overrides and reapply them
to every runtime target preset. No endpoint operation can edit an override, the downgrade
permission, the lease bound, timeout, budget or intent. No live policy reload.

The existing `policy validate` command shows, for each approval field, its effective value
and whether it came from the preset or an explicit override; also show available runtime
targets, their effective channel differences and whether they are denied/confirmed downgrades.
Do not print credentials, arbitrary policy contents or client paths. The selected effective
configuration must validate. An invalid alternative (for example terminal-only while
`terminal = false`) is unavailable rather than causing an unrelated startup failure.
A customized target is labelled "custom"; its preset name never claims restrictions that its
overrides removed. With no `[approval]`, modes cannot turn approval on.

### 1b. Runtime transition rules (P4-00e, proposed)

The planned `mcp-security-proxy mode` command and the `m` menu in `approve` use ADR-0012's
authenticated local endpoint. They affect one explicitly selected running proxy instance.
The endpoint still requires startup `terminal = true`; with it false, runtime control is
unavailable, not a reason to start a new endpoint. No MCP tool, hook, chat response or upstream
message can request a mode change.

Compare **effective** accepted channel sets for every known/unknown impact, complete/oversized
display and client-capability case. A target is stronger if every acceptance path it allows
was already allowed; equality is a no-op; any added path (including an incomparable change)
is weakening. Names alone are not a security ordering. In the default presets the ordering
is terminal-only, secure, in-chat, strongest first. Terminal failure never enables a form.

- Stronger transitions apply immediately after authenticated, revision-checked submission.
  No confirmation is needed, and a direct stronger command may run noninteractively.
- `runtime_downgrade = "deny"` rejects every weakening transition at the server, even with
  a purported confirmation. Tightening is sticky until restart; a return to a weaker startup
  mode is also refused. This is the secure default, not a claim of bidirectional switching.
- `"confirm"` is a startup opt-in. A weaker transition needs an interactive stdin/stdout TTY,
  display of the exact effective changes, selected instance and expiry, and a fresh default-no
  confirmation. No `--yes`, piped answer, environment bypass or in-chat confirmation.
  It is an explicit trade-off with the same-user limitation below.
- A weaker transition creates one monotonic lease of `mode_lease_s`, returning to the exact
  stronger configuration in force immediately before it, not blindly to the startup mode.
  A repeated request for the current mode is a no-op and never extends the lease.
  Another weakening within a lease needs new confirmation but keeps its original deadline
  and fallback. Tightening that is still weaker than the fallback keeps that same lease;
  reaching or exceeding the fallback cancels it and becomes the new stable mode.
  A mixed/incomparable target must be a relaxation of the fallback (its allowed paths must
  include the fallback's), else deny until returning to the fallback first. Thus automatic
  expiry never adds a permission that the leased configuration lacked.
- Expiry is checked at every control, question, answer/grant and final dispatch gate, in
  addition to a timer. A sleeping UI or delayed timer cannot extend it. Restart reloads the
  startup policy; no runtime preference or lease is persisted. No cooldown: it delays users
  without authenticating them. Renewal after expiry requires a new weaker-mode confirmation.

**Boundary requiring owner sign-off:** a same-user process able to read the token and create
a pseudo-terminal can imitate the confirmation protocol under `"confirm"`. A nonce, TTY
check, cooldown or expiry does not prove human presence. The default `"deny"` prevents
endpoint downgrades, but no design in the existing same-user process/file trust model can
prevent that user editing policy, replacing/restarting the proxy or bypassing it. The literal
same-user anti-downgrade guarantee needs a separately protected principal/control path and
a scope decision. Do not describe the opt-in as satisfying that stronger guarantee.

### 1c. Changes invalidate outstanding consent (P4-00e, proposed)

Maintain a process-local, monotonically increasing approval-mode revision, starting at zero.
Every applied transition or expiry increments it; equivalent/no-op requests do not.
Bind each pending form, terminal entry, grant and prepared mode change to its originating
revision in addition to its existing subject/session binding. Keep `approval-basis/1`
unchanged: this is a separate freshness condition, not a new digest of the subject.

On change, invalidate all old pending entries and unused grants, cancel old form waits,
release the form slot and make old queued requests stale. Do not reset `max_prompts`, change
taint, revive consumed approvals or automatically ask again on a different channel. A stale
answer blocks with existing `escalation.stale`. Modes never themselves approve a tool call.

The approver returns the revision on APPROVED/PENDING; the pipeline re-checks the subject and
that revision against current state. Serialize mode changes, expiry and the final approval
dispatch gate on the proxy's event loop; no unrelated await may separate that gate/audit from
handing the call to the upstream transport. If the transport cannot maintain this handoff,
P4-01b must move the gate to that boundary, preserving one call_checked event per request.
An operation already handed to the upstream cannot be retracted by switching mode.
Pending replies invalidated before delivery become ordinary stale blocks, not fresh forms.

### 1d. Audit (P4-00e, proposed)

Add `EventType.APPROVAL_MODE_CONTROL = "approval_mode_control"` and fixed optional mode
metadata as specified in the [P4-00e contract table](../archive/research/phase-4/P4-00e-mode-switching.md#core-and-worker-handoff).
Record startup effective settings, applied/denied/no-op mode requests and expiry, using the
existing configured server/proxy session identifiers, no tool name, layer `escalation`.
For this control event only, ALLOW means the control request was accepted and BLOCK means
it was denied; neither is permission for a tool call. Evaluation must filter by event type.
Reason codes are fixed `approval.mode_started`, `approval.mode_changed`,
`approval.mode_expired`, `approval.mode_denied`, `approval.mode_stale`,
`approval.mode_unchanged`. Unknown target text is rejected, never echoed or logged.

Call-checked events include the effective mode snapshot/revision used by the final check.
Control events include before/after snapshots and the fixed action/result, so overrides cannot
be hidden by a preset label. No token, prepared-change nonce, endpoint path, prompt, arguments,
intent destinations or free-form operator rationale is recorded. These additive optional
fields retain schema version 1 with the existing same-release-reader requirement.

Under the state serialization gate, a weakening is published only after its audit emission
succeeds; failure leaves it unapplied. A tightening/expiry is never delayed by audit failure:
revoke weaker consent immediately, then attempt the event. Any control-audit failure latches
the proxy into refusing defended tool dispatch until restart; never prolong a weaker lease
because the sink failed. This uses the existing fail-closed audit principle and needs
orchestrator implementation, not a logging bypass.

### 2. Contract (`core/`)

- **`ApprovalSubject`**: the call, the merged `ESCALATE` decision with every reason, and the
  fingerprint of the listed descriptor (or `None`). Its `basis()` is the SHA-256 of canonical
  JSON over server, tool, arguments, fingerprint, impact and the *set* of reason codes, with a
  version tag. It excludes the `call_id`, which differs on a retry. Arguments that are not
  strict JSON raise, and the pipeline blocks. `basis()` lives in `core`, not `escalation/` (the
  plan placed it there), because the pipeline must recompute it after a wait and may import
  only `core`.
- **`Approver.request(subject, ctx, channel) -> ApprovalResult`**: consulted only for
  `ESCALATE`, at most once per `tools/call` request. It must not raise for a client's answer;
  any exception blocks (`pipeline.internal_error`).
- **`ApprovalResult`**: `outcome`, a closed `EscalationCode`, the channel kind, the approved
  `basis`, a random `approval_ref` and `wait_ms`. Codes and outcomes must match:

  | Outcome | Codes |
  |---|---|
  | `approved` | `escalation.approved` (needs channel, basis and `approval_ref`) |
  | `pending` | `escalation.pending` (needs channel and `approval_ref`) |
  | `timeout` | `escalation.timeout` |
  | `denied` | `escalation.denied`, `escalation.stale`, `escalation.prompt_limit` |
  | `unavailable` | `escalation.unavailable`, `escalation.oversize` |

  The approver returns a code, never text. The pipeline owns one fixed message per code.
  Decline, cancel, missing/extra answer fields or wrong code map to `denied/denied`.
  Unknown, consumed, wrong-session, wrong-channel or changed-basis IDs map to
  `denied/stale`; a known expired entry maps to `timeout/timeout`.
  No eligible channel maps to `unavailable/unavailable`; inability to show the complete
  subject on an allowed channel maps to `unavailable/oversize`. Unexpected dependency
  exceptions or invalid results are `pipeline.internal_error` blocks, not new enum cases.
  Emit the original entry's independent `approval_ref` for its subsequent outcomes;
  never emit an approval ID, code, basis, token, arguments or destination digests.
- **`ApprovalChannel`** (implemented by `transport`, one per request, only when that request
  declares form elicitation): `kind` (`elicitation` or `input_required`), `carried` (the answer
  and echoed state of a modern-era retry) and `ask(form)`. With `elicitation`, `ask` sends the
  form and returns the answer. With `input_required`, it records the form for the transport to
  return and returns `None` at once.
- **`ApprovalForm`** (approval ID, message, field name, exact length), **`ApprovalAnswer`**
  (action and content as received; untrusted, never logged) and **`CarriedAnswer`**.
- **`Decision.approval`**: set only by the escalation step. An approved escalation must allow,
  and every other outcome must block (validated). `merge_decisions` drops the field, so a later
  block makes the result an ordinary block again. Transport must require all of:
  `BLOCK`, `approval == PENDING`, the current modern-era channel, and its recorded form,
  before returning `InputRequiredResult`. A reason string is never a pending signal.
  Terminal pending is a fixed blocked tool result, never an input-required response.
- **`DefensePipeline.check_call(..., channel=None)`**.
- **Events** gain optional `approval_outcome`, `approval_channel`, `approval_wait_ms` and
  `approval_ref` (schema stays version 1; ADR-0004 §6). `approval_ref` links the two requests
  of one modern-era or terminal approval and is never the approval ID.
- **`ApprovalOutcome.PENDING`** and `DecisionLayer.INTENT` are new. `ApprovalOutcome` moves
  to `core/models.py` and is still exported from `core`.

The P4-00c subject fields are retained: `call: ToolCall`, `decision: Decision`,
`descriptor_fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None`.
Use the existing `approval-basis/1` canonical payload, sorting and deduplicating reason codes.
Impact includes `None`; fingerprint includes `None`. No free-form reason messages, rule IDs,
timestamps, latency, channel, or random identifiers enter the basis. Display reasons through
one fixed code-to-message map in that same order; display no extra authorization fact omitted
from the basis. Keep an immutable deep snapshot of the arguments for display and re-check.
The table additionally binds each entry to the proxy session; excluding `call_id` permits
retry, not transfer to another session. No configurable binding fields.

### 3. Pipeline flow

```text
policy -> pin -> guard tool state -> intent (ADR-0013) -> taint     each may only raise
BLOCK -> blocked;  ALLOW -> upstream;
ESCALATE -> one approver call with every reason
  approved -> re-run the steps above; still ESCALATE with an equal basis: ALLOW; else BLOCK
              (escalation.stale, or the new block's own reason)
  pending  -> BLOCK with approval = pending (the transport turns it into a request for input)
  other    -> BLOCK with the result's code
```

- The re-check after an approval runs for every channel against fresh policy, pin, descriptor,
  guard, intent and taint state, without asking again. Retry-time checking does not replace
  this final check. Still `ESCALATE` with an equal basis is required; even a changed `ALLOW`
  is stale. A fresh `BLOCK` keeps its own reasons. The P4-00c `_escalate` implementation only
  compares against its original subject; the merged escalation and fresh check remain work
  for P4-01b. Cancellation, audit failure or a failed final check never refunds the grant.
- One `call_checked` event per `tools/call` request, as now. Its approval fields come from the
  result.
- Approval never clears session taint (ADR-0009 §13). Time spent waiting for a person
  (`wait_ms`) does not count against the guard request deadline (ADR-0009 §6).
- The final gate (fresh basis, current mode revision, no dispatch latch) runs synchronously
  with no proxy await before the upstream send. The start of the SDK send is the hand-off, as
  for taint in Phase 3; a mode change after it does not cancel the call (P4-01b, 2026-11-20).

### 4. Two delivery paths

- The transport builds a channel only when the current request declares form elicitation:
  `elicitation.form` is present, or `elicitation` is present and empty (the older form-only
  shape). A URL-only capability counts as none. An answer carried by a request without the
  capability is ignored.
- **Handshake era:** `ask` calls `elicit_form(..., related_request_id=<this request>)`. The
  approver bounds the wait with `timeout_s`. A cancelled `tools/call` cancels the outbound
  request, which withdraws the form, and the upstream is never called.
- **Modern era:** the approver records a pending entry and calls `ask`, which records the form.
  The pipeline returns `BLOCK` with `approval = pending`. The transport then returns
  `InputRequiredResult` with exactly that form and the approval ID as `requestState`, and only
  when it holds a recorded form. The client's retry is checked from the start, and its carried
  answer is used only by the escalation step.
- `InputRequiredResult` is never returned on a handshake connection, and `elicit_form` is never
  called on a modern one. The SDK's `RequestStateBoundary` is not used: nothing in
  `requestState` is trusted except as a key to look up.

### 5. Binding and single use

`escalation/` keeps an in-memory table per proxy process. Each entry holds a random approval ID
(at least 128 bits, URL-safe), the subject basis, the expected code, the channel, a deadline and
a state (`pending`, `granted`, `consumed`). An answer approves only if all of these hold:

- the entry exists and is neither expired nor consumed;
- the answer arrived on the channel the entry was created for;
- the entry's basis equals the basis of the subject **being decided now**;
- for a form, the code matches; terminal grants instead require ADR-0012's authenticated
  interactive selection and confirmation.

The first form answer consumes the entry atomically, right or wrong, including a mismatched
retry for a known ID. Terminal confirmation changes `pending` to `granted` once; the first
matching retry atomically consumes that grant before any upstream dispatch. Duplicate pending
terminal calls with the same session and basis reuse the same entry and do not refresh its
deadline; distinct entries cannot share a grant. Expiry, cancellation and consumption release
the form slot. A changed call is a new subject and needs a new question. Nothing else is
remembered: there is no "always allow" and no approval that covers more than one call.

### 6. The form

- One required string field named `approval_code`, length six, with no default. Generate six
  independent uniform characters with `secrets.choice` from the look-alike-free alphabet
  `ACEFHJKMNPRTUVWXY34679` (22 symbols, about 26.8 bits; no 0/O/Q/D, 1/I/L, 2/Z, 5/S, 8/B
  or G). One attempt per code makes the extra bits of a larger alphabet irrelevant, and fewer
  look-alikes mean fewer mistyped codes (owner, 2026-11-20, adjusting P4-00d D4). Require
  content to contain exactly this one string field. Strip ASCII
  whitespace and fold ASCII a-z to A-Z, then require six characters from that alphabet and
  compare in constant time. No Unicode normalization or look-alike substitution. One
  attempt per entry; an invalid `accept` denies. Code length, alphabet and attempts are fixed.
  The code prevents empty/default acceptance; it is not a secret from the client.
- The message is a fixed template: the code first, then server, tool, impact and the fixed
  reason texts, descriptor fingerprint (or a fixed unavailable label), then the arguments.
  Escape every untrusted label, key and value as JSON, including all non-ASCII and control
  characters; quote labels so newlines or terminal sequences cannot imitate trusted headings.
  Show top-level arguments in canonical key order, one per line; preserve nested JSON.
  The full rendered form is at most 16,384 characters, each rendered argument value at most
  4,096. The limit includes the template and escaping expansion; do not cut a JSON token.
- If the full subject exceeds either bound, do not open an approvable form. With
  `oversize = "terminal"` use the enabled terminal channel; otherwise block with
  `escalation.oversize`. `oversize = "deny"` blocks oversized form candidates directly.
  `"truncate"` is rejected as an invalid setting: approving hidden argument content violates
  the owner's binding-to-what-was-shown invariant. Terminal-only calls use the terminal's
  own complete-display limit, not the form limit.
- Impacts listed in `terminal_only` never get a form.

### 7. Limits and failures

- At most one open form per proxy process, including a modern form whose initiating handler
  has returned. Retain the slot until answer, expiry or cancellation, not merely until
  `ask()` returns. Other escalations wait within their own monotonic deadline; queue time
  reduces the remaining form lifetime. A duplicate carried answer is never queued as a
  new question. A local timeout expires the entry even if the client leaves a dialog visible.
- Count a question when a new form/terminal entry is reserved for delivery; reserve the
  budget and slot atomically. Failed delivery still consumes that question budget.
  Listing, same-entry retries, grants and consuming grants do not count again.
  After `max_prompts` new questions, deny new questions with `escalation.prompt_limit`,
  but still permit a valid answer/grant for an existing entry. No automatic reset while the
  proxy session lives. No concurrency switch; the budget cannot be unlimited.
- Use a monotonic clock for pending and grant deadlines. A terminal pending entry has
  `timeout_s` from creation; a grant has a fresh `timeout_s` from confirmation. Neither
  retries nor listing extend either interval. Release expired entries and retained arguments.
- Timeout, cancellation, decline, a malformed answer, a missing capability and an internal
  error all deny.
- A client's own tool timeout (60 s in Codex, per S3) may end the call before `timeout_s`. The
  result is still a block.

### 8. What a form approval does not prove (residual risk)

A correct code proves that the client returned the code, not that a person typed it. A Claude
Code `Elicitation` hook or a Codex reviewer can read the message and answer.
[S3 X3](../archive/research/S3-client-capabilities.md#x3-mcp-elicitation), source inspection of
Codex 0.163.0, qualifies the earlier blanket claim about `never`: non-empty forms may surface
under full access when a runtime flag is enabled; otherwise they decline. This session ran
no client, and current Codex behaviour is unverified. S3 reports no Gemini CLI form support.
The form is reliable against tool output and tool arguments: an answer is read only from the
client's elicitation response for a pending ID. It is not reliable against
the user's own client configuration. Operators who need more set `terminal_only` or
`in_chat = false` and use ADR-0012. This is stated in the operator guide and the architecture
overview, and the Phase 7 threat model takes it over.

### 9. Not in scope

Relaying an upstream server's own elicitation or `InputRequiredResult` (still an upstream
failure, ADR-0006 §6), URL-mode elicitation, `anthropic/requiresUserInteraction`, OS dialogs,
remembered or blanket approvals, and approving a `BLOCK`, a hidden tool or a quarantined result.

## Consequences

- Approval works in both eras, and CI tests both with the SDK client.
- An approval covers exactly what was shown, once. Replay, changed arguments and changes during
  the wait all block.
- The pipeline asks once per call with every reason, replacing the Phase 3 double consultation
  (policy, then taint).
- Without `[approval]` nothing changes, so `main` stays safe while the phase is merged task by
  task.
- In-chat approval is only as trustworthy as the client configuration (§8), and this is
  documented rather than hidden.
- A client that never retries a modern-era call leaves the call blocked (fail closed).
- **Revisit when:** the spike contradicts the reported client behaviour; Phase 6 measures
  prompt load (the limits in §1); or the SDK adds a server-side single-use state mechanism.

**Amends:** ADR-0004 §3 and §7 (the final `Approver`; a pending outcome blocks), ADR-0006 §1
(no new client methods: approval rides on `tools/call` and, in the handshake era, an outbound
`elicitation/create`), §5 (a `tools/call` result may be `InputRequiredResult` in the modern
era) and §8 (approvals and elicitation are now in scope as described here).
