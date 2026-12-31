# P4-00d: Phase 4 design decisions for owner review

Date: 2026-11-20. Task: P4-00d (`task_44530f927d85`).
Status: **proposed, not owner-approved**. This is a docs-only design result, not an
implementation or a phase gate. ADR-0011, ADR-0012 and ADR-0013 remain Proposed.
Base: `86df9787dcd20df3905925170d4d80203e232d1f`.
Branch: `syedukkashah/P4-00d-design`.

## Evidence and boundaries

Read [AGENTS.md](../../../../AGENTS.md), [CONTRIBUTING.md](../../../../CONTRIBUTING.md),
[the brief](../../../project-brief.md), the whole [Phase 4 plan](../../plans/phase-4.md),
[ADR-0011](../../../decisions/0011-approval.md), [ADR-0012](../../../decisions/0012-terminal-approval.md),
[ADR-0013](../../../decisions/0013-intent.md), the proposed amendment notes in
[0004](../../../decisions/0004-decision-model.md), [0006](../../../decisions/0006-mcp-transport-surface.md)
and [0008](../../../decisions/0008-adaptive-router.md), [SDK evidence](P4-00-elicitation-sdk-evidence.md),
[S3](../S3-client-capabilities.md), [PX-01](../PX-01-product-ux-proposal.md) and
[PX-02](../PX-02-detection-quality-proposal.md).

Implementation anchors at the base:
[approval/intent enums and settings](../../../../src/mcp_security_proxy/core/models.py),
[subject, basis and protocols](../../../../src/mcp_security_proxy/core/protocols.py),
and [pipeline `_escalate`](../../../../src/mcp_security_proxy/pipeline.py).
Plan §3.3's **Implemented** note takes precedence over its older sketch: the basis already
lives in core, pending is already explicit on Decision, and assessment already returns a state.
The pipeline only compares approval against the original subject today; full merged escalation
and a fresh re-check remain planned work. No runtime implementation is claimed here.

SDK/client findings below are attributed to the dated repository evidence, not a new SDK,
browser, live-client or model experiment. No real client configuration was accessed.
PX-02 remains a proposal except for the selections explicitly recorded in the approved plan.
Its provenance switch-off through captured intent is not adopted.

## Decisions

Each entry states alternatives, choice, rationale, security/convenience effects and whether a
setting is justified. Defaults apply only when the optional policy section is present.

### D1. Subject and basis ownership

**Options:** hash in escalation, hash in core, or duplicate hashing in each caller.
**Choice:** retain `ApprovalSubject.basis()` in core, as P4-00c implemented; escalation and
pipeline call the same function. Retain its `call`, merged `decision` and descriptor
fingerprint fields, and `approval-basis/1` payload: server, tool, exact JSON arguments,
fingerprint (including null), impact (including null), sorted unique reason codes.

**Effects:** impact/reason/fingerprint changes invalidate consent, but reason ordering,
duplicates and a retry's new call ID do not create needless prompts. Hashing free-form reason
messages or rule IDs would couple consent to presentation instead of fixed meaning; display
one canonical fixed message per code, with no extra unbound authorization fact.
Strict JSON failure blocks. Deep-snapshot mutable arguments for display and comparison.
The table also binds the proxy session. **Switch:** none; binding and strict serialization
are invariants, not customizable lists of fields.

### D2. Pending and the final re-check

**Options:** infer pending from a reason, introduce a fourth verdict, or keep
`Decision.approval: ApprovalOutcome | None`.
**Choice:** retain the explicit P4-00c signal and three verdicts. Only a BLOCK/PENDING result
with the current modern channel's recorded form becomes InputRequiredResult; terminal pending
stays a fixed block. A later merge/block removes the signal.

**Effects:** transport cannot mistake an error for an approval challenge; users still get a
usable retry flow. Re-run all applicable checks after approval on fresh state without asking
again, and require an equal still-ESCALATE basis. Approval consumption is not refunded on a
stale re-check, cancellation or audit failure. **Switch:** none; fail closed and fresh binding
are required. No claim that P4-00c already implements the final check.

### D3. Approval outcomes and codes

**Options:** more outcome enums for each failure, free-form error text, or the existing closed
outcome/code pairs. **Choice:** retain the five outcomes and eight codes below, with approved
results also requiring the independent random approval reference.

| Situation | Outcome | Code (prefix `escalation.`) |
|---|---|---|
| Valid single-use approval, subject matches | approved | approved |
| Question recorded, upstream not called | pending | pending |
| Known entry expired or wait deadline reached | timeout | timeout |
| Decline/cancel/wrong code/malformed answer | denied | denied |
| Unknown, used, wrong-session/channel ID or changed subject | denied | stale |
| New-question budget exhausted | denied | prompt_limit |
| No eligible securely available channel | unavailable | unavailable |
| Complete subject cannot be shown on an allowed channel | unavailable | oversize |

Unexpected dependency failures/invalid results use the existing `pipeline.internal_error`
block, not invented approval codes. **Effects:** stable telemetry and predictable user errors
without leaking hostile data. **Switch:** none. Never log credentials, basis, destination
digests or arguments; `approval_ref` is random and not an approval credential.

### D4. Form code and answer

**Options:** yes/no, four/six/eight characters, or configurable code strength.
**Choice:** six uniform `secrets.choice` symbols from
`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, exactly one required `code` string and no default;
ASCII trim/case-fold only, alphabet validation, constant-time comparison, one attempt.
This is 32 symbols and 30 bits; it prevents accidental/default acceptance, not an automated
client from reading the message.

**Effects:** six keystrokes are tolerable; eight do not solve the actual client-hook risk.
Wrong answers and retries cannot brute-force the same entry. **Switch:** none; no attempt,
alphabet or code-length knob, and never claim a typed code proves a human answered.

### D5. Complete display and oversize

**Options:** truncate and approve, truncate only as a non-approvable preview, terminal fallback,
or deny. **Choice:** complete escaped display only; `oversize = "terminal"` default,
`"deny"` alternative. Reject former `"truncate"` instead of silently changing its meaning.
Use the existing 16,384-character form ceiling and a fixed 4,096-character rendered-value
ceiling, including escaping expansion; show all keys, fixed reasons and descriptor fingerprint.
Escape untrusted labels as well as values.

**Effects:** no approval hides a destination or action tail; large calls take an extra terminal
step or remain blocked. A digest of omitted bytes is not informed consent.
**Switch:** retain `oversize` with the replacement value set; no partial-display opt-out.
This changes approved plan Q3 and needs explicit owner sign-off under the newer invariant.

### D6. Channel defaults and terminal-only impacts

**Options:** forms for all impacts, terminal for all, or forms for lower impacts with explicit
terminal-only classes. **Choice:** retain `in_chat = true`, `terminal = true`, change
`terminal_only` default to `["send", "high_impact"]`. Unknown impact also requires terminal.
The set accepts read/write/send/high_impact, including empty for known impacts.

**Effects:** sends and destructive calls avoid the client's automatic response path by default;
ordinary escalation can stay in chat. Users accepting the reviewer/hook risk may clear the
list; stricter users turn chat off. **Switches:** retain the existing three settings, no
replacement channel enum. Both channels off is still invalid; omit the section to deny all
escalations. No automatic fallback after an actual denial, cancellation, wrong code or timeout.

### D7. One open form

**Options:** parallel dialogs, one slot per request, or one slot per process.
**Choice:** one process-wide slot, held across the entire modern-era pending lifetime.
Queueing consumes the caller's timeout; receiving an answer never creates a second prompt.
Terminal entries do not occupy the form slot.

**Effects:** avoids confusing simultaneous questions and accidental approval; concurrent calls
may time out waiting. **Switch:** none now; configurable concurrency adds dangerous states
before there is measured need. Expiry releases the slot even if a client leaves old UI visible.

### D8. Timeout

**Options:** 45 seconds for the reported Codex timeout, 120 seconds, unbounded waits, or separate
settings for every deadline. **Choice:** keep `timeout_s = 120`, finite `(0, 3600]`.
Queue plus form pending gets one interval; terminal pending gets one interval from creation,
then a grant gets a new interval from confirmation. Retries/listing never refresh either.

**Effects:** enough time to switch terminals, with bounded outstanding consent; a client's
shorter timeout can still cancel a handshake call. Operators may choose 45 seconds without
claiming this controls the client. **Switch:** existing `timeout_s`; no split timeout knobs
until measurement justifies them. Human wait remains excluded from the guard's request budget.

### D9. Question budget

**Options:** count only successful approvals, count retries, or count new questions.
**Choice:** `max_prompts = 20`, integer `1..1000`, across channels per proxy session.
Reserve budget atomically when reserving an entry; failed delivery counts. Reading, retrying,
granting and consuming an existing entry do not. Exhaustion blocks new questions but not a
valid answer to the last question. No reset within the session or unlimited option.

**Effects:** bounds flooding and retained pending state without penalizing the required modern
retry. It can deny legitimate later tasks; tune the bounded cap or policy deliberately.
**Switch:** existing `max_prompts`. This is not PX-02's unmeasured benign-task interruption
target and does not silently choose its N.

### D10. Terminal interaction

**Options:** type another random code, choose and confirm, or a noninteractive grant flag.
**Choice:** select one immutable subject, read all escaped arguments (internal paging), then
`Approve this one call? [y/N]`; only explicit ASCII y/yes grants.
TTY stdin/stdout required, no batch or --yes. Selection does not approve.

**Effects:** one confirmation, fewer keystrokes than a second code. Authentication and subject
binding supply the channel distinction; another displayed code cannot stop a same-user shell.
No truncated display; an over-1-MiB selected response cannot be approved. **Switch:** none;
UX cannot disable deliberate one-call confirmation. Terminal scrollback is a residual exposure.

### D11. Local token, discovery and protocol

**Options:** rely only on socket permissions, bearer-token TCP, or OS-restricted local IPC plus
a token. **Choice:** local socket/pipe and a fresh 256-bit token in a private discovery file;
authenticate before listing data. Random instance and session labels; no raw paths, prompts or
arguments in discovery. Four-byte length plus JSON, bounded to 1 MiB, no pickle or TCP.

`list` returns bounded metadata, `inspect` returns one complete snapshot, `grant` names its
entry ID and displayed basis. Atomic state changes make duplicate grants idempotent without
extending deadlines. Ignore stale discovery; only its own proxy removes its file.

**Effects:** blocks other-user discovery/grants, bounds IPC memory, and makes many-proxy
selection usable; adds local endpoint code to validate. **Switch:** existing `terminal`
enablement only. Credentials and protocol safety have no weakening option.

### D12. Windows access

**Options:** inherited profile/pipe defaults, explicit ACL with an insecure opt-out, or explicit
user-only ACL and fail closed. **Choice:** protected current-user-SID DACL on pipe and discovery
file/directory, local-only pipe, first-instance creation, endpoint-owner verification before
sending the token. Standard library/ctypes is allowed, but feasibility is not asserted.

**Effects:** avoids a platform-specific credential/argument disclosure path; users cannot
approve if the guarantees cannot be established. **Switch:** none. P4-01c must prove the
rights/API choices, including another-user denial; failure returns to owner design review.
Same-user code and OS administrators remain outside the boundary.

### D13. Intent state interface

**Options:** expose prompt text/digests, let core extract, or return IntentState.
**Choice:** retain `assess(call, ctx) -> IntentState` and its absent/present/unmentioned values.
Assessment is independent of impact; extraction stays in intent. Expected unusable-record
conditions return absent; unexpected implementation exceptions retain the pipeline's failure
block. A usable record plus incomplete call extraction is conservatively unmentioned.

**Effects:** less private data crosses boundaries and no policy-to-intent package dependency;
no semantic confidence can be inferred from present. **Switch:** none; no prompt-text or
"intent authorizes" mode. Remove the unused context text field in P4-04 as already planned.

### D14. Approval presets

**Options:** add a parsed preset enum with override precedence, replace all low-level settings,
or supply named recipes. **Choice:** named documentation recipes only: Secure default,
Terminal only, In-chat convenience (ADR-0011 §1).

**Effects:** easy switching without another configuration layer or hidden precedence.
**Switch:** no new `preset` key; recipes set existing in_chat/terminal/terminal_only/oversize.
They replace no field and cannot change binding, single use, complete display or fail closed.
A parsed preset can be reconsidered with Phase 5 onboarding; no later-phase work is started.

### D15. Intent destination kinds

**Options:** email/explicit URLs, arbitrary bare host extraction, or a schema-aware host extension.
**Choice:** keep whole emails and HTTP(S) authority hosts; mailto contributes email recipients,
not merely its host. Retain policy-compatible canonicalization and parity tests.
No arbitrary bare hosts, IPs, numeric hosts, unsupported schemes or intranet single labels.

**Effects:** predictable parsing, fewer filename/prose false matches; bare-host tool arguments
remain a documented detection gap. Lowercasing the email local part follows the existing
grammar but may conflate case-sensitive mailboxes. **Switch:** none for bare hosts until a
precise grammar/field scope is reviewed. A broad regex knob is not a sound security improvement.

### D16. Exact versus descendant matching

**Options:** exact, automatic registrable-domain trust, or explicitly selectable descendants.
**Choice:** add `host_match = "exact"`; opt-in `"subdomains"` covers label-boundary descendants
of explicitly mentioned hosts only. Compare call-host ancestor digests (at least two labels),
never suffix substrings or the reverse direction; emails stay whole-address exact.
No public-suffix inference or lookup.

**Effects:** exact defaults do not treat delegated subdomains as the same destination;
subdomains improves workflows spanning service hosts but suppresses some useful mismatch
questions, especially if a broad suffix was explicitly mentioned. **Switch:** the new field
replaces hard-coded exact host matching, never policy destination constraints.

### D17. Digest privacy

**Options:** plaintext, unsalted SHA-256, per-session salt, or HMAC with stored keys.
**Choice:** keep unsalted SHA-256, pin the format to
`intent-destination/1\0<kind>\0<canonical-value>` (UTF-8; NUL separators; email/host kinds).

**Effects:** no stored prompt or plaintext destination, easy hook-reader compatibility and
bounded ancestor matching. Guessing likely destinations is possible; hashing is not secrecy.
A salt/key stored for a same-user hook cannot defeat that user and introduces lifecycle work.
**Switch:** none. Retain POSIX private files and the explicit existing Windows profile-ACL
assumption for non-authorizing intent records; do not claim the token's stronger guarantee.
Digest retention and local access limitations must be disclosed.

### D18. Intent scope and freshness

**Options:** last prompt, session union forever, or configurable scope with per-snapshot TTL.
**Choice:** add `scope = "latest_prompt"`; allow `"session"` for the same session's unexpired
union. Retain `ttl_s = 43200`, finite `(0, 604800]`. Empty latest snapshots replace older
mentions; unrelated new prompts never refresh old destinations. Policy-independent capture
stores bounded digest snapshots with timestamps, not text.

**Effects:** old tasks cannot silently influence the default; users with multi-prompt tasks
can opt into continuity. Latest-prompt may add questions after follow-up/non-user hook events.
Fixed writer bounds (1 MiB, 128 snapshots, 4,096 digests, seven-day maximum history) avoid
unbounded retention; readers apply their shorter TTL. Old snapshots may be evicted early.
**Switch:** scope is new, TTL is retained; together they resolve the former ambiguous
session wording without letting absence imply authorization.

### D19. Which calls and results intent raises

**Options:** send/high-impact only, every impact, or allow additional impact coverage.
**Choice:** add `raise_on = ["send", "high_impact"]`, requiring those two and optionally adding
read/write; unknown impact is also eligible. Non-blocked mismatches merge ESCALATE.
Independently, retain the mismatch router row after rows 1-4 and before exemptions; stronger
ESCALATE wins. Carry the admitted call's flag to result handling. Exact valid cache hits and
no-text handling retain ADR-0008 precedence; deterministic mode does not acquire a guard.

**Effects:** preserves approved action-focused defaults; extra read/write coverage can detect
misclassified egress but adds questions for innocuous URLs. **Switch:** raise_on replaces the
hard-coded impact selector with bounded expansion. No switch disables the mandatory
mismatch row while intent is active, lowers policy, clears taint or excuses P4-07 provenance.

### D20. Session drift and dated client evidence

**Options:** assume hook events are human input, guess by newest file, or match the explicit
client/session key and state limitations. **Choice:** exact Claude environment link only.
An old proxy may still read an old fresh record after /clear; the environment alone cannot
prove immediate absence. TTL bounds that residual, not correct-session authentication.
Codex support still waits for owner verification; Gemini stays unsupported.

**Effects:** avoids borrowing another session's data while accurately describing drift.
S3 X3 also qualifies the old claim that Codex always declines non-empty forms under never: a full-access runtime flag
can surface non-empty forms. No live behaviour was tested here. **Switch:** none for guessing
sessions or trusting hook provenance. These records can only add restrictions to the
same configuration's no-intent baseline.

## Core changes for the orchestrator, only after sign-off

All fields are in `core/models.py` unless noted. This table distinguishes actual required
changes from contracts already implemented in P4-00c; no code was changed by this task.

| Field/interface | Exact proposed type/default or validation | Delta from base |
|---|---|---|
| `ApprovalSettings.terminal_only` | `frozenset[ImpactClass] = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})` | Change default from empty; type unchanged |
| `ApprovalSettings.oversize` | `Literal["terminal", "deny"] = "terminal"` | Replace truncate alternative; reject old value, no silent migration |
| `ApprovalResult.approval_ref` in `core/protocols.py` | `Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")] \| None = None` | Type unchanged; validator requires non-None for APPROVED as well as PENDING |
| `IntentSettings.scope` | `Literal["latest_prompt", "session"] = "latest_prompt"` | Add |
| `IntentSettings.host_match` | `Literal["exact", "subdomains"] = "exact"` | Add |
| `IntentSettings.raise_on` | `frozenset[ImpactClass] = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})` | Add; validator requires SEND and HIGH_IMPACT, optional READ/WRITE |
| `DecisionContext.intent` | Remove `intent: str \| None = None` | Already planned for P4-04, not a new prompt-carrying replacement |
| `ApprovalSubject.call / decision / descriptor_fingerprint` in `core/protocols.py` | `ToolCall`; `Decision`; `Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] \| None` | Retain; required nullable fingerprint, ESCALATE validator, unchanged basis version |
| `ApprovalSubject.basis` | `def basis(self) -> str` | Retain core ownership/payload; no reason-message or call-ID additions |
| `Decision.approval` | `ApprovalOutcome \| None = None` | Retain validation and merge-reset semantics |
| `IntentSource.assess` in `core/protocols.py` | `def assess(self, call: ToolCall, ctx: DecisionContext) -> IntentState` | Retain synchronous state return; no digests in interface |
| `RouteRequest.intent_unmentioned` in `core/protocols.py` | `bool = False` | Retain, wire in P4-04 |
| Approval time/budget and intent TTL | `timeout_s: float = Field(120.0, gt=0, le=3600)`; `max_prompts: int = Field(20, ge=1, le=1000)`; `ttl_s: float = Field(43200.0, gt=0, le=604800)` | Retain types/defaults/ranges; clarify lifecycle semantics in implementations |

No new outcome, reason-code enum, fourth verdict, raw-text event field, preset field or public
core endpoint model is required. The local IPC records belong to escalation, digest snapshots
to intent. Policy parsers/fakes/exports/tests that depend on added settings are orchestrator
implementation follow-up, not edits authorized here.

## In-flight worker changes

**P4-01a (escalation package):** keep core's basis and closed result types; do not create a
second hash implementation. Implement the exact alphabet and strict answer field, ASCII-only
normalization, full escaping of labels and keys, fixed full-display limits, no truncate
approval, terminal-only SEND/HIGH_IMPACT/unknown routing and no retry-on-denial fallback.
Keep a deep argument snapshot and session-bound table; atomically consume a form attempt;
retain the modern form slot until its entry ends; handle question-budget reservation and
existing-entry answers at exhaustion. Emit independent references on approved as well as
pending results. Coordinate terminal routing with P4-01c; do not edit core or introduce a new
interface. Reconcile against owner-approved changes before altering the current implementation.

**P4-02 (intent package, hook and [intent]):** keep assess returning state, no policy import,
no prompt retention and no output. Implement explicit mailto/email semantics and fixed
kind-tagged digest format, latest-prompt snapshots including empty prompts, per-snapshot
expiry, bounded history/atomic updates, and exact/subdomain comparison. Accept the added
scope/host_match/raise_on settings only after the orchestrator supplies the core model;
assessment remains independent of impact. Preserve POSIX private storage and document
Windows assumptions; do not infer a session from the newest file. Handle bounded call
extraction conservatively and keep session-drift limitations visible. No automatic hook
installation or additional client support.

**Downstream coordination:** P4-01b owns the final fresh pipeline re-check, transport pending
gate, approval parser and event plumbing; P4-01c owns inspect/grant IPC, complete terminal
display and the Windows permission spike; P4-04 owns raise_on, result-flag propagation, router
ordering and context-field removal. P4-05 must update operator recipes and the distinction
between planned and implemented behaviour. The orchestrator must reconcile plan prose and
affected acceptance fixtures after sign-off; this task leaves the plan and its approval
record untouched. Default high-impact fixtures will need terminal approval or an explicit
`terminal_only = []` to exercise in-chat approval.

## Owner questions and recommendations

1. **Approve the safer terminal-only default for SEND and HIGH_IMPACT? Recommend yes,**
   retaining empty-set opt-in for the previously approved all-impact form behaviour.
   This revises the plan/PX-01 default, not permission to start another phase.
2. **Replace the approved truncate opt-out with deny? Recommend yes.** The current owner's
   complete-subject/single-use invariant takes priority; old `truncate` configurations
   should fail validation with a fixed migration explanation. Do not implement partial consent.
3. **Require explicit Windows credential/endpoint access controls with no weak fallback?
   Recommend yes.** P4-01c must prove the implementation. If standard-library facilities cannot
   meet it, return for an explicit dependency/platform decision; do not quietly ship defaults.
   The weaker, non-authorizing intent-record profile assumption remains documented separately.
4. **Approve latest-prompt scope, optional session/subdomains and additive read/write impact
   coverage? Recommend yes** with the defaults and bounds above. Exact/latest defaults are
   deliberate; the broader switches trade extra mismatch detection for continuity, never
   deterministic policy. Keep bare-host parsing outside this revision.
5. **Accept retained provisional 120 s / 20 questions / six symbols / 12-hour TTL?
   Recommend yes.** The design does not claim they are measured optima. Phase 6 sets any
   benign-task interruption target from data; no value of N is selected here.

No other unresolved choice blocks this docs deliverable. Owner sign-off, orchestrator core
changes and the Windows spike remain prerequisites to implementing the new choices.
