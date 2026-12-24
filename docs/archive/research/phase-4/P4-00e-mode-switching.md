# P4-00e: Runtime approval-mode switching

Date: 2026-11-20. Task: P4-00e (`task_900a24b4dc46`).
Status: **proposed; owner sign-off required**. Commands, key handling and protocol additions
below are planned, not implemented. ADR-0011 and ADR-0012 remain Proposed.

**Recommendation:** three named modes, deterministic startup resolution, one mode command,
and an `m` menu in the terminal UI. Secure default: runtime weakening is denied by the
server. An explicit startup opt-in permits interactive, time-limited weakening.

**Unresolved owner boundary:** an unconditional "same-user shell code cannot silently weaken
the proxy" guarantee is not achievable inside the existing same-user token/file/TTY trust
boundary. In particular, a pseudo-terminal can imitate the proposed confirmation. The default
blocks endpoint downgrades; the opt-in does not meet that stronger guarantee. Preventing
same-user replacement, restart, policy edits or simulated input needs a separately protected
authority and a broader design. Owner question 1 must resolve this, rather than treating a
TTY check or cooldown as authentication of a human.

## Inputs and authorized integration

Read the current owner decisions in ADR-0011 through ADR-0013 from
`phase-4/P4-00c-contract`, the merged approval/event models, the prior
[P4-00d report](P4-00d-design-decisions.md), [AGENTS.md](../../../../AGENTS.md), and the previously
reviewed brief, workflow and Phase 4 sources. This revises D14 only where stated and retains
the owner's accepted code field/alphabet, intent settings and Windows access controls.

The one authorized command `git merge --no-edit phase-4/P4-00c-contract` encountered conflicts
in the three ADRs. Inspection showed their incoming changes were owner-decision notes plus the
owner's approval-code adjustment; selecting the incoming versions preserved all those changes.
The same merge was completed with `git commit --no-edit`, producing `6d778cf`.
No second merge, rebase or push was run. Imported core/tests belong to the authorized merge;
P4-00e's own changes are measured against post-merge base
`6d778cff642ef11370cd7f967d98334eb2853704` and touch only its three owned documents.

Normative proposals: [ADR-0011 §§1a-1d](../../../decisions/0011-approval.md) and
[ADR-0012 §4](../../../decisions/0012-terminal-approval.md).
No client configuration, browser, external service or live-client behaviour was consulted for
this follow-up. Local PowerShell command syntax was inspected, not a binding installed.

## E1. Mode vocabulary and scope

**Options:** only the old recipes; three parsed presets; broad "safe/balanced/fast" modes
including intent/guard; a free-form settings editor. **Choice:** three approval-only modes:

| Label | Setting / CLI argument | in_chat | terminal_only |
|---|---|---|---|
| Secure | `secure` | true | send, high_impact |
| Terminal only | `terminal-only` | false | send, high_impact |
| In-chat convenience | `in-chat` | true | empty |

Each preset retains terminal=true, oversize=terminal, timeout_s=120, max_prompts=20.
Unknown impact remains terminal-only. Presets never approve calls, remove deterministic
blocks, clear taint, skip the router, change intent, alter full-display rules or select defense
mode `none`. No "always allow" mode exists.

**Security/convenience:** a short choice changes the interaction channel without bundling
unrelated protections. Intent's accepted scope/matching/impact/TTL controls stay in [intent];
including them would hide materially different retention and detection changes in a UX toggle.
**Switch:** add [approval].mode, default secure; replace the recipe-only convention, not the
existing low-level settings.

## E2. Startup precedence and effective settings

**Options:** presets replace explicit fields; explicit fields override defaults; reject every
mixed preset/custom policy. **Choice:** preset defaults, then explicit fields, once at startup.
For example:

```toml
[approval]
mode = "secure"
runtime_downgrade = "deny"
mode_lease_s = 300
oversize = "deny"             # explicit: remains deny in every runtime mode
```

Preserve the original explicit-field set. Reapply those values to every target; never treat
defaults materialized by model validation as operator overrides. In this example, switching
to in-chat can never restore terminal fallback for an oversized form. An explicit
terminal_only=["send","high_impact"] also stays in force when selecting in-chat: the UI must
show that customization rather than claim that all known impacts can use forms.

The existing `policy validate` command displays a bounded approval-only effective-settings
table with preset/override provenance and every target's availability and effective change.
Selected invalid settings fail validation; nonselected invalid targets are shown unavailable.
Without [approval], validation reports disabled and the mode command cannot enable it.
With terminal=false there is no endpoint and no runtime switch; startup mode selection still
works. Neither validation nor mode control edits policy or client files.

**Security/convenience:** familiar explicit override precedence, no hidden removal of a local
restriction; the custom badge explains why selecting a preset may be a no-op.
**Switch:** retain the six existing fields, add mode and the two startup-only controls in E5;
no arbitrary runtime setter or hot reload.

## E3. One command and one-key access

**Options:** editor recipes, chat/MCP control tool, automatic cycling, or explicit local menu.
**Choice:** `mcp-security-proxy mode` opens the local three-mode menu; `mode secure`,
`mode terminal-only`, `mode in-chat` choose a target directly. Stronger choices apply
immediately. Weaker ones show confirmation only if startup opted in. `mode --list` is
read-only. An optional `--instance ID` pins the exact proxy, including for approve.

Inside the foreground approve UI, `m` opens the same menu even with zero pending approvals.
Keys 1/2/3 select Secure/Terminal only/In-chat; weakening requires its additional default-no
confirmation. `q` exits. Do not cycle blindly: direction and effect depend on overrides.
No --yes, --all, toggle-to-next, tool-call operation or hook input can weaken settings.
Call confirmation and mode selection are separate screens; queued keys cannot answer both.

**Security/convenience:** one short command or one key reaches the setting without editing
files; the required confirmation is intentional extra friction for a weaker mode.
**Switch:** mode is a new command requiring this owner's sign-off; it is not claimed as
already implemented or authorized for execution in this docs task.

## E4. What counts as weakening

**Options:** order names, compare booleans, or compare the effective acceptance surface.
**Choice:** compare allowed approval-channel sets for every impact (including unknown), size
class and supported client-capability case. A subset is stronger, equal sets are a no-op, and
any new path is weaker/incomparable. Policy/intent/guard are identical across the comparison.

Default order, strongest first: terminal-only, secure, in-chat. Explicit overrides can make
two targets equivalent or unavailable, so names are not sufficient. An equivalent request
does not change the current label/revision, invalidate consent or refresh a deadline; report
"unchanged" and show effective settings. Treat unexpected mixed transitions as weakening.

**Security/convenience:** a renamed preset or customized channel cannot bypass confirmation;
no needless interruption when the effective behaviour is the same.
**Switch:** none for comparison or fail-closed classification.

## E5. Anti-downgrade default and opt-in

**Options:** confirmation by default; deny runtime weakening; OS-isolated human authorization;
a fake assurance from typed code/cooldown. **Choice:** add
`runtime_downgrade: "deny" | "confirm"`, default deny. The server rejects weakening under
deny regardless of TTY/nonce/confirmed flags. Tightening is sticky until restart, including
when returning to the startup mode would weaken the current state.

An owner deliberately selecting confirm at startup accepts the same-user limitation: the
official client requires interactive stdin/stdout, displays instance and effective deltas,
then asks a default-no confirmation. The server validates a single-use prepared change and
all startup restrictions, but cannot attest that a human answered it. Policy editing and
process replacement remain outside the existing boundary even with deny.

**Security/convenience:** the default adds no mode API that silently weakens a running proxy;
full bidirectional convenience requires one explicit setup choice. It does not promise
same-user tamper resistance. **Switch:** the two-value startup control replaces no invariant.
Owner question 1 is a required decision before shipping the opt-in. A separate OS principal,
protected policy and trusted user-input path would be a different architecture, not an extra
boolean or client hook.

## E6. Lease, return target and renewal

**Options:** remember the last choice; unlimited temporary mode; cooldown; finite lease.
**Choice:** `mode_lease_s = 300`, integer 30..900, set only at startup. A weakening returns
to the exact preceding stronger stable configuration, not necessarily startup.
First lease deadline is established at successful commit; a preparation binds its duration.
Subsequent weakening within the lease requires confirmation but cannot move that deadline.
An immediate tightening that is still below fallback keeps the original lease; reaching or
exceeding fallback ends the lease and becomes stable. Repeating a target is a no-op.

For any active lease, the fallback's allowed paths must be a subset of the leased target's.
Reject an incomparable replacement violating this relation; first restore fallback, then
request a new target. This prevents "automatic restoration" from actually weakening a call
class. Expiry is a state gate checked before answers, grants and final dispatch, not merely
a background timer. No persistence, no renewal via reconnect/list/keypress; a fresh lease
after expiry needs another explicit confirmation. No cooldown is proposed.

**Security/convenience:** bounded exposure without repeatedly editing policy, and an earlier
tightening is preserved. A timer cannot authenticate the user and a cooldown would mainly
slow legitimate work. **Switch:** bounded duration only; zero, infinity, "forever" and endpoint
duration overrides are invalid.

## E7. Session/instance selection and persistence

**Options:** workspace-wide global preference, all proxies, latest active process, or one exact
instance. **Choice:** one proxy process/session only. Auto-select only one reachable eligible
instance; otherwise require interactive selection or exact --instance ID. Never infer from
CWD, tool text, project paths, session recency or an environment variable. No --all or remembered
last target. Restart uses its startup policy and a fresh instance ID/token.

**Security/convenience:** the simple one-proxy case stays one command, while several proxies
cannot be silently changed together. A dead instance is an error, not a reason to switch a
different one. **Switch:** only the explicit instance selector; persistence is deliberately
not configurable in Phase 4.

## E8. IPC and concurrent operators

**Options:** extend v1 without negotiation; arbitrary settings JSON; dedicated versioned
operations with a prepared snapshot. **Choice:** protocol v2; mode_status, mode_prepare,
mode_commit as specified in ADR-0012. Reject v1/unknown versions without mutation fallback.

Server-resolved targets and expected revision prevent a stale UI overwriting another choice.
A 256-bit prepared-change ID binds before/after settings, instance, revision, transition class,
lease rule and fallback; expiry 30 seconds, one live preparation per instance, single use.
A stronger preparation may supersede a pending preparation so a weakening prompt cannot
stall tightening; competing weaker preparations receive busy. Display countdowns are not
snapshot equality keys.
Official clients commit stronger changes directly; weakening requires confirmed=true after
display. This flag is not human authentication. Lost commit response: read status, never
silently resubmit consent. Invalidated/stale preparations require reopening the screen.

**Security/convenience:** exact changes are reviewed once, concurrent confirmations cannot
apply to new settings, and old clients cannot bypass the new consent generation.
**Switch:** none for IPC authentication, revision checks or full-state binding.

## E9. Outstanding approvals and dispatch

**Options:** retain old grants, migrate them, or revoke on every effective change.
**Choice:** a monotonically increasing mode revision, zero at startup, attached to entries,
grants, queued questions, preparation and approved/pending results. Every applied transition
and expiry invalidates old consent and closes old form waits. No question-budget refund,
reset, taint reset or automatic new-channel prompt.

Keep ApprovalSubject.basis at approval-basis/1; subject identity and mode freshness are separate.
The pipeline checks both the fresh subject and current revision, and final audit/handoff is
serialized with changes. Preserve one call_checked event: if transport currently awaits
between final checking and upstream submission, P4-01b must place the gate at that boundary.
Already submitted actions cannot be undone; do not advertise a mode switch as cancellation.

**Security/convenience:** a form or grant from weaker settings cannot cross a stronger switch;
users must retry interrupted approval requests. **Switch:** none; stale consent is never valid.

## E10. Telemetry and audit failure

**Options:** free-form logs; piggyback only on the next tool call; fixed control events plus
mode snapshots. **Choice:** add approval_mode_control to EventType, with the typed fields below.
Record startup, applied/denied/no-op transitions and expiry. Call events carry the snapshot used
at the final gate. Reuse configured proxy session/server IDs and layer escalation; tool_name
is absent. Control-event verdict refers only to acceptance of the control request.

Only enum settings, booleans, bounded numbers and fixed reason codes enter new fields.
No raw user input, credentials, nonce, endpoint, arbitrary rationale or intent text.
Under serialized publication, audit a weakening before applying it; on failure do not weaken.
A stronger change/expiry revokes immediately even if the event fails. Any control-audit
failure latches defended dispatch closed until restart, preventing retention of weak state
or unaudited future actions. Do not reset or disable the sink.

**Security/convenience:** the operator can see real effective settings despite overrides;
audit availability is required for ongoing defended work.
**Switch:** none; optional fields retain schema version 1 and same-release-reader requirements.
This proposes an additive event type; no accepted ADR or event implementation is edited here.

## Manual keyboard bindings

All proxy commands below are **planned**. These are documentation examples for users after
implementation, not executed commands or automatic changes to a profile/client configuration.

The planned portable binding is inside the proxy: start approve in a separate user-controlled
terminal, then press `m`. The mode menu exists with no pending call. Terminal tab-focus
shortcuts can reach that window; no client-specific integration is required.

| User action to bind manually | POSIX shell launch | PowerShell launch |
|---|---|---|
| Open the mode picker | `mcp-security-proxy mode` | `& mcp-security-proxy mode` |
| Open persistent approval UI | `mcp-security-proxy approve` | `& mcp-security-proxy approve` |
| Request strongest preset | `mcp-security-proxy mode terminal-only` | `& mcp-security-proxy mode terminal-only` |

A launcher must create/focus an **interactive terminal**, not a background shell or agent tool.
For several proxies, append a full instance ID selected from mode --list; never bind a
credential. Bind the picker rather than a silent cycle or a pre-confirmed weaker command.

Example opt-in binding in a user's existing interactive PowerShell session with PSReadLine:

```powershell
Set-PSReadLineKeyHandler -Chord 'Alt+m' -ScriptBlock {
    & mcp-security-proxy mode
}
```

POSIX Bash equivalent for a user to test in their own interactive shell:

```bash
bind -x '"\em":"mcp-security-proxy mode"'
```

These bindings affect that shell session only unless the user chooses to save them.
Use at an idle prompt; terminal/line-editor key capture and restoring the editable line require
P4-01c/manual UX verification. Only the locally available PowerShell command's
-Chord/-ScriptBlock syntax was inspected; no binding or proxy command was run here.
A host that reserves Alt+m should use a manually chosen free chord or the built-in `m` menu.

**Claude Code:** the reviewed repository evidence establishes elicitation/hooks, not a verified
native binding that launches arbitrary local commands as the human. Do not invent a Claude
keybindings schema or promise that a slash command bypasses the agent. The supported plan is
a manually configured terminal shortcut/tab to the separate approve UI, then `m`, while Claude
remains open. A future client-native shortcut must be verified separately, launch only the same
local picker, and cannot auto-confirm or send an MCP downgrade request. No real configuration
may be read or edited by this task.

## Core and worker handoff

Exact proposed contracts below are for the orchestrator after sign-off; none is implemented
by P4-00e. Existing field bounds remain. All new models are frozen like existing core models.

| Contract | Proposed exact fields/type or signature |
|---|---|
| ApprovalMode (new StrEnum) | SECURE="secure"; TERMINAL_ONLY="terminal-only"; IN_CHAT="in-chat" |
| ApprovalSettings additions | `mode: ApprovalMode = ApprovalMode.SECURE`; `runtime_downgrade: Literal["deny", "confirm"] = "deny"`; `mode_lease_s: int = Field(default=300, ge=30, le=900)` |
| ApprovalOverrideField (type alias) | `Literal["in_chat", "terminal", "terminal_only", "oversize", "timeout_s", "max_prompts"]` |
| ApprovalModePolicy (new) | `startup: ApprovalSettings`; `explicit_fields: frozenset[ApprovalOverrideField] = frozenset()`; startup stores the original resolved values used for overrides |
| Pure resolver in core | `resolve_approval_mode(policy: ApprovalModePolicy, target: ApprovalMode) -> ApprovalSettings`; preset, then original explicit fields, while retaining startup runtime controls |
| ApprovalModeSnapshot (new) | `settings: ApprovalSettings`; `revision: int = Field(ge=0)`; `custom: bool`; `fallback: ApprovalSettings \| None = None`; `lease_remaining_s: int \| None = Field(default=None, ge=0, le=900)`; `dispatch_blocked: bool = False` |
| ApprovalModeSource (new Protocol) | `def snapshot(self) -> ApprovalModeSnapshot`; synchronous, local, applies due expiry first; remaining seconds are display-only, internal monotonic deadline is authoritative |
| ApprovalResult addition | `mode_revision: int \| None = Field(default=None, ge=0)`; require non-None on APPROVED/PENDING, including static configured approvers at revision 0 |
| Decision addition | `approval_mode_revision: int \| None = Field(default=None, ge=0)`; set with APPROVED/PENDING, drop on merge like approval; no revision can turn a block into allow |
| EventType addition | `APPROVAL_MODE_CONTROL = "approval_mode_control"` |
| ApprovalModeTelemetry (new) | `settings: ApprovalSettings`; `revision: int = Field(ge=0)`; `custom: bool`; `fallback_mode: ApprovalMode \| None = None`; `lease_remaining_s: int \| None = Field(default=None, ge=0, le=900)` |
| SecurityEvent additions | `approval_mode: ApprovalModeTelemetry \| None = None`; `approval_mode_previous: ApprovalModeTelemetry \| None = None`; `approval_mode_action: Literal["startup", "tighten", "relax", "expire", "request"] \| None = None`; `approval_mode_result: Literal["applied", "denied", "noop"] \| None = None` |

Optional telemetry fields are required by validation for the control event as appropriate:
current snapshot/action/result always, previous snapshot for applied non-startup transitions;
call_checked has current snapshot when approval is configured. Applied/no-op control requests
use ALLOW, denied ones BLOCK. Fixed reason codes are listed in ADR-0011 §1d.
No ApprovalOutcome/EscalationCode changes or basis-version bump; stale grants reuse
escalation.stale. IPC preparation and state mutation methods stay internal to escalation;
core exposes only resolution and an observation protocol, never SDK or OS types.

- **Orchestrator/core:** add/review the contracts, validator/merge semantics, fixed control
  reasons and serialization/telemetry requirements; adapt fakes/tests and exports. Preserve
  the imported owner's approval_code/alphabet and intent decisions.
- **P4-01a:** own the state controller in escalation, immutable snapshots, revision attachment,
  effective-path comparison, expiry gates, shared serialization with pending/granted tables,
  prompt-slot invalidation and unreset question counters. Depend on core's pure resolver;
  do not mutate a settings object held by another request.
- **P4-01b:** parse startup mode/explicit presence, display effective policy validate output,
  inject the state source, return/check mode revisions and snapshots in pipeline/transport,
  and preserve the final no-gap dispatch/audit boundary and one call event. No defense-mode
  or intent changes. Without approval section, preserve current denial behaviour.
- **P4-01c:** implement mode command, instance chooser, foreground approve UI and m/1/2/3 keys,
  v2 authenticated operations and revision-bound grant, strict TTY/confirmation behaviour,
  stale-screen errors, secure Windows endpoint, UI refresh on external changes/expiry and
  manual-keybinding verification. Keep CLI ownership serialized with P4-01b as already planned.
- **P4-02/intent:** no changes; accepted switches remain independent of approval modes.
  P4-05 can later incorporate the user-facing instructions; no plan files are edited here.

Implementation acceptance cases (specified, **not run**): preset/override resolution and
source reporting; invalid alternative modes; multiple/dead instances; no confirmation for
stronger changes; server rejects forged confirmation under deny; non-TTY weakening refusal;
nonce/version/replay/stale-screen rejection; lease expiry despite delayed timer; no renewal by
no-op, reconnect or nested weakening; restoration never weakens a class; grant/form/mode race;
no stale dispatch after the final gate; mode churn cannot reset budget; audit failure during
weakening and expiry; fixed-field telemetry privacy; POSIX/Windows manual keyboard behaviour.
The same-user opt-in limitation is tested/documented as a limitation, not hidden behind a
passing mock-TTY test.

## Owner questions and recommendations

1. **Choose the security boundary explicitly. Recommend deny-by-default runtime downgrades,
   with optional confirm only if the existing same-user threat limitation is accepted.**
   This means tightening is sticky by default; bidirectional one-menu switching needs one
   startup opt-in. If the literal same-user guarantee is mandatory, do not ship the confirm
   path yet: authorize a separate protected-principal/trusted-input design. A TTY/cooldown alone
   cannot satisfy it. This is an unresolved requirement trade-off, not an implementation detail.
2. **Approve the new mode command, persistent approve menu and protocol v2? Recommend yes.**
   Three modes, explicit target/instance, no automatic cycling, MCP control or hidden persistence.
   Manual terminal shortcuts cover Claude without inventing unsupported native bindings.
3. **Approve preset defaults plus persistent explicit overrides? Recommend yes.**
   Preserve source-field presence, show effective settings and custom badges; no intent/guard
   changes bundled into a mode and no endpoint with terminal=false.
4. **Approve a 300-second lease bounded to 30..900 seconds and restoration to the preceding
   stronger state? Recommend yes.** No cooldown or silent renewal, no remembered runtime mode;
   a stronger intermediate choice must not be undone by restoration to a weaker startup mode.
5. **Approve revision-based consent invalidation and fixed control audit events? Recommend yes.**
   Pending forms/grants become stale; the final dispatch gate and sink failure rules are
   mandatory. These are new core/event implementation tasks for the orchestrator.

P4-00e supplies a reviewable design, not owner acceptance of these answers. No runtime checks
are required for this docs task; only the documentation diff and branch state are verified.
