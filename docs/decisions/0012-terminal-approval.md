# ADR-0012: Terminal approval channel (`mcp-security-proxy approve`)

- **Status:** Accepted (2026-11-20), by the owner, subject to the P4-01c demonstration below. Proposed 2026-11-19. The channel itself was settled by PX-01 decision 1 and the
  approved [Phase 4 plan](../archive/plans/phase-4.md#45-terminal-channel-mcp-security-proxy-approve-in-scope).
  P4-01c must demonstrate the IPC requirements below before the endpoint is merged; an
  infeasible requirement returns to the owner, not to a weaker silent fallback.
- **Revised:** Revised 2026-11-20 by the P4-00d design session.
  Changes remain proposed until owner sign-off. Options and worker deltas:
  [P4-00d](../archive/research/phase-4/P4-00d-design-decisions.md).
- **Owner decisions (2026-11-20):** accepted user-only Windows access for the pipe and the
  discovery files with no weak fallback; P4-01c must prove it. A runtime approval-mode switch
  (one command or one key) is being designed as P4-00e and may extend the endpoint protocol.
- **Revised:** Revised 2026-11-20 by P4-00e. Runtime controls and protocol v2 were accepted by the owner on 2026-11-20.
  [Options and owner questions](../archive/research/phase-4/P4-00e-mode-switching.md).
- **Deciders:** project owner; orchestrator
- **Related:** [project brief](../project-brief.md) §2, §3 E;
  [ADR-0011](0011-approval.md); [PX-01](../archive/research/PX-01-product-ux-proposal.md)

## Context

A client hook or reviewer can answer an in-chat form (ADR-0011 §8); some clients cannot show
forms, and some subjects do not fit in one. Brief E2 calls for a reliable terminal interaction
where available. The stdio proxy's streams belong to the client, so a second terminal reaches
the proxy through a local endpoint. Returning a pending block avoids holding a tool request
open while the user changes terminals. Client behaviour is historical evidence from S3 and
PX-01, not newly verified by this design session.

## Decision

### 1. Flow: approve, then the agent repeats the call

When an escalation cannot use a form (channel unavailable, `in_chat = false`, terminal-only
impact or unknown impact, or `oversize = "terminal"`), use the terminal only if enabled and
securely available. Record a pending entry bound to the session and subject basis
(ADR-0011 §5), then return `PENDING` with channel `terminal`. The fixed blocked tool result
says approval is pending, names `mcp-security-proxy approve`, and says the call can be repeated
after approval. No endpoint, token, arguments, approval ID or code enters that message.

The user runs `approve` in another terminal, selects one pending entry and explicitly
confirms the complete subject. Confirmation atomically changes that entry from pending to
granted. A matching retry atomically consumes it once, followed by the pipeline's fresh
re-check before upstream dispatch. The pending entry expires `timeout_s` after creation;
the grant expires `timeout_s` after confirmation. Listing or retry does not extend either
deadline. A duplicate pending call reuses its entry. A changed call cannot consume an old
grant; it needs a new question and spends new question budget.

Concurrent confirmations cannot create multiple grants. Lost confirmation responses are
safe: repeating `grant` reports the existing state without extending its lifetime. A replay
after consumption never grants again. Process restart invalidates every pending entry and
grant. The initial and retry events share only the independent random `approval_ref`.

### 2. The command and what is shown

- Require both stdin and stdout to be TTYs. No `--yes`, batch approval, piped confirmation,
  approval through command-line arguments or remembered consent.
- First show a bounded list of proxy/session labels, server, tool, impact, expiry and opaque
  entry selectors. Selection alone never grants. Retrieve one immutable entry, then show
  the server, tool, impact (or unknown), every fixed reason, descriptor fingerprint (or
  unavailable), remaining lifetime and **all argument keys and values**.
- Escape all untrusted labels, keys and values with ADR-0011's JSON rules, including non-ASCII,
  control and terminal escape characters. Never render Markdown, ANSI supplied by data, tool
  descriptions, prompt text or arbitrary upstream prose as instructions.
- Page the selected display internally if needed, with explicit continuation to its end;
  do not invoke an external pager. Only then offer `Approve this one call? [y/N]`.
  Accept ASCII `y` or `yes`, case-insensitive after ASCII whitespace trimming; every other
  response, EOF or interrupt leaves it ungranted. One confirmation grants one exact snapshot.
  Local cancellation exits without granting; the pending entry may be revisited until expiry.
- A typed random code is required for forms, not for this authenticated interactive channel.
  It adds typing without separating the same-user attacker from the user. There is no UX
  setting that removes the final confirmation.
- Full display is required, not unlimited input. The selected-entry response must fit the
  1 MiB frame limit including JSON encoding; otherwise it is unavailable with
  `escalation.oversize`. Never approve a truncated, redacted or partly transferred subject.
- No SDK or guard imports, client configuration access, export file, or approval transcript.
  Sensitive subject data lives in bounded process memory until the entry ends; it can be
  visible in the user's terminal scrollback, which the operator documentation must state.

### 3. Local endpoint (implementation proof required in P4-01c)

- Start only with `[approval]` and `terminal = true`. Close on exit, invalidate grants and
  remove only this process's discovery file. Endpoint failure means terminal approval is
  unavailable; it never enables an otherwise forbidden form.
- **POSIX:** Unix socket `0600` in a private per-proxy directory `0700`; verify directory
  and discovery-file ownership and modes, reject symlinks, and check peer UID where available.
- **Windows:** local named pipe with an unpredictable per-proxy name, first-instance
  creation, remote clients rejected, and an explicit protected DACL restricted to the current
  user's SID with the necessary connection rights. Do not grant broad access or pipe-instance
  creation rights to other users. Protect and verify the discovery directory and file with an
  explicit user-only DACL too; inherited profile defaults alone are insufficient.
  A client must validate that it connected to the expected user's endpoint before sending
  the token. The spike must demonstrate the API/rights choices and denial to another local
  user; `ctypes` may call Windows APIs, with no new dependency. OS administrators and
  same-user processes remain outside this isolation guarantee.
- If required ownership, ACL, endpoint identity or local-only checks cannot be established,
  refuse the terminal channel with `escalation.unavailable`. No
  `allow_insecure_permissions` switch; Windows is not a weaker security mode.
- **Discovery:** one bounded, atomically published file per proxy in the verified private
  directory. Fields: protocol version, random instance ID, local endpoint, random token and
  opaque proxy session label. No working directory, prompt, destination or arguments.
  Create with exclusive/no-follow semantics and restrictive permissions before exposing a
  token; reject unexpected owner, link/reparse point, version or endpoint type when reading.
- **Token:** 32 random bytes from `secrets`, encoded URL-safe; new each process start,
  never passed in argv, environment, MCP traffic, events or logs. Every IPC request is
  authenticated before listing or returning subject data, with constant-time token comparison.
  This is a bearer credential supplementing OS access control, not replacing it.
- **Protocol v2 (P4-00e proposal; v1 was the prior design):** four-byte big-endian length plus
  UTF-8 JSON object, maximum 1 MiB per frame.
  Bound reads, deadlines and response sizes before allocation; reject malformed, oversized,
  unknown-version or unknown-operation requests. Never pickle or use TCP fallback.
  `list` returns bounded/paged metadata; `inspect` takes one entry ID and returns its full
  immutable display snapshot and basis; `grant` takes that entry ID and displayed basis.
  The server compares both to the still-pending entry and its lifetime atomically; v2 adds
  the mode revision and operations in §4.
  A basis is not a credential; authenticated access remains mandatory.
- Ignore unreachable or invalid discovery files and bound connection time per file.
  Do not delete another process's file based on PID reuse or a timeout. Standard library only.
  Versioning permits a separately reviewed future protocol for quarantined-result release;
  that feature is not Phase 4 scope.

### 4. Runtime mode UI and protocol v2 (P4-00e, proposed)

The following commands/UI are **planned**, not implemented. They change only approval
channel selection under ADR-0011 §§1a-1d; they cannot grant calls or change policy/intent.

| Invocation | Behaviour |
|---|---|
| `mcp-security-proxy mode` | interactive instance selection if needed, then a three-mode menu |
| `mcp-security-proxy mode --list` | read-only list of reachable instances and effective modes |
| `mcp-security-proxy mode <secure\|terminal-only\|in-chat> [--instance ID]` | select an exact target, apply a strengthening or open the required weakening confirmation |
| `mcp-security-proxy mode --instance ID` | open the menu for one exact opaque instance ID |
| `mcp-security-proxy approve [--instance ID]` then `m` | open that same mode menu, including when no approvals are pending |

No `--all`, hidden "current project" selection, shell-environment default target, next-mode
cycling or saved last-target preference. Auto-select only when exactly one reachable eligible
instance exists. With several, an interactive invocation requires explicit selection; a
noninteractive mutation without a full exact instance ID fails. Listing IDs is not a credential.
A disappearing/restarted instance is an error; never redirect its request to another one.

The approve interface retains a foreground menu after entry completion, with `q` to leave
and `m` to change mode. Its persistent header shows selected instance, current effective
mode, custom-override badge, available channels and lease countdown/fallback. In the mode
menu, keys `1`, `2`, `3` select Secure, Terminal only and In-chat convenience, respectively.
A stronger selection takes effect immediately and reports the new state; a weaker selection
is disabled under `runtime_downgrade = "deny"`, otherwise opens the default-no confirmation
showing the effective differences, exact instance, duration and restoration target.
Selecting a mode never also confirms a pending call. Cancel/EOF/interrupt makes no change.

Key handling is active only at the named menu: `m` inside argument paging, call approval,
mode confirmation or a code entry is data/invalid input, never a hidden mode command.
Drain already queued keys when entering a confirmation; auto-repeat cannot select and confirm.
The built-in one-key menu is the supported binding independent of shell/client key maps.
Manual external launch bindings are documented in the
[P4-00e report](../archive/research/phase-4/P4-00e-mode-switching.md#manual-keyboard-bindings);
never install or edit client/shell configuration automatically.

**Protocol v2** replaces v1 for this feature. Retain the 1 MiB framing, authentication and
access-control requirements. Advertise version 2 in discovery; older clients must report
incompatibility, with no fallback to an unchecked v1 grant or mode request. Existing
`list`/`inspect` responses include the entry's mode revision, and `grant` additionally
requires that revision to match. Add the following exact operations:

| Operation | Input beyond version/token/instance ID | Result / effect |
|---|---|---|
| `mode_status` | none | startup/current effective settings, revision, override field names, available targets, remaining lease and fallback; read only except enforcing expiry |
| `mode_prepare` | target mode enum, expected revision | resolve server-side; reject forbidden/invalid/stale targets; return exact before/after settings, transition class, confirmation requirement, lease/fallback and a random prepared-change ID |
| `mode_commit` | prepared-change ID, expected revision, `confirmed: bool` | atomically consume preparation and revalidate instance/revision/expiry/transition rules; publish exactly the prepared target if allowed |

The server, not client flags, classifies the change. `confirmed = true` is needed for an
opted-in weakening and never overrides startup `runtime_downgrade = "deny"`.
The official client sends it only after TTY display/confirmation; this flag is expressly
**not** proof against same-user code. Stronger direct commands automatically prepare and
commit with `confirmed = false`, retaining the one-command UX.

A prepared-change ID has 256 random bits, is process/session-local, single use, expires after
30 seconds, and binds effective before/after settings, revision, lease rule and fallback.
The first lease starts at successful commit; a preparation binds its duration. Within a lease,
it binds the existing deadline, which cannot move. Display countdowns are not equality keys.
Permit at most one live preparation per instance. A stronger preparation may supersede an
older preparation (making its confirmation stale); a competing weaker preparation returns
busy. Thus a pending weaker confirmation cannot delay a strengthening for 30 seconds.
Cancel/timeout may leave the slot until its short expiry. No preparations or nonces in logs/discovery/MCP. Unexpected keys,
types, enum values, token failures, stale revisions or expiry fail closed with fixed errors.
An effective change increments revision; a no-op does not. Replay cannot apply or renew it. After a lost reply,
read status, do not silently prepare/confirm again.

Every effective change/expiry invalidates older pending forms/grants/preparations as ADR-0011 specifies.
A confirmation screen that becomes stale must be reopened against the new state; do not
silently merge competing operator changes. Entry approval and mode switching share the
same serialized state owner, avoiding a grant/change race. No mode operation resets question
counts, withdraws audit requirements or rewrites disk policy.

### 5. Residual risk

A same-user process with an unrestricted native shell can read the token, run a pseudo-terminal,
edit policy or bypass the proxy. A client hook with such OS access can do the same. The terminal
channel separates approval from the client's chat response path; it does not prove a human
is present against malicious local code running as that user. Escaping prevents control-sequence
execution, not a person misunderstanding harmful arguments. No approval bypasses a policy
`BLOCK`, descriptor rejection, result quarantine, failed audit or the fresh basis check.

## Consequences

- The planned channel works independently of client elicitation support and can show larger
  calls than a form, up to its explicit transport bound.
- Selection plus one confirmation limits typing while preserving one-call consent.
- The endpoint adds a local attack surface, protected by OS permissions and a separate token.
- Secure Windows operation is an acceptance requirement still to be demonstrated, not a
  verified fact. If the spike cannot meet it, the owner must decide the implementation path.
- Revisit after the IPC spike or measured approval fatigue; do not weaken invariants to avoid
  that review.

## Note 2026-11-29 (no localhost HTTP approval page)

Owner decision, recorded with the Phase 5 revision 2 pull request: approvals are never offered
through a web page served on `127.0.0.1` (or any local HTTP endpoint). The agent can reach
loopback addresses itself, through a fetch MCP server or its own shell, and could approve its
own request; other local software and web pages can reach them too. Out-of-band approval stays
a real terminal (this ADR) or, in a future ADR, a native OS dialog raised by the proxy process.
