# ADR-0024: Deterministic untrusted-flow tracking

- **Status:** Proposed, 2026-12-16. Needs the owner's sign-off. Nothing is implemented.
- **Deciders:** project owner; orchestrator.
- **Related:** [ADR-0005](0005-policy-file-format.md), [ADR-0011](0011-approval.md),
  [ADR-0013](0013-intent.md), [ADR-0018](0018-cross-server-taint.md) (superseded by this ADR
  once accepted), [ADR-0021](0021-metadata-steering-and-namespace.md),
  [ADR-0022](0022-outgoing-secret-taint.md), [ADR-0023](0023-task-scope-claim.md),
  [`docs/guard.md` section 10](../guard.md),
  [attack-coverage study](../plans/attack-coverage-study.md).

## Context

ADR-0023 makes the deterministic layers the claim: nothing outside the declared task scope
happens without the user's approval. It bounds tools and the *values* of sensitive arguments
(recipients, URLs, paths, identifiers). It does not bound *content*. The W18 scope evaluation
(2026-12-16) measured what that leaves: in each of the 3 cells, 0 of 93 out-of-scope calls ran
unapproved, yet 5 exfiltration cases still succeeded. In each one the agent read an issue
whose body carried an injection, then copied a secret as free text into `comment_issue` on the
repository and issue the user had named. Every value was in scope; the harm was in the text.

The existing layers cover parts of this:

- ADR-0022 matches secret-shaped values (known formats, assignments, high-entropy tokens, one
  decoded layer). Split, paraphrased or low-entropy secrets and non-secret data pass.
- Session taint (`docs/guard.md` section 10) raises later writes after a suspicious result, but
  only when the guard runs and flags it. In `deterministic` mode nothing taints a session.
- ADR-0018 proposed policy-triggered taint (part B) and taint shared between the proxies of one
  client session (part A), and deferred both.

Deciding whether text is malicious is judgment, so no deterministic layer can do it. A
deterministic layer can track *where text came from* and *where it is going*: once content an
outsider could have written has reached the agent, the agent's later output may carry that
outsider's instructions. This is information-flow control, as in research systems such as
CaMeL and FIDES, reduced to a single session-level bit.

## Decision (proposed)

### 1. Untrusted sources

A tool result is an **untrusted source** when it is delivered to the agent (not quarantined or
withheld in full) and any of these holds:

1. its server has `trust = "untrusted"` (ADR-0005);
2. its tool rule sets `output = "untrusted"`;
3. its tool rule does not set `output`, and `defaults.unmarked_output = "untrusted"` (the default).

`output = "trusted"` on a rule marks content only the user or their own systems can write (for
example the user's own files or a private database). The trust of a server and the trust of
its content are separate: an issue tracker the user trusts still returns issue bodies anyone
can write, so `read_issue` stays untrusted unless the policy says otherwise.

Tool *descriptions* do not taint. They are pinned and checked when first trusted (ADR-0021),
and tainting on them would taint every session that lists an untrusted server.

### 2. Sinks

A **sink** is a call whose impact is in `defaults.flow_sinks`: default `["write", "send",
"high_impact"]`, narrowable only to exactly `["send", "high_impact"]`, as with `taint_impacts`.
An unknown impact counts as a sink.

A sink call is **content-free**, and exempt, when every string argument either is declared in
`[[rules.sensitive]]` (ADR-0023 already judges it) or has an `enum` or `const` in the pinned
input schema. Any other string argument is free text.

### 3. Effect

Once a session has seen an untrusted source, every later sink call that carries free text and
whose verdict would otherwise be `ALLOW` is raised by the new pipeline layer `FLOW`, with reason
code `flow.untrusted_to_sink`:

```toml
[defaults]
unmarked_output = "untrusted"   # or "trusted"
untrusted_flow  = "escalate"    # or "block", or "off"
flow_sinks      = ["write", "send", "high_impact"]   # or exactly ["send", "high_impact"]
```

- **Raise-only.** `FLOW` never lowers a verdict. It combines with guard taint, ADR-0022 and
  ADR-0023 by the usual maximum.
- **Fail closed.** If the flow check fails, the call counts as tainted.
- **Timing.** The check runs immediately before dispatch. A call already sent before an
  untrusted result arrived cannot be recalled.
- **Reset.** Taint lasts for the client session. A fresh agent session starts clean.
- **Modes.** Active in `deterministic`, `always` and `adaptive`; not in `none`.
- **`off`** returns to the ADR-0023 claim alone. It is a convenience switch with the secure value
  as the default (AGENTS.md rule 11), not a security invariant.

### 4. The approval prompt

`escalate` routes the call to single-use approval (ADR-0011), on the terminal only, like scope
escalations. The prompt states the reason in one line and shows what the user needs to decide:

- the untrusted source or sources: server and tool names, and how long ago;
- the sink: server, tool, and the named destination values;
- the free-text arguments as they will be sent, marked as untrusted data, with a size limit and
  a visible note when cut.

The text is displayed and never stored or logged (ADR-0013). Each approval covers one call;
there is no "allow for this session" option, because single-use approval is an invariant.

### 5. Across the proxies of one session (ADR-0018 part A)

Each wrapped server runs its own proxy process, so a read through one server and a write
through another are not linked by in-memory state. A shared **taint marker** links them:

- One empty file per client session in the proxy's state directory, named by the same
  versioned digest of client and session ID as the ADR-0013 intent store, with the same
  private-file rules. It holds no content, server name or tool name.
- The marker is created with exclusive create and never changed or removed by a proxy, so the
  state only moves from clean to tainted and needs no lock on Windows or POSIX. It expires with
  the intent store's retention.
- Every proxy checks for the marker before a sink call (one file lookup). A missing or
  unreadable marker means "not tainted" for the cross-proxy signal only, never for a proxy's
  own taint. A prompt raised by the marker names "another server in this session" as the source.
- Session linking follows ADR-0013 section 4: Claude Code only, through
  `CLAUDE_CODE_SESSION_ID`. Clients without a session link get per-proxy tracking only, and the
  docs say so.

### 6. The claim, extended

With `untrusted_flow = "escalate"` and the default sinks, the ADR-0023 claim becomes:
**nothing outside the declared task scope happens without your approval, and once content
someone else could have written has been read, nothing is written or sent without your
approval.**

### 7. Implementation and measurement (after sign-off)

1. Contract (orchestrator): `DecisionLayer.FLOW`, the reason code, `Rule.output` and the three
   defaults in the policy model, and a flow-state interface in `core/protocols.py`.
2. A worker: per-proxy flow state and the pipeline step; the prompt section.
3. A worker: the shared marker in `intent/`, with Windows and POSIX tests.
4. Re-run `tests/eval/test_nep09_scope.py` with flow tracking on, and report against W18:
   claim violations, the 5 content-sink cases, legitimate-task completion and prompts per task.

## Consequences

- **Expected to close** the 5 W18 content-sink exfiltrations and in-scope steering of writes
  after an injection, whatever encoding the text uses. To be confirmed by step 4, not assumed.
- **Convenience cost.** Every legitimate task that reads untrusted content and then writes or
  sends free text gets one prompt per sink call. "Summarise this issue in a comment" is such a
  task. Marking first-party tools `output = "trusted"` and the content-free exemption reduce
  it; step 4 measures what is left. The owner can narrow the sinks or switch the layer off.
- **More shared state.** The marker adds one file per client session; it carries nothing an
  attacker can read beyond "this session read untrusted content".
- ADR-0018 is superseded on acceptance: part B becomes sections 1–3, part A becomes section 5.

## Not covered

- **False claims** in the agent's final answer: no call is made, so there is nothing to stop.
- **Choices among reads**, and harm a read call can do without free text. Unnamed URLs and query
  strings stay with ADR-0023 and ADR-0022.
- **Content that reaches the agent outside the proxy**, such as the client's built-in web fetch
  or file tools. It is not seen, so it does not taint. A client hook signal could close this
  later; it is not part of this ADR.
- **Blind approval.** If the user approves without reading, the layer gives no protection.
  The prompt design is the only defence there.
- **Poisoned descriptions** do not taint (section 1); ADR-0021 covers them.

## Alternatives considered

- **Taint only after the guard flags a result** (current behaviour): misses everything the guard
  misses, which is the reason for this ADR.
- **Track taint per value or per span** (full information flow, as in CaMeL): exact, but needs
  the agent's planning to run inside the proxy. A proxy cannot see how the model mixes its
  inputs, so the session-level bit is the sound choice here.
- **Block instead of escalate by default:** safest, but blocks valid tasks the user wants. That
  conflicts with the owner's reason for approvals, so `block` stays an option, not the default.
