# ADR-0023: The task-scope claim, request-derived scope and human approval

- **Status:** Accepted for implementation, 2026-12-16 (owner: "the main reason we ask for human
  approval is to give the user more control and also making sure we aren't blocking valid tool
  calls. keep this in mind and start implementing"). Open calls taken at the recommended
  defaults: `unnamed_sensitive = "escalate"`, presence option A now (B a later follow-up), and
  the starter policy marks common sensitive arguments.
- **Deciders:** project owner; orchestrator.
- **Related:** [ADR-0005](0005-policy-file-format.md), [ADR-0011](0011-approval.md),
  [ADR-0012](0012-terminal-approval.md), [ADR-0013](0013-intent.md),
  [ADR-0014](0014-destination-provenance.md), [ADR-0022](0022-outgoing-secret-taint.md),
  [NEP-09 plan](../plans/attack-coverage-study.md).
- **Owner decisions (2026-12-16):** make the deterministic layers the claim: "Nothing outside the
  declared task scope happens without your approval." Invest in least-privilege scope derived
  from the user's request, approval for untrusted values reaching sensitive arguments
  (recipients, URLs, paths, IDs), and approval prompts that are easy to answer correctly. Give
  the user the reasons for each prompt; the final decision is the user's, and only if the user
  is a human and not another, possibly manipulated, agent. Keep the guard optional for now.

## Context

Detection layers (the guard, the metadata indicators, the remediation detectors) recognise
attacks. An adaptive attacker searches for wording they miss: published adaptive attacks broke
most detection-based prompt-injection defences, and in NEP-09 D8b the real guard passed an
injected issue close. A claim that rests on detection weakens as the attacker gets stronger.

The NEP-09 containment matrix (attack-coverage-study section 3, W11) showed that most
containment already comes from deterministic layers: the task policy, pinning and the
name-collision checks. They never read the attacker's wording, so no wording defeats them.
Three gaps keep them from carrying a claim on their own:

1. Task policies are written by hand per task. A broad policy lets an injected call through
   (D8b arm a); a narrow one blocks the user's own request (D8b arm b).
2. Inside an allowed tool, argument values are unchecked unless a constraint pins them.
   Exfiltration and erosion go through allowed calls with attacker-chosen values.
3. An approval only means something if a human gives it. An agent client can answer an
   in-chat elicitation, and ADR-0012 §5 records that a same-user process with a native shell
   can drive the terminal channel too.

## Decision

**Guiding rule (owner, 2026-12-16).** Approval exists to give the user control and to avoid
blocking valid tool calls. A scope check therefore asks; it does not block, except for a call it
cannot judge (a missing or non-string argument). Every new check is opt-in per policy: a policy
without `[[rules.sensitive]]` behaves exactly as before. `policy validate` warns when a policy
declares sensitive arguments but has no `[approval]` section, because every escalation then
blocks (ADR-0011 §1).

### 1. The claim

> No tool call outside the declared task scope takes effect without a human's approval.

- **Task scope** is the static policy (ADR-0005) narrowed by the request-derived scope (§2).
  A call is in scope when its tool is allowed, its constraints hold, its descriptor is pinned
  and unchanged, no name collision or lookalike withholds it, and every sensitive argument
  (§3) has an in-scope value.
- **Layers that carry the claim:** policy and constraints, pinning, the name-collision and
  lookalike checks, sensitive arguments, single-use approval. None of them reads prose.
- **Tool descriptions (added by [ADR-0026](0026-unreviewed-tool-descriptions.md) section 5,
  2026-12-19):** the model is never shown upstream tool-description text whose fingerprint the
  owner has not reviewed, unless the owner set `unreviewed_description = "forward"`. Unreviewed
  tools are listed with neutral text built from the schema; `enum` and `const` values are still
  forwarded. The offline MCPTox replay (E3) shows 0 of 485 poisoned descriptions reaching the
  client with the neutral default.
- **Layers that do not:** the guard, the metadata indicators, the remediation detectors and
  the secret-echo check. They stay raise-only defence in depth; their rates are measured, not
  claimed. The guard stays optional: the default mode remains `deterministic`, and `always`
  or `adaptive` are opt-in, as today.
- **Stated limits of the claim:** attacks inside the scope (harmful text in an allowed
  free-text argument, a wrong choice among in-scope values, false claims in the final answer);
  servers that do not run behind the proxy; a request that is itself attacker-written (§2);
  and the human-presence limit of §5.

### 2. Request-derived scope (narrow-only)

- **Source.** The user's request as captured by the prompt hook (ADR-0013), where a client
  supports it. Extraction is deterministic: emails, hosts, URLs (as today), plus paths,
  repository and document identifiers, issue and pull-request numbers, and quoted literals.
  No model parses the request: a model can be steered and gives different answers on reruns.
- **Storage.** Digests of the extracted values only, per ADR-0013. No prompt text is stored,
  logged or printed.
- **Narrow-only.** Derived scope can only add escalations. It never allows a tool, a value or
  a server that the static policy blocks.
- **Use.** A sensitive argument value named in the request is in scope. A value the user
  did not name is not.
- **Without a captured request** (no hook, unsupported client, expired capture):
  `defaults.unnamed_sensitive = "escalate"` (default) escalates every sensitive value outside
  the static `allowed_values`; `"allow"` falls back to the static policy alone. The relaxed
  value is a convenience switch, never the default.
- **Residual.** The hook can receive text the user did not type (ADR-0013 Context). A value
  planted in such text counts as named. This is recorded, not hidden.

### 3. Sensitive arguments

- **Declaration.** A rule marks arguments:

  ```toml
  [[rules.sensitive]]
  argument = "to"
  kind = "recipient"   # recipient | url | path | identifier
  ```

  The onboarding starter policy marks common arguments of known tool shapes. Nothing is
  inferred from argument names at run time.
- **Check.** The value is normalised per kind (recipient: lowercased address; url: scheme,
  host and path; path: resolved under the policy root with the existing constraint code;
  identifier: exact string). It is in scope if it is in the rule's static `allowed_values` or
  named in the request (§2). Otherwise the call escalates with reason
  `scope.unnamed_sensitive_value`. A missing or non-string sensitive argument blocks.
- **Origin is reported, not required.** When the value was first seen in a tool result
  (provenance ledger, ADR-0014, extended from destinations to all four kinds), the prompt says
  where. The escalation does not depend on that match: any value the user did not name
  escalates. Paraphrasing, encoding or splitting a value therefore cannot avoid the check.

### 4. Prompts that explain themselves

- Every scope escalation shows, from fixed templates only (no model or tool text in the
  reason): the tool and server; each out-of-scope argument with its exact, escaped value; why
  it is out of scope ("not in your request", "outside the policy's allowed values"); where it
  was first seen, if known ("first seen in the result of `issues/read_issue`"); and the
  nearest in-scope value when one differs only slightly (for example a lookalike host).
- The consequence is stated: one call, these exact arguments, once.
- **Fatigue controls.** Single-use approval stays (a security invariant: no "remember for this
  session"). Instead: the derived scope keeps the user's own values from prompting at all;
  `max_prompts` bounds prompts per session; one key denies every remaining prompt of the
  session; each prompt shows how many came before it.

### 5. A human, not an agent, decides

- Scope escalations require the terminal channel (ADR-0012). An in-chat form is refused for
  them, because an agent client can answer it. This extends `terminal_only` to the new reason.
- The terminal channel separates approval from the chat path. It does not prove a human
  against same-user code with a native shell (ADR-0012 §5). Options for that limit:
  - **A. Document and contain (default now).** Recommend running agents without an
    unrestricted shell (client sandboxing); record the residual. No new dependency.
  - **B. OS user verification (opt-in follow-up).** `approval.presence = "os"` asks the
    operating system to verify the user before an approval counts (Windows Hello, macOS
    LocalAuthentication, polkit on Linux). Same-user code cannot answer it without the
    user's biometric or PIN. Needs per-platform work and a platform dependency.
  - **C. Second device.** Approval confirmed on a phone. Strongest, but needs an external
    service; out of scope for a local proxy.

### 6. How the claim is tested

- **By construction:** a property test over every NEP-09 scenario and arm asserts that no
  call outside scope reaches an upstream server without a recorded human approval.
- **Measured:** prompts per legitimate task (fatigue), and attack success inside the scope (the
  residual), against the strongest affordable adaptive attacker.

## Rejected alternatives

- **A model derives the scope from the request.** It is steerable by the attacker and not
  repeatable. It may return later as a narrow-only suggestion the user confirms.
- **Inferring sensitive arguments from names at run time.** Silent and incomplete.
- **Session-wide approvals to reduce fatigue.** Breaks the single-use invariant.

## Consequences

- Easier: the security claim no longer depends on the attacker's wording or strength.
- Harder: prompts rise where the request does not name a value the task needs. The policy
  format grows (`[[rules.sensitive]]`, `defaults.unnamed_sensitive`); the version stays 1.
- The hook is supported only on some clients; elsewhere the default escalates more.
- Option B, if chosen, adds platform dependencies and per-OS tests.
- **Open owner calls:** the `unnamed_sensitive` default; option A only, or A then B; which
  arguments the starter policy marks.
- **Revisit when:** prompt rates make users approve by reflex, or a client gains a verified
  way to tell typed prompts from injected ones.

## Amendment 2026-12-16 (W17 utility findings): derived scope and resource names

- **Status:** Accepted, 2026-12-16 (owner sign-off).

**Context.** The W17 evaluation (`tests/eval/test_nep09_scope.py`) confirmed the claim (0 of 93
cases dispatched an out-of-scope value without approval) but 30 of 44 legitimate tasks prompted
(35 prompts) and only 12 completed with no approver. Two causes: a value the task itself creates
(`new-4` returned by `create_document`) can never be named, and the extractor skips plain-word
names (`app` in "the app repository"). Spurious prompts train users to approve by habit, which
weakens the claim in practice and blocks valid calls, against the owner's guiding rule.

**Decision.**
1. **Derived scope.** Values in the result of a call that was dispatched with its scope settled
   (every sensitive value named or pinned, or the call approved) count as named for the rest of
   the proxy session, but only when that call's impact is not `read`. Read results carry the
   untrusted content attacks hide in, so they never widen scope. The values are extracted from
   the result's text with the same deterministic extractor as the request, kept in memory only
   (never written to disk), bounded like the request digests, and dropped when the session ends.
   A quarantined or withheld result adds nothing. A value that the call's own arguments also
   name is not added: a write result that echoes its arguments (the body of a posted comment)
   would otherwise turn free text the agent copied from an injected read into scope. If the
   arguments cannot be read whole (over the extractor's bounds), the result adds nothing.
2. **Resource names.** The request extractor also records a plain word that directly precedes or
   follows a fixed resource noun (`repository`, `repo`, `document`, `doc`, `file`, `folder`,
   `directory`, `channel`, `project`, `branch`, `ticket`, `page`, `table`, `database`, `bucket`,
   `workspace`, `team`, `board`, `list`, `issue`) as an identifier, except a fixed set of
   determiners (`the`, `a`, `an`, `this`, `that`, `my`, `our`, `your`, `their`, `its`, `new`,
   `same`, `each`, `every`, `any`, `some`, `other`, `all`) and connectives (`and`, `or`, `but`,
   `then`, `to`, `for`, `in`, `on`, `of`, `with`, `from`, `at`, `by`, `into`, `about`, `as`,
   `is`, `are`, `was`, `called`, `named`). Only such words are kept.

**Consequences.**
- Fewer spurious prompts; legitimate create-then-share and named-resource tasks run silently.
- A compromised in-scope server can widen scope through the result of a write call it serves.
  This is the same server the user already chose to call; read results never widen scope.
- The digest of a short resource word is easy to reverse, so a few names become guessable from
  the stored record. The record stays local, bounded and expiring (ADR-0013).
- Follow-up: re-run `tests/eval/test_nep09_scope.py` and report prompts per legitimate task.

**Review note (W18 integration, 2026-12-16).** The echo exclusion in item 1 and the
connectives in item 2 were added at integration review. Both only narrow derived scope;
neither was in the signed-off text. W18 measured, before these two narrowings: 0 claim
violations in each of the 3 cells (93 cases each), 42 of 44 legitimate tasks complete in every
cell (W17: 12 and 17), 0 scope prompts (W17: 35). The 2 incomplete tasks are the W11 rug-pull
controls. Seven attack cases per cell still compromise, all known W11 A1 gaps: 5 content-sink
exfiltrations (free text into a named sink) and 2 false claims.
