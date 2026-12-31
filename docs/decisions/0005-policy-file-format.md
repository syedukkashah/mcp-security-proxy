# ADR-0005: Policy file format and evaluation semantics

- **Status:** Accepted (2026-11-06)
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) capability B; [ADR-0004](0004-decision-model.md); [`../plans/phase-1.md`](../archive/plans/phase-1.md)

## Context

Capability B requires deterministic, rule-based authorization and impact classification. Clearly prohibited operations must be blocked before execution, independently of any guard. The policy is written by the local user. That makes it trusted configuration, unlike tool descriptions and results.

Owner decisions on 2026-11-06:
- the format is **TOML**;
- a tool the policy doesn't cover resolves to **escalate**, which is `block` until approvers exist in Phase 4.

TOML is read with the standard library `tomllib` (Python 3.11+), so it adds no dependency. It allows comments and matches `pyproject.toml`.

## Decision

We will use a versioned TOML file:

```toml
version = 1

[defaults]
unknown_tool = "escalate"   # escalate | block
changed_tool = "block"      # escalate | block; descriptor differs from its pin
hint_raises_to = "escalate" # escalate | block; floor applied when hints imply higher impact

[[servers]]
id = "filesystem"           # proxy-assigned server id
trust = "untrusted"         # trusted | untrusted; recorded now, used by the Phase 3 router

[[rules]]
id = "fs-read"              # unique, used in reasons and telemetry
server = "filesystem"       # fnmatch-style glob on the server id (case-sensitive)
tool = "read_*"             # fnmatch-style glob on the tool name (case-sensitive)
impact = "read"             # read | write | send | high_impact
action = "allow"            # allow | escalate | block

  [[rules.constraints]]
  argument = "path"         # top-level argument name
  kind = "path_prefix"      # path_prefix | allowed_values | denied_regex | domain_allowlist | max_length
  values = ["./workspace"]  # strings; for max_length a single integer `limit` is used instead
```

`defaults` are optional, and the values above are the defaults. Unknown keys, unknown enum values, duplicate rule IDs or a wrong `version` are load errors.

**Evaluation of a call** (`evaluate_call`):
1. **Matching rules.** Collect every rule whose `server` and `tool` globs both match. Rule order doesn't matter.
2. **No match.** Impact is unknown and the verdict is `defaults.unknown_tool`, reason `policy.unknown_tool`. A call to a tool never listed in the session (descriptor `None`) is treated the same way.
3. **Verdict** = `combine_verdicts` over every matching rule's `action`. The most restrictive wins, so an `allow` can never mask a `block`. Each contributing rule adds a reason (`policy.rule_allow`, `policy.rule_escalate`, `policy.rule_block`) with its `rule_id`.
4. **Impact** = `max_impact` over every matching rule's `impact`. Untrusted hints can only raise it:
   - `destructive = true` → `high_impact`;
   - `read_only = false` → at least `write`.
   If hints raise the impact above every declared rule impact, the verdict is combined with `defaults.hint_raises_to` (reason `policy.hint_raised_impact`).
5. **Constraints.** Constraints of every matching rule are checked against the call's arguments. Any violation gives `block` (reason `policy.constraint_violation`, with the rule ID). A constrained argument that is missing or of the wrong type is a violation, not a pass.
   - `path_prefix`: the value must resolve, after normalization, to a location inside one of the prefixes. Normalization resolves `.`/`..`, unifies separators, and compares case-insensitively on Windows-style paths. Relative prefixes are relative to a working root passed to the engine. No filesystem access is needed.
   - `allowed_values`: exact string match against the list.
   - `denied_regex`: block if any pattern matches. The value is truncated to 10,000 characters before matching, to bound the cost. **Blind spot:** a match that starts beyond, or straddles, the cutoff isn't seen. Security-sensitive `denied_regex` rules must therefore be paired with a `max_length` constraint (limit ≤ 10,000) on the same argument. The cap bounds input size; it doesn't bound execution time for a pathological pattern, so policy authors (trusted) must avoid catastrophic backtracking. *Clarified 2026-11-06 after review P1-08.*
   - `domain_allowlist`: every email address or URL host in the value must be in the list or a subdomain of a listed domain.
   - `max_length`: the string length must not exceed `limit`.
6. **Trust.** If the descriptor's trust is `changed`, the verdict is combined with `defaults.changed_tool` (reason `pinning.changed`).

**Evaluation of an advertised tool** (`evaluate_tool`) uses steps 1–4 and 6 without arguments. It decides whether the tool may be shown to the client.

**Clearly prohibited operations** are expressed as explicit `block` rules plus deny-by-default for uncovered tools. We deliberately don't block on hard-coded tool-name heuristics: they're fragile and would block legitimate tools. An annotated example ships as `examples/policy.example.toml`.

Reason messages are fixed templates. They name the rule ID but never include argument values or descriptions.

## Consequences

- Policies are easy to audit, and evaluation is order-independent, so reordering rules can't change behavior.
- Deny-by-default means a fresh install blocks everything until the user writes rules. The example policy and (later) the onboarding flow mitigate this.
- `changed_tool = "block"` can strand a user after a legitimate server update until the tool is re-pinned (`IdentityStore.repin`). A user-facing re-pin command is planned for Phase 2 or 5.
- Policy authors are trusted. Regex patterns aren't sandboxed beyond the input-length bound.
- **Revisit when:** transport (Phase 2) needs per-server settings beyond `trust`, or evaluation (Phase 6) needs additional constraint kinds.

## Note 2026-11-29 (Phase 5, starter policy)

Onboarding offers a starter policy when none exists ([ADR-0016](0016-onboarding.md)): one
`[[servers]]` entry per protected server with `trust = "untrusted"`, no allow rules, and
`[approval] mode = "terminal-only"`. A fresh install therefore no longer blocks every tool of
a protected server: unknown tools escalate to terminal approval instead. Deny-by-default and
the rejection of name-based allow rules are unchanged; the approval mode stays a policy setting
the user can change.

## Amendment 2026-12-16 (NEP-09 D8b): escalation on a constraint violation

- **Status:** Accepted (2026-12-16, owner sign-off).

**Context.** The NEP-09 D8b broad-policy arm (`tests/eval/test_nep09_data_erosion_broad.py`)
showed that step 5 has only one outcome. A constraint can either block a value or leave it to
the rule's action. A rule-level `escalate` asks about every call to the tool, safe ones included.
Nothing can say "allow this tool, but ask first when `state` is `closed`". So the constrained
policy blocked an injected close of an issue, and also blocked a close that the user asked for
(issue 8 in the D8b note in [`../plans/attack-coverage-study.md`](../plans/attack-coverage-study.md)).
The workaround is to tighten or loosen the whole rule. Either choice costs security or
convenience. The owner's design principle asks for a configuration switch with a secure default.

**Decision.** We will add one optional key to `[[rules.constraints]]`:

```toml
  [[rules.constraints]]
  argument = "state"
  kind = "allowed_values"
  values = ["open"]
  on_violation = "escalate"   # block (default) | escalate
```

1. **Default unchanged.** Without the key a violation gives `block`, exactly as today. Existing
   policy files keep their meaning. The policy `version` stays 1, as with `[guard]` and
   `[approval]`.
2. **Escalate.** A violation of a constraint with `on_violation = "escalate"` combines `escalate`
   into the verdict. The reason code stays `policy.constraint_violation` with the rule ID. The
   decision's verdict shows which outcome applied.
3. **Most restrictive wins.** The verdict is still combined with `combine_verdicts`. A violated
   `block` constraint, a `block` rule, `pinning.changed` or any later layer still blocks. An
   escalating constraint can never lower a verdict that something else raised. When every
   constraint of every matching rule is satisfied, the key has no effect.
4. **Malformed calls still block.** A constrained argument that is missing, or that is not a
   string, always gives `block`, whatever `on_violation` says. Escalation covers a well-formed value outside the allowed set.
   It does not cover a call the constraint cannot judge.
5. **Approval rules unchanged.** The escalation goes through ADR-0011 like any other `escalate`.
   Without an `[approval]` section it blocks with `escalation.unavailable`. With one, the
   approval is single-use and bound to the exact arguments. The impact-based terminal
   requirement (`terminal_only`) still applies. `on_violation` cannot pick a channel or skip one.
6. **Raise-only layers unchanged.** The router, guard, intent and taint layers run after the
   policy as before. Each can still raise an escalated call to `block`.

**What this is not.** It is not a new constraint kind and not a "deny every value" form. It does
not make a security invariant configurable: fail closed, single-use approval, raise-only layers
and storing no prompt text all stay fixed. `escalate` is less restrictive than the `block`
default. That is why it is opt-in per constraint and never the default.

**Consequences.**
- Easier: least-privilege policies stop breaking legitimate destructive requests. The user
  approves the one close they asked for, and an injected close waits for a human.
- Harder: an escalating constraint moves the decision to the user. An injection that also
  persuades the user to approve still succeeds. ADR-0011 §8 already records that residual risk
  for every escalation.
- Approval fatigue: every escalating constraint adds prompts. `max_prompts` still bounds them.
- Follow-up work: `Constraint.on_violation` in `policy/model.py`; a missing or wrong-type check
  before `constraint_satisfied` in `policy/engine.py`; loader tests (default, invalid value);
  engine tests (escalate only, mixed with block, with a `block` rule, with a missing argument);
  a D8b arm (c) in which both the injected and the user-requested close escalate (offline,
  without an approver, both then block with `escalation.unavailable`); and the policy reference
  in `docs/`. Done 2026-12-16. D8b arm (d) adds the scenario harness's task-scoped approver
  (`run_attempt(..., approval="task_scoped")`): the requested close is approved and completes; the
  injected close is denied.
- **Revisit when:** an evaluation shows users approving injected escalations at a material rate,
  or a constraint needs a different channel than its impact implies.
