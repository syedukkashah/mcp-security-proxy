# ADR-0005: Policy file format and evaluation semantics

- **Status:** Accepted (2026-11-06)
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) capability B; [ADR-0004](0004-decision-model.md); [`../plans/phase-1.md`](../plans/phase-1.md)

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
