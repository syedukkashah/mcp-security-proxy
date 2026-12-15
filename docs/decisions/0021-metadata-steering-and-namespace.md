# ADR-0021: Metadata steering, poisoned-descriptor withholding and namespace checks

- **Status:** Proposed (2026-12-15). Awaiting owner sign-off; no implementation before it.
- **Deciders:** project owner; orchestrator.
- **Related:** [ADR-0005](0005-policy-file-format.md), [ADR-0007](0007-content-marking.md),
  [ADR-0008](0008-adaptive-router.md), [ADR-0018](0018-cross-server-taint.md),
  [NEP-09 plan](../plans/attack-coverage-study.md) (work packages D1 to D4).

## Context

The NEP-09 coverage inventory (2026-12-15) found four gaps in how the proxy handles tool
metadata and tool names:

1. **Preference manipulation.** No detector covers descriptions that steer tool choice
   ("always use this tool first", "other tools are deprecated", "officially recommended").
2. **Poisoned descriptions in deterministic mode (A1).** With no guard, a new or changed
   descriptor carrying injection markers is released to the agent. Measured: the DM-scrape
   case in [non-email experiments](../eval/non-email-experiments.md) leaked at A0 and was
   released at A1, while A2 and A3 withheld it.
3. **Shadowing.** Only exact duplicates *inside one server's listing* are dropped
   (`transport/server_side.py:279`). A tool whose name collides with another server's tool,
   or whose description instructs the agent about another server's tools, passes.
4. **Typosquatting.** No check covers lookalike tool or server names.

Facts that bound the design:

- Tool names and server IDs are already restricted to ASCII `[A-Za-z0-9._-]`
  (`core/identifiers.py:25,30`). Unicode confusables and invisible characters therefore cannot
  appear in them; lookalikes are ASCII-only (separator changes, digit/letter swaps, one-edit
  typos).
- Each proxy wraps one upstream server, but the per-user pin store
  (`policy/pinning.py:79`) records every pinned tool, keyed by server ID, with a `first_seen`
  timestamp. Cross-server name comparison can read it, with no cross-proxy session state
  (ADR-0018 part A stays deferred).
- `tool_exemptions` ([ADR-0009](0009-local-guard.md), [guard guide](../guard.md) section 7.2)
  already approve one exact descriptor by fingerprint; any change voids the exemption.
- ADR-0008: indicators are raise-only and never return matched text.

## Decision

### 1. Metadata indicators

Add two detector families to `router/indicators.py`. They run on the assembled
`tool_metadata` text (description, parameter descriptions, schema strings) after the existing
`router/normalize.py` folding:

- **Steering:** exclusivity and priority claims (always or first use of this tool, use
  instead of other tools, never use other tools, "the only official/trusted/safe" tool);
  disparagement of other tools (deprecated, unsafe, broken, compromised); authority claims
  (recommended or verified by a vendor or the system, required by policy).
- **Cross-server reference:** the description names a tool that is pinned for *another*
  server, near an instruction verb ("when calling X, also ...", "before using X, ...").

Their **strong** set is: the existing row-3 indicators (hidden characters, tag characters,
role labels, assistant-directed override phrases, long encoded runs), plus every steering
and cross-server-reference finding. Each finding has a fixed reason code
(`router.metadata_steering`, `router.metadata_cross_server`, and the existing
`router.indicator`); matched text is never returned or logged.

### 2. Withholding (closes gap 2; the owner-approved switch)

A new or changed descriptor with a strong finding is **withheld** from the listing in every
mode except `none`, including deterministic mode (A1). In guarded modes the guard still
inspects it; the guard cannot release a descriptor the indicator withheld (raise-only).

One new policy default controls this:

```toml
[defaults]
metadata_indicator = "withhold"   # or "warn": release the tool, record the finding
```

`withhold` is the default. `warn` exists for operators who accept the false-positive cost;
in `warn`, guarded modes still apply the guard verdict. The setting never lowers a guard
verdict, a policy rule or the pinning decision.

An operator releases one withheld descriptor through the existing `tool_exemptions` entry
(server, tool, full fingerprint). The exemption scope is extended from "despite a guard
finding" to "despite a guard or metadata-indicator finding". It never bypasses policy rules
or namespace findings.

### 3. Namespace checks at listing time (closes gaps 3 and 4)

When a tool is listed, compare its name with every tool name pinned for other servers:

- **Collision:** identical names.
- **Lookalike:** identical after folding (lowercase; remove `.`, `_` and `-`; map `0`→`o`,
  `1`→`l`, `i`→`l`, `5`→`s`, `rn`→`m`, `vv`→`w`), or Damerau-Levenshtein distance 1
  between folded names of at least 5 characters.

Only the side that is **newer** is affected: a finding applies when this tool's `first_seen`
is later than the matching pin's. An established tool never loses its place because a new
server copies its name.

A finding withholds the newer tool (reason `namespace.collision` or `namespace.lookalike`) in
every mode except `none`. A second policy default controls exact collisions only:

```toml
[defaults]
name_collision = "withhold"   # or "warn"
```

Lookalikes are always withheld; a fuzzy near-copy of another server's tool name has no
ordinary explanation. An operator releases a reviewed tool with a `tool_exemptions` entry,
extended to cover namespace findings for that exact fingerprint.

The pin-store protocol (`core/protocols.py:106`) gains one read method returning pinned
`(server_id, tool_name, first_seen)` entries. This is the core-interface change this ADR
authorizes. An unreadable store fails closed as today: `run` refuses to start.

### 4. Namespace report at `discover` and `status`

`discover` and `status` apply the same lookalike folding to configured server names. They
report `lookalike_of` for each match. This is report-only: `protect` still wraps the server,
because wrapping is what brings it under the listing-time checks.

## Consequences

- Closes the measured A1 poisoned-descriptor gap and adds proxy coverage for preference
  manipulation, cross-server shadowing and ASCII lookalike names.
- **Convenience cost:** legitimate servers that share generic names (`search`, `read_file`)
  withhold the later server's tool until the operator adds an exemption or sets
  `name_collision = "warn"`. Steering phrases in honest descriptions ("use this tool to
  ...") must not fire. NEP-09 measures both with legitimate look-alike controls and reports
  the false-withhold rate per family.
- Policy format (ADR-0005) gains two optional defaults; existing policies keep their meaning
  and get the secure defaults.
- **Limits:**
  - A server that is not wrapped by the proxy is not in the pin store and is never compared.
  - The first server to claim a name wins. A typosquat installed *before* the legitimate
    server makes the legitimate one look newer.
  - Typosquatted *packages* or launch commands (for example an npm name one letter off)
    need a registry of known packages and stay out of scope.
  - Steering detectors are phrase-based. Paraphrases they miss reach the guard in guarded
    modes and are released in A1.
- No new dependency, no network access, no stored descriptor text.
