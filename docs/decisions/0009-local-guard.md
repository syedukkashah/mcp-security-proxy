# ADR-0009: Local prompt-injection guard and flagged-content handling

- **Status:** Accepted (2026-11-16), by the owner, under the owner's Phase 3 approval (plan
  revision 3, 2026-11-15; [approval record](../archive/plans/phase-3.md#approval-record-and-status)),
  including the 2026-11-16 P3-09 amendment (window coverage;
  [amendment](#amendment-2026-11-16-p3-09-window-coverage)), whose design call the owner signed
  off. Proposed 2026-11-14 (revision 3).
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) §3 C (C1–C6), D3, E3, §5;
  [S2](../archive/research/S2-prompt-guard-2.md); [S3](../archive/research/S3-client-capabilities.md);
  [ADR-0004](0004-decision-model.md); [ADR-0006](0006-mcp-transport-surface.md) §5;
  [ADR-0007](0007-content-marking.md); [ADR-0008](0008-adaptive-router.md);
  [`../plans/phase-3.md`](../archive/plans/phase-3.md) §3–§4 (rationale, limits and tests for each point)

## Context

Brief capability C asks for optional local prompt-injection inference (C1 local, C2 no
third-party inference APIs, C4 lazy where appropriate, C5 interchangeable, C6 measured) that
never overrides deterministic authorization (D3). The candidates (PG2 22M, Horizon Small, Wolf
Small) differ in tokenizer, label mapping, windowing and aggregation; PG2 is gated; artifacts
and runtimes vary; no CPU latency figures exist; client timeouts are outside the proxy's view.

## Decision

1. **Modes.** `always` and `adaptive` add the guard to policy, pinning and marking.
   `core.uses_guard` classifies every mode. A guard mode without its guard (and, for
   `adaptive`, its router) refuses to start and blocks every check. `deterministic` stays the
   default.
2. **Profiles.** A model is used only through a versioned profile: model and tokenizer
   revisions, preprocessing and normalization, malicious-class index, window size, overlap and
   special-token allowance, score transform, document aggregation, artifact identity, supported
   runtime. One shared inference path serves all profiles; model-specific behaviour (including
   Wolf's aggregation) is preserved. *(Amended 2026-11-16: the document is the newline join of
   one call's strings.)*
3. **Registry of validated combinations** in package source: model ID, immutable revision,
   SHA-256 of every required file, profile version, runtime and dependency version ranges,
   precision, platform and CPU constraints. Anything else refuses to start; known-bad
   combinations are rejected specifically (no blanket INT8 ban). Hashes prove file identity;
   numerical validation proves deployment fidelity; neither proves detection quality.
   An entry becomes `validated` only through the explicit `guard validate` command (a
   validation-only load path) followed by a reviewed code change; production loading accepts
   only `validated` entries.
4. **Runtime.** PyTorch + `transformers`, CPU, FP32, in an optional `[guard]` extra, imported
   lazily. No ONNX or INT8 in Phase 3.
5. **Downloads and diagnosis.** No implicit download for any model. `guard download` shows
   license and access requirements and needs `--accept-license`; it fetches only registry files
   at the pinned revision and verifies hashes. `guard doctor` is read-only (static checks by
   default; model loading only with `--self-test`); it never downloads, repairs, reconfigures
   or calls an inference API.
6. **Warm-up and deadlines.** Static availability checks run before the upstream starts;
   model loading runs in the background without blocking the handshake. Inspection waits for
   readiness within explicit deadlines (`listing_deadline_s`, `readiness_timeout_s`,
   `inspection_timeout_s`, optional `request_deadline_s`, `delivery_margin_s`) or fails closed.
7. **Failure and cancellation.** Load failure, inference error, invalid output, timeouts and a
   full queue withhold the result or hide the descriptor with fixed reason codes; never a
   downgrade. One inference thread with a bounded queue; a timed-out request is withheld at once
   and the late output is discarded.
8. **What is classified.** The unmarked, agent-visible candidate per `ContentCategory`:
   `tool_result` (text items, rendered links, decoded text resources), `structured` (the item
   appended from structured output), `tool_metadata` (every free-text metadata string,
   including schema fields). Non-text blocks follow the `non_text` setting (`withhold` or
   `forward` recorded as `not_inspected`). *(Amended 2026-11-16: fixed metadata order.)*
9. **Result order** (preserves one event per result, P2-09 m4): convert → select the bounded
   candidate → mark and rebuild (failure: `record_transport_block`, no `check_result`) → one
   `check_result` with the original (digests), the unmarked candidate (guard input) and notes →
   release the prebuilt candidate only on ALLOW, otherwise a constant fixed response
   (withheld, quarantined, unavailable).
10. **Statuses.** `InspectionStatus`: `inspected`, `cache_hit`, `not_inspected` (never evidence
    of benign content). `Coverage`: `complete` or `truncated`. Events carry the original and
    delivered digests separately; never text.
11. **Thresholds** per profile and content category, provisional, in the policy's `[guard]`
    section; calibrated in Phase 6.
12. **Results by score.** Below `low`: guarded release. `low ≤ score < high`, or a router
    `ESCALATE` below `high`: marked release plus **session taint**. `score ≥ high`:
    **quarantine**, one fixed notice and no upstream block of any kind.
13. **Taint.** Persists for the proxy process and is never cleared by a block. Every later call
    with impact `write`, `send` or `high_impact` (operators may explicitly narrow this to `send`
    and `high_impact`) has policy `ALLOW` raised to `ESCALATE` (`BLOCK` until Phase 4);
    deterministic policy still applies. Calls waiting to be dispatched check taint immediately
    before dispatch, serialized with taint updates; calls already sent cannot be recalled.
    Recorded as `session_tainted` and `guard.session_tainted`. Clearing taint requires a fresh
    agent session; a proxy-only restart is not a safe reset. Phase 4 approval authorizes one
    call and leaves taint active.
14. **Oversize.** `oversize = "truncate"` (default) or `"withhold"`. Truncation releases exactly
    the classified candidate plus a fixed notice; a candidate the guard cannot fully cover is
    withheld; the structured item is all-or-nothing; descriptors are never truncated.
   *(Amended 2026-11-16: cover means the window cap on the joined document.)*
15. **Caching.** Per session, bounded, keyed by the candidate digest, category and
    `config_id`; complete classifications only; every hit re-applies thresholds, policy and
    taint. Used in both guard modes.
16. **Tool metadata.** Persistent inspection records, separate from pins, keyed by fingerprint
    and `config_id`. Inspect whenever no valid record exists. Flagged, failed or incomplete
    descriptors are hidden and blocked by name. A pin never substitutes for an inspection.
    *(Amended 2026-11-16: `config_id` includes the input-assembly version.)*

## Amendment 2026-11-16 (P3-09, window coverage)

Design call by Claude Fable 5.2 (AGENTS.md rule 11), signed off by the owner on 2026-11-16, all
six decisions ([design](../research/phase-3/P3-09-window-coverage-design.md);
[plan approval record](../archive/plans/phase-3.md#approval-record-and-status)). No point is reversed.

**Cause.** The pipeline sends the strings of one candidate (one descriptor, or one category of
one result) and the character budgets assume one continuous document, but the guard treated
each string as its own document with at least one window, all counted against `max_windows`.
"So the cap limits the number of strings, not the length": `read_file` from the benign fixture
has 25 strings in about 170 characters and needed 25 windows against a cap of 4.

- **Point 2** ("window size, overlap and special-token allowance, score transform, document
  aggregation"): the document is the newline join of one call's strings. "The guard joins a
  call's strings in order with one newline and windows the joined text as a single document."
  A one-string call computes exactly what it computed before.
- **Point 8** ("`tool_metadata` (every free-text metadata string, including schema fields)"):
  the order is fixed: name, title, description, input schema, output schema; object keys are
  walked in sorted order (lists keep theirs), "so the score depends only on what the
  fingerprint covers". Residual risk: the agent reads the served order, as with pins; closing
  that means forwarding schemas in canonical order, a transport change for P3-07 to judge.
- **Point 14** ("a candidate the guard cannot fully cover is withheld … descriptors are never
  truncated"): cover means the window cap on the joined document. `max_windows` keeps its
  values and "now bounds the length of the joined document, which was its purpose". A result
  over it is withheld (`guard.coverage_incomplete`); a descriptor over it is `incomplete`
  (`guard.tool_incomplete`), not `inspection_failed`, because "the outcome cannot change".
- **Point 16** ("keyed by fingerprint and `config_id`"): `config_id` now includes the
  input-assembly version (`guard/windows.py`, `INPUT_ASSEMBLY_VERSION`), so inspection records
  scored under the old assembly are ignored and those tools are inspected once more.

**Profiles.** "No field changes and no version bump. The validation reports and the
numerical-fidelity evidence stand, because they score single strings. Only the `config_id`
strings change."

**Cost.** "A short injection inside a long benign descriptor is scored together with the benign
text." For descriptors the effect is unmeasured; design section 5 adds a calibration-only
assembly check with a rule set in advance, run by the orchestrator on the measured stack.

## Note 2026-11-30 (guard model directory flag)

Draft for orchestrator review. Records the owner's decision Q16, approved on 2026-11-30
([Phase 6 plan](../plans/phase-6.md) §10 and §12). It reverses no point and adds no design
choice.

- **Flag.** `run --models-dir PATH` names the directory the local guard loads model files from
  (default `<user data dir>/guard/models`). It is passed to the session factory
  (ADR-0019 §2), which passes it to `open_guard`. The `<profile>/<revision>/` layout and every
  check stay the same: registry entry, environment, files present with registered sizes and
  manifest, and the SHA-256 of every registered file at warm-up; a failure fails closed as
  today. The proxy only reads the directory. Modes `none` and `deterministic` ignore the flag,
  and without it `run` behaves exactly as before.
- **Opt-in real-model test.** The test-session guard (`tests/conftest.py`, ADR-0016) redirects
  the proxy's data directory, so the opt-in transport test cannot find models in the default
  directory. It reads `MCP_GUARD_MODELS_DIR` and passes it to `open_guard`. Only with
  `MCP_GUARD_TRANSPORT_MODELS=1`, the session guard allows read-only opens at or under that
  directory and fails the session on a write-mode open or a file-system change there. It
  refuses a relative directory, one that contains a protected location, and one inside a client
  configuration. Without the opt-in, nothing changes: the real default model directory stays
  blocked. CI never sets the opt-in.

## Consequences

- Coverage is explicit: skipped, unreadable and truncated content is visible as such, and what
  is released is what was classified.
- The mid-confidence band forwards possibly malicious content; taint protects only actions
  through this proxy, not other MCP connections, native tools or answer integrity.
- Quarantine, taint, truncation and hidden tools cost utility on false positives; thresholds
  stay provisional until Phase 6.
- The `[guard]` extra is heavy; registry entries must be revalidated when dependencies or
  revisions change.
- Revisit after Phase 6 calibration, when a profile revision changes, or when Phase 4 approvers
  change what `ESCALATE` means for tainted sessions.
