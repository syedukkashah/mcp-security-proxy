# ADR-0009: Local prompt-injection guard and flagged-content handling

- **Status:** Accepted (2026-11-14); profile allowlist entries are filled in by P3-01
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) §3 C (C1–C6), D3;
  [S2](../research/S2-prompt-guard-2.md); [ADR-0004](0004-decision-model.md);
  [ADR-0006](0006-mcp-transport-surface.md) §5; [ADR-0007](0007-content-marking.md);
  [ADR-0008](0008-adaptive-router.md); [`../plans/phase-3.md`](../plans/phase-3.md) §3, §9

## Context

Brief capability C asks for optional local prompt-injection inference (C1 local only, C2 no
third-party inference APIs, C4 lazy, C5 interchangeable, C6 measured) that never overrides
deterministic authorization (D3). S2 and the owner's 2026-11-14 design review found:

- the candidate classifiers (Prompt Guard 2 22M, Horizon Small, Wolf Small) differ in
  tokenizer, label mapping, window size and aggregation, so "a model" is not one setting;
- PG2 is gated (Llama 4 license); the others' licenses and gating are to be confirmed (P3-01);
- every published number comes from the authors or fine-tuners, except one independent
  preprint that covers PG2 but larger Horizon and Wolf checkpoints;
- quantized and ONNX artifacts exist, with unverified score parity;
- no CPU latency figures exist.

## Decision

1. **Modes.** `always` and `adaptive` (`core.DefenseMode`) run policy, pinning, marking and the
   guard. `core.uses_guard(mode)` classifies every mode; an unclassified mode raises. A guard
   mode never runs without a guard (and, for `adaptive`, a router): the CLI refuses to start
   and the pipeline blocks every check (`pipeline.internal_error`).
2. **Detector profiles.** A model is used only through a profile: tokenizer, label mapping,
   window size and overlap, normalization, score transform, aggregation over windows, model ID
   and pinned revision. One shared inference path serves every profile. Each element is tested:
   fake-logit tests for the label mapping, chunk-boundary and truncation tests, aggregation and
   transform tests on synthetic logits. Window settings and aggregation come only from the
   profile.
3. **Validated artifacts.** The package ships an allowlist of combinations of profile, model
   ID, revision, artifact file SHA-256 hashes and runtime. A guard mode refuses to start with
   anything else. A quantized or ONNX artifact joins the list only after its scores are checked
   against the reference artifact. `Guard.config_id` identifies the full combination.
4. **Runtime and packaging.** PyTorch + `transformers` on CPU, in an optional `[guard]` extra
   whose versions are validated on Python 3.11–3.13 and Windows (brief §4). The base install and
   CI never import them.
5. **Downloads.** Nothing is downloaded implicitly, for any model, gated or not. Only the
   consented `mcp-security-proxy guard download` command fetches a model: it shows the license
   and gating, fetches the pinned revision, checks hashes, and stores it in a proxy-owned
   directory. Loading uses local files only (`HF_HUB_OFFLINE` semantics). CI is model-free.
6. **Loading.** A guard mode starts a background warm-up at startup without delaying the MCP
   handshake; a check that needs the guard before warm-up finishes waits for it.
7. **Failure.** A guard mode refuses to start if its validated model is not present locally.
   At runtime, any guard exception or timeout blocks the check (`guard.unavailable`); it never
   degrades to `deterministic`.
8. **What is classified.** The converted, **unmarked** agent-visible strings, per
   `core.ContentCategory`:
   - `tool_result`: text items, rendered resource links, decoded text resources;
   - `structured`: the item appended from structured output (ADR-0006 §5);
   - `tool_metadata`: a descriptor's title, description and every free-text string in its input
     and output schemas.
   Images, audio and binary blobs are not classifiable and are recorded as `not_inspected`.
9. **Result order** (keeps one event per result, P2-09 m4):
   1. convert all agent-visible content;
   2. mark and rebuild; on a marking failure withhold through `record_transport_block` and do
      not call `check_result`;
   3. call `check_result` once with the upstream original (digests), the unmarked converted
      result (`inspected`, the guard's input), the count of appended structured items and the
      notes;
   4. send the prebuilt result only on `ALLOW`.
   On a marking collision the marked items' text is withheld and is not classified.
10. **Inspection status** (`core.InspectionStatus`), one per result and descriptor event:
    `inspected`; `cache_hit` (a valid earlier score for the same content digest, category and
    `config_id`; policy and taint are re-applied); `not_inspected` (no applicable
    classification; never evidence of benign content); `partial` (window cap reached).
11. **Thresholds** (`core.GuardThresholds`) are per profile and per content category, set in
    the policy file's optional `[guard]` section, with documented provisional defaults
    (high 0.9, low 0.5) that are reported with every result and calibrated in Phase 6. The
    pipeline needs thresholds for every category.
12. **Flagged results.** On the profile's aggregate score:
    - `score >= high`: **quarantine**. The call succeeds but every text item is replaced by a
      fixed notice (`guard.quarantined`); no attacker text reaches the model.
    - `low <= score < high`, a `partial` inspection that stayed below `high`, or a router
      `ESCALATE` that stayed below `high`: **mark and taint**. The marked result is forwarded,
      and the session is tainted: every later `SEND` or `HIGH_IMPACT` call in the session is
      `ESCALATE` (so `BLOCK` until Phase 4 approvers) with reason `guard.session_tainted`.
    - below `low`: the guard adds nothing.
    The guard only merges decisions upward (`merge_decisions`); it never relaxes a verdict.
13. **Flagged descriptors.** A descriptor is classified whenever no valid inspection record
    exists for its fingerprint and `config_id`, including tools pinned before a guard mode was
    first used. `score >= low` hides the tool from the listing and blocks calls to it
    (`guard.tool_flagged`). Inspection records live in a store separate from the pin store.
14. **Window cap.** At most 64 windows per result (each profile's own window size and
    overlap); beyond it the result is `partial`.
15. **Telemetry** (additive, ADR-0004 §6): `inspection`, `route`, `guard_profile`,
    `guard_score`, `guard_invocations` and latency on the event; never text.

## Consequences

- Guard modes are honest about coverage: skipped, unreadable and truncated content is visible
  in telemetry as such.
- Comparing three profiles through one tested path keeps model choice an evidence question,
  answered provisionally by the Phase 3 pilot and properly in Phase 6.
- Quarantine and taint cost utility on false positives; thresholds remain provisional until
  Phase 6.
- Descriptor inspection closes the P2-09 m6 gap (unmarked descriptions) for guard modes only;
  `deterministic` is unchanged.
- The `[guard]` extra adds a large dependency; its versions must be revalidated when bumped.
- Revisit when Phase 6 calibration results exist, when a profile's revision changes, or when
  Phase 4 approvers change what `ESCALATE` means for tainted sessions.
