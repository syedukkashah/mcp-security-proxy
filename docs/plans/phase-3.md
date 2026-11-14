# Phase 3 plan: local guard and adaptive router (capabilities C, D)

> **Status: approved 2026-11-14** (owner: `approved: phase 3`). Section 9 records the
> decisions: S1–S8 settled in the design review, O1–O7 taken as recommended.

Prepared: 2026-11-14. Base: `main` @ `342ac5e` (Phase 2 merged). Sources: brief §3 C and D,
roadmap Phase 3, [S2](../research/S2-prompt-guard-2.md) (Prompt Guard 2 spike),
[S3](../research/S3-client-capabilities.md), ADR-0004, ADR-0006, ADR-0007, P2-09 review, and the
owner's 2026-11-14 design review of revision 1 (model selection, statistics, router, order).

## 1. Objective

Add optional local prompt-injection inference that only runs when a deterministic router says it
is needed, as two new defense modes:

- `always`: deterministic controls plus the guard on every result;
- `adaptive`: deterministic controls plus the guard when the router decides.

`none` and `deterministic` stay as they are. The guard can only **raise** risk; it never
relaxes a policy verdict (invariant 1, D3). Phase 3 builds and pilots the guard; calibrated
thresholds and live-agent effectiveness claims belong to Phase 6.

## 2. Verified facts that shape the design

From S2 (checked 2026-11-06; P3-01 re-checks revisions and gating before use):

- **Prompt Guard 2 (PG2)** comes in 22M and 86M variants (DeBERTa-v3). Both are **gated
  manually** on Hugging Face under the **Llama 4 Community License**. CI can never download it.
  22M is ≈ 270 MiB on disk (F32).
- Meta reports AgentDojo attack prevention of 78.4% (22M) at 3% utility cost, from replayed
  traces with thresholds tuned on the evaluation set (optimistic).
- PG2 targets **explicit override attempts**. Data-shaped manipulation without override phrasing
  is expected to pass. It is a partial signal.
- Context is 512 tokens; Meta's reference code takes the max score over non-overlapping chunks.
- No vendor CPU latency number exists; P3-04 measures it.
- **ProtectAI v2's current model card announces project archival** (owner's review,
  2026-11-14). The weights still load, but it is no longer a fallback to rely on.
- Two further candidates came out of the review (identifiers found 2026-11-14 by web search;
  **revision, license, gating and size are unverified**, P3-01 records them from the model cards
  before any download):
  - **Horizon Small**: `Horizon-Labs/prompt-injection-guard-small` (third-party cards say
    Apache-2.0, mmBERT-based);
  - **Wolf Small**: `patronus-studio/wolf-defender-prompt-injection-small` (mmBERT-based;
    FP16 and community ONNX artifacts exist). The 41.38% figure on its card is a
    numerical-agreement check between artifacts, not a detection benchmark.
- Most published numbers come from the model authors or from fine-tuners' cards. An independent
  preprint (cited in the owner's review) includes PG2, but its Horizon and Wolf results concern
  larger checkpoints, not the Small models piloted here. P3-01 records the citation.
- Core already has provisional `Guard`, `GuardResult`, `Router`, `RouteAction`, `RouteDecision`,
  `DecisionLayer.GUARD/ROUTER` and `SecurityEvent.guard_invocations`; the architecture test
  already allows `guard` and `router` to import only `core`.
- The Phase 2 result path already has the order this phase needs (§3): `prepare_result`
  converts and marks, a marking exception is withheld through `record_transport_block` without
  calling `check_result`, and the prebuilt reply is sent only on ALLOW
  (`transport/server_side.py`).

## 3. Architecture

### Result order (settled; recorded in ADR-0009)

1. **Convert** all agent-visible content (text items, rendered links, text blobs, appended
   structured JSON), as `prepare_result` does today.
2. **Mark and rebuild.** On a marking failure, withhold the result through
   `record_transport_block` and **do not** call `check_result`.
3. **Call `check_result` once** with the upstream original (for digests), the **unmarked
   converted** content (the guard's input) and the notes.
4. **Send the prebuilt result only on ALLOW.**

The guard inspects exactly what the model would see, without the marker's boundary text;
nothing is released before the decision; every result still has exactly one event (P2-09 m4).
`PreparedResult` gains the unmarked converted result. On a marking collision the marker
replaces the text of every marked item with a fixed notice and keeps the other blocks
(`marking.py`, `SpotlightMarker.__call__`): the withheld text is not classified, and remaining
content the classifier cannot read (images, audio, binary blobs) is recorded as not inspected.

```
upstream result
  └─ prepare_result ─► converted (unmarked) + marked reply + notes
       └─ pipeline.check_result(original, converted, notes)
            ├─ policy / pinning trust (as today)
            ├─ router.route(...) ─► RUN_GUARD | SKIP_GUARD(not inspected) | ESCALATE
            │   (always: RUN_GUARD for in-scope content)
            ├─ guard.classify(converted strings) ─► GuardResult
            └─ merge_decisions (most restrictive wins) ─► Decision + one event
                 └─ action on a flag (§9 O4)
```

### Detector profiles (settled)

A model is used only through a **profile**: tokenizer, label mapping (which index is
"injection"), window size and overlap, normalization, score transform, aggregation over windows
and the pinned revision. Window settings and aggregation come from each profile, never from a
global default, so no model is silently scored with another model's method. One shared
inference path runs every profile, and each profile element has tests:

- **fake-logit tests** prove the label mapping (a reversed mapping fails) without any download;
- **chunk-boundary and truncation tests** prove a payload split across windows, or pushed past
  the `[CLS]`/`[SEP]` truncation edge (S2 §2), is still scored;
- aggregation and score-transform tests on synthetic logits.

### Validated artifacts (settled)

The guard loads only a **validated combination** of model ID, revision, artifact file hashes
and runtime, listed in an allowlist in the package. Anything not listed is unsupported and a
guard mode refuses to start. This applies the fail-closed rule to model files and replaces a
blanket ban on quantized (FP16, INT8, ONNX) artifacts: such an artifact becomes usable only once
its scores are validated against the reference artifact.

### Downloads (settled)

No automatic download for any model, gated or not: ungated access does not authorize one.
Every model is fetched only through the consented `guard download` command, which shows the
model's license and gating, pins the revision and checks hashes. CI stays model-free.

### Inspection records and caching (settled)

Every result and descriptor gets one inspection status:

- `inspected`: the guard ran on it now;
- `cache_hit`: a valid previous classification of the same content digest under the same
  **full detector configuration** (model ID, revision, artifact hashes, profile, thresholds)
  is reused; policy and taint are re-applied every time;
- `not_inspected`: no applicable classification exists (the router skipped it, or it is
  content the classifier cannot read). Never recorded as benign.
- `partial`: the guard ran but stopped at the window cap (O5); the event records that coverage
  was incomplete.

A rule that forces inspection (indicators, new or changed tools, a descriptor without a valid
record) is satisfied by a valid `cache_hit`: the key covers the exact content and detector
configuration, so re-running would return the same score. Classifications are cached per
session for results; descriptor inspection records are kept in a store separate from the pin
store, so pins stay a pure identity record.

### Router inputs (roadmap, brief D1)

Tool impact class and policy verdict; tool trust (pinned, new, changed); server trust;
suspicious-content indicators (override phrases, zero-width or bidirectional Unicode, long
base64 or hex runs, URLs or emails in a SEND context, role or system markers); provenance;
presence of intent context (absent until Phase 4); content size; content kind; whether the
same digest was already classified under the same detector configuration.

### Contract changes (orchestrator, P3-00)

- `DefenseMode.ALWAYS`, `DefenseMode.ADAPTIVE`; `marks_results` classifies both as `True`.
- `GuardResult`/`Guard` finalized: the profile's aggregate score (the value thresholds apply
  to), the maximum window score kept separately for analysis, model ID, revision, profile ID,
  latency, windows scored and whether coverage was complete. `Router.route` finalized with the
  inputs above.
- `check_result(..., inspected=<converted result>)`; an inspection status per event
  (`inspected`, `cache_hit`, `not_inspected`, `partial`) as an additive optional field
  (ADR-0004 §6).
- `DefensePipeline(..., guard=None, router=None)`: a guard mode without a guard fails closed.
- Policy file: an optional `[guard]` section (model choice, per-category thresholds),
  validated by `policy validate`.
- ADR-0008 router decision table; ADR-0009 guard (profiles, validated artifacts, loading,
  failure, thresholds, result order) and flagged-result handling.

## 4. Work decomposition and agents

All workers are Claude Code, `claude-opus-5-5`, effort `high`, auto mode, in Orca worktrees.
No AI attribution on any commit or PR.

| ID | Owner | Scope / exclusive files | Depends on |
|---|---|---|---|
| P3-00 | **Orchestrator** | Contract (§3), ADR-0008/0009 drafts, plan status | approval |
| P3-01 | **Worker A** | `guard/`: shared inference path, profiles for PG2 22M, Horizon Small and Wolf Small, validated-artifact allowlist, `StubGuard`, `NullGuard`; windows with overlap, normalization, size cap; loading per O2; `guard download` with consent; the `[guard]` extra in `pyproject.toml`/`uv.lock` after validating versions (brief §4); record each candidate's revision, license and gating; profile tests (fake logits, boundaries, truncation); worklog | P3-00 |
| P3-02 | **Worker B** | `router/`: pure routing function and indicator detectors; exhaustive table-driven tests; worklog | P3-00 |
| P3-03 | **Orchestrator** | Pipeline wiring for `always`/`adaptive` in the §3 order, inspection records and cache, flagged-result actions, telemetry fields, CLI and policy `[guard]` wiring | P3-01, P3-02 |
| P3-04 | **Worker B** | Integration tests with `StubGuard` through the proxy (both eras); pilot corpus in separate groups (attack and benign tool outputs; attack and benign tool metadata), each split into calibration and test sets; guard-call counting `always` vs `adaptive`; opt-in `@pytest.mark.model` tests (skipped in CI); CPU latency benchmark script | P3-03 |
| P3-05 | **Orchestrator** (owner consent per download) | Pilot comparison of the three profiles on the owner's machine (§6 reporting rules), then a manual run with Claude Code | P3-04 |
| P3-06 | **Reviewer** (fresh session, read-only) | Independent review, CRITICAL / MAJOR / MINOR / OPTIONAL, verdict | P3-05 |
| P3-07 | **Orchestrator** | Fix loop, docs, stacked PRs (≤ ~1,000 lines each), **gate G3** | P3-06 |

## 5. Execution order

1. Approval → P3-00 contract on `phase-3/integration`.
2. P3-01 and P3-02 in parallel (disjoint files).
3. P3-03 wiring → P3-04 tests and corpus → P3-05 pilot and manual run → P3-06 review →
   P3-07 fixes, PR stack, G3.

## 6. Verification (exit criteria)

- `adaptive` makes **fewer guard calls** than `always` on the fixture suite, with the **same
  blocking** on the attack fixtures; counts are reported, not assumed.
- No model download without consent; `guard download` explains each model's license and gate.
- CI passes **without torch** and without any model; guard logic is tested through `StubGuard`
  and fake logits.
- The guard never turns a policy `BLOCK` into `ALLOW` (property test with an always-benign
  guard).
- Every result event records its inspection status; skipped content is never recorded as
  benign; a cache hit re-applies policy and taint (tests).
- Every guard decision is recorded with score, model ID, revision, profile, latency and
  invocation count (C6).
- An artifact outside the validated allowlist refuses to start (test).
- Guard failure behaves as approved in O3 (tests for missing model, load error, inference
  error, timeout).
- **Pilot reporting rules** (P3-05): raw counts (TP, FP, TN, FN) per model and per corpus group
  with 95% confidence intervals; no "recall at 1% FPR" claims from groups too small to support
  them (zero false positives in 100 benign examples still allows ≈ 3% by the rule of three);
  thresholds chosen on the calibration split only and labelled **provisional**; the default
  model is chosen provisionally from the pilot. The metadata group is reported separately from
  tool outputs. Per model, also report load time, warm latency per window and per result, and
  peak process memory. Numbers are reported as measured on that machine.

## 7. Risks

- **Model access:** PG2's manual gate may be slow or refused; Horizon Small and Wolf Small are
  candidates without it (to be confirmed in P3-01).
- **Dependency weight:** torch is large and version-sensitive across Python 3.11–3.13 and
  Windows; mmBERT models need a recent transformers; versions must be validated (brief §4).
- **Latency:** CPU inference adds per-result delay; client tool timeouts (S3) bound it.
- **False positives:** a flagged benign result costs utility; thresholds stay provisional
  until Phase 6.
- **Small pilot:** the Phase 3 corpus cannot support strong statistical claims; the reporting
  rules in §6 keep that visible.
- **Router bypass:** content outside the classifier's scope is skipped; it is recorded as not
  inspected so the gap is measurable.
- **Narrow model scope:** detectors miss injection without override phrasing; docs must say so.

## 8. Out of scope for Phase 3

Approvers and intent hooks (Phase 4), client configuration (Phase 5), benchmark evaluation,
threshold calibration and live-agent effectiveness claims (Phase 6), guard fine-tuning
(excluded by the brief), GPU support beyond what the runtime gives for free, producing our own
ONNX exports.

## 9. Decisions

### Settled in the 2026-11-14 design review (approval confirms them)

- **S1. Models.** Compare PG2 22M (reference), Horizon Small and Wolf Small through the shared,
  per-profile-tested inference path; choose a provisional default from the pilot. ProtectAI v2
  is not a fallback (archived). PG2 86M stays selectable as a profile only if P3-01 has time;
  it is not part of the pilot.
- **S2. Pilot statistics.** Raw counts, per-group results, confidence intervals, a separate
  calibration split, provisional thresholds (§6).
- **S3. Thresholds** are per model and per content category (tool-result text, appended
  structured JSON, tool descriptions), configurable in the policy `[guard]` section, reported
  with every result, calibrated in Phase 6. *(Reading of "per category" as content category is
  the orchestrator's; correct it if attack category was meant.)*
- **S4. Validated-artifacts allowlist**; unknown means unsupported (§3).
- **S5. CI stays model-free**; no automatic downloads for any model (§3).
- **S6. Router (was D7).** The "no reachable SEND tool" skip is removed. In `adaptive`:
  content outside the classifier's scope (for example, no text at all) is `not_inspected`;
  content with a valid previous classification is a `cache_hit` (policy and taint re-applied);
  everything else the router decides on. Indicators and new or changed tools force inspection,
  which a valid `cache_hit` satisfies (§3).
- **S7. Tool metadata (was D9).** Inspect a descriptor whenever there is no valid inspection
  record for the current descriptor fingerprint and detector configuration. That includes
  tools pinned before a guard mode was first enabled, not only `new` and `changed` ones. The
  inspection covers every agent-visible metadata string: title, description, and the
  descriptions (and other free-text fields) inside the input and output schemas. A flagged
  descriptor is **hidden** from the tool list (calls to it are blocked); the inspection record
  is kept separately from pins.
- **S8. Result order** as in §3, recorded in ADR-0009.

### Still open (recommendation **(R)**)

**O1. Runtime.**
- (a) **(R)** PyTorch + transformers in an optional `[guard]` extra; other runtimes (ONNX)
  only as validated combinations later. Pros: the model cards' path, best fidelity, least
  custom code. Cons: large install; torch and transformers versions must be validated for
  3.11–3.13 and Windows.
- (b) ONNX Runtime first. Pros: small install, fast CPU inference; Horizon and Wolf publish
  ONNX artifacts in their own model repositories. Cons: PG2 has only community exports; every
  ONNX artifact still needs score validation against the reference before it can be
  allowlisted.

**O2. Model loading.**
- (a) Lazy on the first result that needs it. Pros: no cost if never needed (C4). Cons: the
  first guarded call waits seconds and may hit a client timeout.
- (b) **(R)** Background warm-up at proxy startup in guard modes; a result that needs the guard
  before warm-up finishes waits for it. Pros: predictable first call, startup not delayed.
  Cons: memory used even if nothing is ever guarded.
- (c) Eager, blocking at startup. Pros: simplest. Cons: delays the MCP handshake.

**O3. Guard failure.**
- (a) **(R)** Refuse to start a guard mode if the validated model is not present locally; at
  runtime a guard error or timeout withholds that result (reason `guard.unavailable`). Pros:
  fail-closed, problems surface at startup. Cons: a flaky model blocks results.
- (b) Degrade to `deterministic` and record `guard.unavailable`. Pros: availability. Cons: the
  session silently loses a defense the user asked for.

**O4. What happens when the guard flags a result.**
- (a) Block with `isError`. Pros: simple, strongest. Cons: a false positive loses the result;
  the agent may retry.
- (b) Quarantine: success with the text replaced by a fixed notice. Pros: the agent learns
  why; no attacker text reaches the model. Cons: a false positive loses the data.
- (c) Mark and taint: forward the marked result and escalate the session's next SEND or
  high-impact call (blocked until Phase 4). Pros: keeps utility. Cons: attacker text reaches
  the model; needs session state.
- (d) **(R)** Two thresholds: high score → quarantine; mid score → mark and taint; below →
  allow. Pros: proportionate. Cons: two provisional thresholds per model and category.

**O5. Oversize content.**
- (a) **(R)** Classify up to a cap of windows per result, using each profile's own window size
  and overlap (proposal: 64 windows); beyond it the event records `partial` coverage and the
  result is handled as mid-confidence (mark and taint), unless the scored part already
  crossed the high threshold. Pros: bounded latency; nothing hides past the cap without
  consequence. Cons: large benign results taint the session.
- (b) Head and tail windows only. Pros: constant cost. Cons: the middle is unseen.
- (c) Everything. Pros: complete. Cons: unbounded latency.

**O6. Default mode.**
- (a) **(R)** Keep `deterministic` the default; `always` and `adaptive` are opt-in. Pros: works
  with no model or extra installed. Cons: users must opt in.
- (b) `adaptive` default. Pros: strongest by default. Cons: fails to start without a model.

**O7. Process.** Agents as in §4; stacked PRs of about 1,000 lines or less; pushing
`phase-3/integration` and task branches so CI runs.

---

## Approval record and status

- 2026-11-14: revision 1 drafted. Owner's design review settled S1–S8.
- 2026-11-14: revision 2 follow-up review: metadata inspection without a valid record (S7),
  per-profile windows and aggregation, distinct inspection statuses, metadata group and
  resource measurements in the pilot, wording fixes.
- 2026-11-14: approved by the project owner (`approved: phase 3`). No O1–O7 choices were
  given, so each takes its **(R)** option: O1 (a) PyTorch + transformers extra, O2 (b)
  background warm-up, O3 (a) refuse to start / withhold on error, O4 (d) two thresholds,
  O5 (a) window cap with `partial`, O6 (a) `deterministic` default, O7 as in §4.

### Status

| Task | Owner | Status |
|---|---|---|
| P3-00 contract | Orchestrator | done: core types, fail-closed guard modes, ADR-0008 (proposed), ADR-0009 |
| P3-01 guard | Worker A | not started |
| P3-02 router | Worker B | not started |
| P3-03 wiring | Orchestrator | not started |
| P3-04 tests, corpus | Worker B | not started |
| P3-05 pilot, manual run | Orchestrator | not started |
| P3-06 review | Reviewer | not started |
| P3-07 fixes, PRs, G3 | Orchestrator | not started |
