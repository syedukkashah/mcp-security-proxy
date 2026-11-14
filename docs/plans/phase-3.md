# Phase 3 plan: local guard and adaptive router (capabilities C, D)

> **Status: draft for approval.** No Phase 3 work starts until the owner writes
> `APPROVED: PHASE 3.` Section 9 lists the decisions to approve, each with its options, pros
> and cons and a recommendation.

Prepared: 2026-11-14. Base: `main` @ `342ac5e` (Phase 2 merged). Sources: brief §3 C and D,
roadmap Phase 3, [S2](../research/S2-prompt-guard-2.md) (Prompt Guard 2 spike),
[S3](../research/S3-client-capabilities.md), ADR-0004, ADR-0006, ADR-0007, P2-09 review.

## 1. Objective

Add optional local prompt-injection inference that only runs when a deterministic router says it
is needed, as two new defense modes:

- `always`: deterministic controls plus the guard on every result;
- `adaptive`: deterministic controls plus the guard when the router decides.

`none` and `deterministic` stay as they are. The guard can only **raise** risk; it never
relaxes a policy verdict (invariant 1, D3).

## 2. Verified facts that shape the design

From S2 (checked 2026-11-06; P3-01 re-checks revisions and gating before use):

- **Prompt Guard 2 (PG2)** comes in 22M and 86M variants (DeBERTa-v3). Both are **gated
  manually** on Hugging Face under the **Llama 4 Community License**: each user requests access
  with name, date of birth, country, affiliation and job title. CI can never download it.
- Sizes on disk (F32 safetensors): 22M ≈ 270 MiB, 86M ≈ 1.04 GiB.
- Meta reports AgentDojo attack prevention of 78.4% (22M) and 81.2% (86M) at 3% utility cost,
  from replayed traces with per-model thresholds tuned on the evaluation set (optimistic).
- PG2 targets **explicit override attempts** ("ignore previous instructions"). Data-shaped
  manipulation without override phrasing is expected to pass. It is a partial signal.
- Context is 512 tokens; Meta's reference code takes the max score over non-overlapping chunks.
- No vendor CPU latency number exists; P3-04 measures it.
- Ungated fallback: `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0, official ONNX,
  AgentDojo's built-in detector), much weaker in Meta's comparison (22.2%).
- Core already has provisional `Guard`, `GuardResult`, `Router`, `RouteAction`, `RouteDecision`,
  `DecisionLayer.GUARD/ROUTER` and `SecurityEvent.guard_invocations`; the architecture test
  already allows `guard` and `router` to import only `core`.

## 3. Architecture

```
result from upstream
  └─ marking.prepare_result ─► converted result (text items, rendered links, text blobs,
                               appended structured JSON): exactly what the model will see
       └─ pipeline.check_result
            ├─ policy / pinning trust (as today)
            ├─ router.route(...)  ─► SKIP_GUARD | RUN_GUARD | ESCALATE      (adaptive)
            │   (always: RUN_GUARD)
            ├─ guard.classify(strings of the converted result) ─► GuardResult
            └─ merge_decisions (most restrictive wins) ─► Decision + one event
                 └─ action on a flag per §9 D6 (quarantine / taint / ...)
```

- The guard classifies the **converted** result's marked strings, so it sees what the model sees,
  including structured data and link text (closes the Phase 2 F1 note in the roadmap).
- Tool descriptions are classified at listing time when §9 D9 is approved, only for tools whose
  trust is `new` or `changed`, so each description is classified once per pin.
- `guard/` and `router/` import only `core`. `cli` wires them. The pipeline composes them.
- Telemetry: additive optional event fields (ADR-0004 §6 rule): guard score, model ID, router
  action, plus the existing `guard_invocations` and latency. No content.

### Contract changes (orchestrator, P3-00)

- `DefenseMode.ALWAYS`, `DefenseMode.ADAPTIVE`; `marks_results` classifies both as `True`.
- `GuardResult` and `Guard` finalized (score per input text and overall max; model ID and
  revision; latency; chunk count). `Router.route` finalized with the inputs below.
- `DefensePipeline(..., guard=None, router=None)`: a guard mode without a guard fails closed.
- Policy file: an optional `[guard]` section (thresholds, model choice), validated by
  `policy validate`.
- `ADR-0008` router decision table; `ADR-0009` guard (model, runtime, loading, failure,
  thresholds) and flagged-result handling.

### Router inputs (roadmap, brief D1)

Tool impact class and policy verdict; tool trust (pinned, new, changed); server trust;
suspicious-content indicators (imperative or override phrases aimed at the assistant,
zero-width or bidirectional Unicode, long base64 or hex runs, URLs or emails in a SEND
context, role or system markers); provenance; presence of intent context (always absent until
Phase 4); whether the session can still reach an allowed SEND or high-impact tool; content
size; whether the same content digest was already classified this session.

## 4. Work decomposition and agents

All workers are Claude Code, `claude-opus-5-5`, effort `high`, auto mode, in Orca worktrees.
No AI attribution on any commit or PR.

| ID | Owner | Scope / exclusive files | Depends on |
|---|---|---|---|
| P3-00 | **Orchestrator** | Contract (§3), ADR-0008/0009 drafts, `pyproject.toml` `[guard]` extra, plan status | approval |
| P3-01 | **Worker A** | `guard/`: `PromptGuard2Guard` (and the fallback adapter per §9 D1), `StubGuard`, `NullGuard`; chunking with overlap, whitespace normalization, size cap; lazy or warm-up loading per §9 D4; `guard download` command with consent; re-verify revisions and gating; worklog | P3-00 |
| P3-02 | **Worker B** | `router/`: pure routing function and indicator detectors; exhaustive table-driven tests; worklog | P3-00 |
| P3-03 | **Orchestrator** | Pipeline wiring for `always`/`adaptive`, flagged-result actions, telemetry fields, CLI `--mode` and policy `[guard]` wiring | P3-01, P3-02 |
| P3-04 | **Worker B** | Integration tests with `StubGuard` through the proxy (both eras); attack and benign fixture suite; guard-call counting `always` vs `adaptive`; opt-in `@pytest.mark.model` test (skipped in CI); CPU latency micro-benchmark script | P3-03 |
| P3-05 | **Orchestrator** (owner go-ahead) | Manual run with the real model and Claude Code, if the owner has model access (§9 D1) | P3-04 |
| P3-06 | **Reviewer** (fresh session, read-only) | Independent review, CRITICAL / MAJOR / MINOR / OPTIONAL, verdict | P3-05 |
| P3-07 | **Orchestrator** | Fix loop, docs, stacked PRs (≤ ~1,000 lines each), **gate G3** | P3-06 |

## 5. Execution order

1. Approval → P3-00 contract on `phase-3/integration`.
2. P3-01 and P3-02 in parallel (disjoint files).
3. P3-03 wiring → P3-04 tests → P3-05 manual run → P3-06 review → P3-07 fixes, PR stack, G3.

## 6. Verification (exit criteria)

- `adaptive` makes **fewer guard calls** than `always` on the fixture suite, with the **same
  blocking** on the attack fixtures; counts are reported, not assumed.
- No model download without consent; `guard download` explains the gate and license.
- CI passes **without torch** installed; guard logic is tested through `StubGuard`.
- The guard never turns a policy `BLOCK` into `ALLOW` (property test with an always-benign
  guard, as in Phase 1).
- Every guard decision is recorded with score, model ID, latency and invocation count (C6).
- Guard failure behaves as approved in §9 D5 (tests for missing model, load error, inference
  error, timeout).
- The opt-in model test and the latency benchmark run locally on Windows when the model is
  available; numbers are reported as measured on that machine.

## 7. Risks

- **Model access:** the manual gate may be slow or refused; the fallback adapter covers it.
- **Dependency weight:** torch is large and version-sensitive across Python 3.11–3.13 and
  Windows; versions must be validated before adoption (brief §4).
- **Latency:** CPU inference adds per-result delay; client tool timeouts (S3) bound it.
- **False positives:** a flagged benign result costs utility; thresholds are uncalibrated until
  Phase 6.
- **Router bypass:** indicator-only routing can be evaded by content that avoids indicators
  (§9 D7).
- **Narrow model scope:** PG2 misses injection without override phrasing; docs must say so.

## 8. Out of scope for Phase 3

Approvers and intent hooks (Phase 4), client configuration (Phase 5), benchmark evaluation and
threshold calibration on AgentDojo (Phase 6), guard fine-tuning (excluded by the brief), GPU
support beyond what the runtime gives for free, ONNX export (unless approved in §9 D3).

## 9. Decisions for approval

Each decision lists the options with pros and cons; **(R)** marks the recommendation. The chat
summary that accompanied this draft has the same content.

**D1. Which model (and model access).**
- (a) **(R)** PG2 22M as the default, with an adapter for the ungated ProtectAI v2 as the
  fallback. Pros: strongest reported indirect-injection result for its size; fallback works
  without the gate. Cons: the owner must request gated access (personal data to Meta, Llama 4
  license); two adapters to test.
- (b) ProtectAI v2 only. Pros: ungated, Apache-2.0, official ONNX, AgentDojo baseline. Cons:
  much weaker in Meta's comparison; injection-only scope; makes the guard look ineffective.
- (c) PG2 only. Pros: one adapter. Cons: nothing works until the gate is approved.

**D2. PG2 size.**
- (a) **(R)** 22M default, 86M selectable. Pros: 4× smaller, faster, close accuracy. Cons:
  English-centric; slightly lower reported prevention.
- (b) 86M default. Pros: best reported numbers, multilingual. Cons: ~1 GiB, ~4× slower.

**D3. Runtime.**
- (a) **(R)** PyTorch + transformers in an optional `[guard]` extra. Pros: the model card's
  path, best fidelity, least custom code. Cons: large install; torch version and wheel
  availability must be validated for 3.11–3.13 and Windows.
- (b) ONNX Runtime + tokenizers. Pros: small install, fast CPU inference, no torch at runtime.
  Cons: PG2 has no official ONNX, so a local export step (needing torch once) and unverified
  score parity.
- (c) Both. Pros: choice per machine. Cons: double the code and tests in one phase.

**D4. Model loading.**
- (a) Lazy on the first result that needs it. Pros: no cost if never needed (C4). Cons: the
  first guarded call waits seconds for the load and may hit a client timeout.
- (b) **(R)** Background warm-up started at proxy startup in guard modes; a result that needs
  the guard before warm-up finishes waits for it. Pros: lazy in spirit, predictable first
  call, startup not delayed. Cons: memory used even if no result is ever guarded.
- (c) Eager, blocking at startup. Pros: simplest. Cons: delays the MCP handshake; may trip
  the client's startup timeout.

**D5. Guard failure (model missing, load error, inference error, timeout).**
- (a) **(R)** Refuse to start a guard mode if the model is not available locally (clear error,
  exit 2). At runtime, a guard error or timeout on a result fails closed for that result
  (quarantine, reason `guard.unavailable`). Pros: consistent with the project's fail-closed
  rule; problems surface at startup. Cons: a flaky model blocks results.
- (b) Degrade to `deterministic` behaviour and record `guard.unavailable`. Pros: availability.
  Cons: the session silently loses a defense the user asked for.

**D6. What happens when the guard flags a result.**
- (a) Block: the call returns `isError` with a fixed message. Pros: simple, strongest. Cons:
  loses the whole result on a false positive; the agent may retry.
- (b) Quarantine: the call succeeds but the result text is replaced by a fixed notice. Pros:
  the agent learns why and can continue; no attacker text reaches the model. Cons: loses the
  data on a false positive.
- (c) Mark and taint: forward the marked result, and escalate the session's next SEND or
  high-impact call (blocked until Phase 4 approvers). Pros: keeps utility; targets the harmful
  step. Cons: attacker text reaches the model; needs session state; later blocks can confuse.
- (d) **(R)** Two thresholds: score ≥ `t_high` → quarantine (b); `t_low` ≤ score < `t_high` →
  mark and taint (c); below `t_low` → allow. Pros: proportionate; strong action only on high
  confidence. Cons: two thresholds to calibrate; the most complex option.

**D7. Router philosophy (what lets `adaptive` skip the guard).**
- (a) Risk floor: run on every untrusted-server result except content with no natural-language
  text and content already classified this session. Pros: hard to bypass. Cons: small savings.
- (b) Indicator-gated: run only when content indicators fire or the tool is new or changed.
  Pros: large savings. Cons: an attacker avoids the indicators and the guard never runs.
- (c) **(R)** Hybrid: skip when there is no prose, when the digest was already classified, or
  when the session cannot reach any allowed SEND or high-impact tool (an injection then has
  nothing harmful to trigger, and policy still blocks the rest); otherwise run. Indicators and
  new or changed tools always force a run; oversize content routes to `ESCALATE`. Pros:
  principled savings tied to D1 "authorization requirements", not bypassable by wording. Cons:
  savings depend on the policy; more cases to test.

**D8. Thresholds.**
- (a) **(R)** Configurable in the policy `[guard]` section, with documented **uncalibrated**
  defaults (`t_high` 0.9 as in LlamaFirewall, `t_low` 0.5 as in AgentDojo's detector), reported
  with every result and calibrated in Phase 6. Pros: no fake precision; Phase 6 owns
  calibration. Cons: defaults may be poorly tuned until then.
- (b) Calibrate now on a small benign corpus we assemble. Pros: better defaults. Cons: small,
  biased corpus; duplicates Phase 6 work.

**D9. Guard on tool descriptions.**
- (a) **(R)** Yes, for `new` or `changed` tools only (once per pin); a flagged description makes
  the tool `ESCALATE` (listed, calls blocked until Phase 4). Pros: addresses tool poisoning (the
  P2-09 m6 gap) at almost no cost. Cons: a false positive disables a tool until re-pinned.
- (b) Results only. Pros: simpler. Cons: descriptions stay uninspected.

**D10. Oversize content (beyond the chunk cap).**
- (a) **(R)** Classify up to a cap (proposal: 64 chunks of 512 tokens with 64-token overlap);
  beyond it the router returns `ESCALATE`, treated as mid-confidence (mark and taint). Pros:
  bounded latency; a huge result cannot hide past the cap without consequence. Cons: large
  benign results get tainted.
- (b) Classify the head and tail windows only. Pros: constant cost. Cons: the middle is unseen.
- (c) Classify everything. Pros: complete. Cons: unbounded latency; denial of service.

**D11. Default mode.**
- (a) **(R)** Keep `deterministic` as the default; `always` and `adaptive` are opt-in. Pros:
  works with no model or extra installed. Cons: users must opt in to the guard.
- (b) `adaptive` default. Pros: strongest by default. Cons: fails to start without the model.

**D12. Process.** Agents as in §4; stacked PRs of about 1,000 lines or less; pushing
`phase-3/integration` and task branches so CI runs.

---

## Approval record and status

Awaiting `APPROVED: PHASE 3.` and the §9 decisions.
