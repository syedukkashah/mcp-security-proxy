# Phase 3 plan: local guard and adaptive router (capabilities C, D)

> **Status: revision 4 (2026-11-15).** Revision 3 was approved on 2026-11-15
> (`APPROVED: PHASE 3`) and its §13 questions are answered. Revision 4 applies the owner's
> signed-off option B (approval record) and replaces the superseded status text with one
> current-status section and one remaining-work list. It makes no new decision. Pushes, PRs
> and anything touching `main` still need the owner's explicit go-ahead each time (§4.14).

Prepared: 2026-11-14. Base: `main` @ `342ac5e` (Phase 2 merged). Sources: brief §3 C, D, E, H,
§4, §5, §7, §9; roadmap Phase 3; [S2](../research/S2-prompt-guard-2.md);
[S3](../research/S3-client-capabilities.md) C5, X5, G5; ADR-0004, ADR-0006, ADR-0007; P2-09
finding m4; the Phase 2 result path (`marking.prepare_result`,
`transport/server_side.py` `_call_tool`); the owner's design reviews of 2026-11-14; the
P3-05 design recommendation signed off on 2026-11-15.

Contents: 1 Objective · 2 Facts · 3 Architecture · 4 Decisions explained · 5 Work and owners ·
6 Execution order · 7 Exit criteria · 8 Risks and residual risk · 9 Out of scope ·
10 Decision table · 11 Brief amendments · 12 Existing work affected · 13 Owner answers ·
Approval record · Current status · Remaining work.

## 1. Objective

Add optional local prompt-injection inference as two opt-in defense modes:

- `always`: policy, pinning, content marking, plus the guard on every inspectable result and
  tool descriptor;
- `adaptive`: the same, but a deterministic router decides when result inference is needed.

`none` and `deterministic` keep their Phase 2 behaviour; `deterministic` stays the default. The
guard can only make a decision more restrictive (brief D3, invariant 1). No guard model is an
authorization engine or a trust oracle: policy stays authoritative.

Phase 3 builds this, tests it without models in CI, and runs a **bounded pilot** that gives a
provisional model default and provisional thresholds. Calibration and live-agent effectiveness
claims belong to Phase 6.

## 2. Verified facts that shape the design

From S2 (checked 2026-11-06), S3 and the owner's reviews. Anything marked *unverified* is
checked in P3-01 before use.

- **PG2 22M** (`meta-llama/Llama-Prompt-Guard-2-22M`, revision
  `11614a155199674a0a95e6602d6ab0417b790ed0`): DeBERTa-v3, 512-token context, ≈ 270 MiB F32,
  **gated manually** under the Llama 4 Community License (the access form asks for personal
  data). Meta's reference code takes the maximum score over non-overlapping 512-token chunks;
  Meta's production scanner truncates instead and runs a whitespace pre-pass. PG2 targets
  explicit override attempts; data-shaped manipulation is expected to pass.
- **Horizon Small** (`Horizon-Labs/prompt-injection-guard-small`) and **Wolf Small**
  (`patronus-studio/wolf-defender-prompt-injection-small`): identifiers from a 2026-11-14 web
  search; both described as mmBERT-based. Revision, license, gating, file hashes, label
  mapping, windowing and aggregation are *unverified*. Both publish ONNX artifacts in their
  own repositories; those are candidates for later validation, not trusted equivalents.
- **Model metadata (public Hugging Face API, 2026-11-15; no weights fetched):**

  | | PG2 22M | Horizon Small | Wolf Small |
  |---|---|---|---|
  | Revision | `11614a15…0ed0` (2025-04-29) | `2efc2ed5…2b85` (2026-11-09) | `2484cc9a…a07` (2026-11-09) |
  | License / gate | Llama 4, **manual gate** | Apache-2.0, ungated | Apache-2.0, ungated |
  | Base / architecture | DeBERTa-v3-xsmall, `DebertaV2ForSequenceClassification` | mmBERT-small, `ModernBertForSequenceClassification` | mmBERT-small, `ModernBertForSequenceClassification` |
  | Parameters (F32) | 70.8 M | 140.6 M | 140.6 M |
  | Labels | gated `config.json`, unread | `0 SAFE`, `1 INJECTION` | `0 BENIGN`, `1 INJECTION` |
  | Context | 512 tokens | 8,192 positions | 8,192 positions |
  | Card's long-text method | max over non-overlapping 512-token chunks | max over 2,048-token windows, 512-token overlap | 2,048-token windows, 64 overlap, "normalized classwise Smoothmax (T1 single / T0.1 multi), then softmax" (`POOLING.json`) |
  | Card's threshold | none (LlamaFirewall 0.9) | 0.5 | strict > 0.5 |
  | Needed files | `model.safetensors` 283.3 MB + tokenizer 8.7 MB + small configs | `model.safetensors` 562.6 MB + tokenizer 34.4 MB + configs | `model.safetensors` 562.6 MB + tokenizer 34.4 MB + configs + `POOLING.json` |

  Wolf's repository also ships an optional "L2" cascade (LightGBM, `joblib` and `.pt`
  files). `joblib` and `.pt` are pickle formats that can execute code when loaded; the profile
  uses only the safetensors classifier with the documented pooling and **never fetches or loads
  those files**. Horizon and Wolf configs were saved with `transformers` 5.x; P3-01 validates
  the version range.
- **P3-05 validation evidence** (`docs/research/phase-3/`, one Windows CPU FP32 stack, §4.3):
  `guard validate` passed for Horizon Small and Wolf Small and **failed for PG2 22M**. PG2
  scored 0.996 on the override probe but 0.084 on the exfiltration probe and 0.293 on the
  roleplay probe, against a 0.5 boundary; its benign probes scored about 0.001, so the labels
  are not reversed. In 27 bounded comparisons the proxy's adapters agreed with each
  publisher's reference method (largest final-probability difference 4.3e-8), so the misses
  belong to the model, not to the adapter. None of this is evidence of detection quality.
- **Wolf Small's 41.38% figure** is the agreement of its original dynamic INT8 artifacts on one
  non-VNNI x86 test setup. It is not a detection score and not a statement about every Wolf
  artifact.
- **ProtectAI v2**'s current model card announces project archival. Its existing weights still
  load; it is a historical baseline (AgentDojo's built-in detector), not a fallback.
- Published numbers come from model authors or fine-tuners, except an independent preprint
  (cited in the owner's review; P3-01 records the citation) that covers PG2 but larger Horizon
  and Wolf checkpoints than the Small models piloted here.
- No vendor CPU latency figures exist for these models.
- **Client timeouts (S3):** Codex `startup_timeout_sec` 10 s and `tool_timeout_sec` 60 s by
  default; Claude Code `MCP_TIMEOUT` 30 s for startup, per-server `timeout` or a very long
  default for tool calls; Gemini CLI 600 s per server. The proxy cannot see these settings.
- **Phase 2 result path:** `prepare_result` converts and marks before the single
  `check_result`; a marking exception goes through `record_transport_block` without
  `check_result`; the prebuilt reply is sent only on ALLOW (P2-09 m4). On a marking collision,
  `SpotlightMarker` replaces the text of marked items with a fixed notice and keeps every
  other block.
- The proxy already forwards `notifications/tools/list_changed` to clients that asked for it
  (`transport/server_side.py`).

## 3. Architecture

### 3.1 Components and ownership

```
cli ──► guard/ (registry, profiles, runtime, download, doctor, validate)   imports core only
    ──► router/ (pure decision table, indicators)                          imports core only
    ──► pipeline (check_tools / check_call / check_result, taint, caches, records)
    ──► transport (candidate selection, marking, fixed responses)
```

`guard/` and `router/` import only `core` (architecture test). `torch` and `transformers` are
imported lazily inside `guard/` functions, so the base install, CI and `deterministic` mode
never load them.

### 3.2 Result path in guard modes (one event per result)

1. **Convert** the upstream result as Phase 2 does (text items, rendered links, decoded text
   resources, structured output appended as text; non-text blocks handled per §4.9).
2. **Select the bounded candidate** (§4.9): the leading part of the converted text that fits
   the profile's per-result budget, with truncation metadata. Pure and model-free.
3. **Mark and rebuild** the candidate response, including the fixed truncation notice, before
   any decision. On failure: `record_transport_block` (marking failure), no `check_result`.
4. **`check_result` once** with: the upstream original (audit digests), the **unmarked
   candidate** (the guard's input), and the conversion and truncation notes. Inside, in order:
   policy and trust as today; if the candidate has no inspectable text → `not_inspected`;
   valid cache entry → `cache_hit`; otherwise `always` runs the guard and `adaptive` asks the
   router; then thresholds and taint (§4.8). One event records everything.
5. **Release** the prebuilt candidate only on ALLOW. Otherwise return one of a closed set of
   **fixed responses** (withheld, quarantined, guard unavailable), built from constant text and
   reason codes. Choosing and building a fixed response cannot fail in a way that needs a
   second event, so the m4 invariant holds.

Audit fields keep the original and the delivered content apart: `content` and
`structured_content` digest what the upstream sent; `delivered_content` digests what the
agent received; `coverage` says whether the delivery was complete or truncated. No raw text is
ever logged.

### 3.3 Listing path in guard modes

`check_tools` pins as today, then needs a **valid inspection record** for each descriptor
(§4.12) before showing it. Missing records are classified within the listing deadline;
descriptors still without a completed, passing record are hidden for this listing and calls to
them by name are blocked. The wait is bounded by `listing_deadline_s`; when it expires the proxy
returns a valid listing without the pending descriptors. After a successful inspection of the
current fingerprint, the proxy updates the visible list and sends one coalesced
`tools/list_changed` notification (§13 Q5). Automatic refresh depends on client support;
explicit re-listing is the fallback. A failed inspection never restores visibility.

### 3.4 Contract amendments (P3-00b, orchestrator)

The P3-00 contract already on `phase-3/integration` (§12) needs these changes, made only after
authorization:

- `InspectionStatus` becomes `inspected | cache_hit | not_inspected`; incomplete coverage moves
  to a separate `Coverage` enum (`complete | truncated`) on result events, so "partial
  inspection" no longer exists: what is released is always fully inspected or not inspected.
- `GuardResult.complete` is kept as a guard self-check: `complete=False` means the guard could
  not cover its whole input, which the pipeline treats as a failure, never as a score.
- New optional event fields (ADR-0004 §6 additive rule): `coverage`, `delivered_content`,
  `session_tainted`, `readiness_wait_ms`, `guard_latency_ms`.
- `check_result(..., inspected=<unmarked candidate>, synthesized=n)` stays; truncation is
  reported through new `ResultNote` members (`result.output_truncated`,
  `result.non_text_withheld`).
- `RouteAction.ESCALATE` is redefined as "run the guard and apply the mid-confidence floor"
  (ADR-0008).
- A guard configuration model (thresholds per category, budgets, deadlines, oversize policy,
  non-text policy) validated by `policy validate` under an optional `[guard]` policy section.

## 4. Decisions explained

Each subsection gives the choice, why, its limits, and the tests that verify it.

### 4.1 Models: two promotable profiles and an observation-only reference

**Choice.** Pilot Horizon Small and Wolf Small as the promotable profiles and PG2 22M as an
**observation-only reference**, all through one shared inference path driven by explicit,
tested **profiles**. ProtectAI v2 is a historical baseline only. PG2 86M and Wolf Edge are
outside the pilot and are not added because time appears available.

**Profile contents:** model and tokenizer revisions; preprocessing and normalization; the
malicious-class index; window size, overlap and special-token allowance; score transform;
document aggregation (Wolf's own method is preserved, not replaced by maximum); artifact
identity and supported runtime; a profile version. Three models are three profiles, not three
repository IDs.

**Default must be ungated (owner, 2026-11-15).** The profile the proxy uses out of the box
must need no account, gate or license form: Horizon Small or Wolf Small, whichever the pilot
supports. If PG2 clearly outperforms both in the pilot, the docs say so and the ungated
default stays.

**PG2 is observation-only (option B, owner sign-off 2026-11-15).** PG2 failed v1 validation
(§2) and stays `candidate`: it is never promoted in Phase 3, and production loading refuses
it. The pilot scores it on the full corpus through the validation-only registry path, called
from `scripts/` only, with no flag on `run`. Every PG2 row is labelled "candidate,
observation only", and its profile is described as adapted: direct 510-content-token windows
in place of Meta's chunking, which keeps complete coverage. A loadable opt-in PG2 production
profile is **deferred**; it needs its own design call and owner sign-off. Reporting PG2 from
the existing evidence alone is not an accepted fallback.

**Why.** We need evidence on our own interception inputs (tool results and tool metadata), not
a choice from unrelated leaderboards. PG2's value as a reference comes from its scores, not
from its registry status, so an observation-only run keeps all of it.

**Limits.** Each profile can miss attacks and flag benign content; the pilot is small (§4.2).

**Tests.** Fake-logit tests that fail when a label mapping is reversed; window boundary and
special-token truncation tests per profile; aggregation and transform tests on synthetic
logits; a profile-version test that fails when a profile changes without a version bump;
production loading (`open_guard`) still refuses a `candidate` entry with the observation path
present.

### 4.2 Pilot: limited evidence, provisional default

**Choice.** A bounded pilot on the P3-04 corpus: 160 examples balanced over four groups (benign
metadata, malicious metadata, benign results, malicious results), split into 80 for
calibration and 80 held out. Sources: existing fixtures and appropriately licensed public
examples, with each source's license recorded. This is evaluation material, not a training
set (brief §5); no fine-tuning. Thresholds are set on the calibration split and frozen before
the held-out split is opened; both operating points are reported.

**Reported:** TP, FP, TN, FN per model, per category and per group; 95% confidence intervals
(Wilson, or Clopper–Pearson for zero counts); load time, warm latency per window and per
result, peak process memory; exact model, tokenizer, profile, runtime and hardware details.
Horizon Small and Wolf Small are compared for the default; PG2 rows are observation-only
(§4.1).

**Why.** Enough to choose a provisional default and catch broken profiles, not to certify one.

**Limits.** No "recall at 1% FPR" claim is possible: zero false positives in 100 independent
benign examples still allows ≈ 3% (one-sided 95% upper bound). Thresholds and the default
stay provisional until Phase 6.

**Tests.** The pilot runner is unit-tested on fake guards (counting, splits, interval maths);
the pilot itself is a reported measurement, not a CI test.

### 4.3 O1: reference runtime

**Choice.** PyTorch + `transformers` on CPU, FP32, in an optional `[guard]` extra. **No ONNX
support in Phase 3** unless separately authorized.

**Measured stack only (owner, 2026-11-15: bounded-pilot amendment, then option B).** Until a
runtime matrix exists, guard modes start only on the measured Windows stack: win32, x86_64,
CPython 3.12.6, torch 2.15.0 (module 2.15.0+cpu), transformers 5.23.0, tokenizers 0.23.3,
safetensors 0.8.0 and huggingface-hub 2.4.0. The v1 registry entries enforce this with
platform, machine and Python constraints and exact (`==`) pins; nothing depends on validation
v2 or on attestations. On any other combination a guard mode refuses to start (§4.4).
- The v1 fields cannot enforce the CPU model (Ryzen 5 7535HS), the thread counts (six
  intra-op, six inter-op), the `+cpu` build, NumPy 2.5.4 or the rest of the recorded
  69-distribution fingerprint. The pilot runner records them and the report states them.
- The runtime matrix (Python 3.11–3.13, Windows and Linux, a supported dependency range with
  stability evidence) is planned work for a later phase. Until it is run this plan claims no
  Linux or macOS guard support. macOS inference is unvalidated; nothing here establishes or
  rules out future macOS support.
- This restricts guard modes only. `none` and `deterministic` are unaffected, and it is not a
  Windows-only product restriction.

**Why.** Establish reference behaviour before export and quantization differences enter, and
claim support only where it was measured.

**Limits.** A large optional install; guard modes are unusable off the measured stack until
the matrix is run.

**Tests.** CI without the extra (importing `mcp_security_proxy.guard` must not import torch);
an opt-in `@pytest.mark.model` local test with the real runtime; an environment outside the
pins refuses to start (§4.4).

### 4.4 Model registry and validated artifacts

**Choice.** An explicit registry in package source lists supported profiles and **validated
deployment combinations**: model ID and immutable revision; SHA-256 of every required model,
tokenizer and configuration file; profile version; runtime and dependency version ranges;
precision; platform and CPU constraints. A guard mode refuses to start on any combination not
in the registry. Known-bad combinations (for example Wolf's original dynamic INT8 artifacts on
non-VNNI x86) are rejected specifically; there is no blanket INT8 ban, and Phase 3 registers no
INT8 artifacts anyway.

**What each check proves.** Matching hashes prove we loaded the expected files. Numerical
validation checks deployment fidelity (the scores match a reference). **Neither proves that the
classifier detects attacks reliably**; only evaluation (pilot, Phase 6) speaks to that.

**How an artifact becomes validated, without circularity.** Validation never happens through
production loading:
1. A candidate entry exists in source with status `candidate` (hashes from the publisher's
   metadata).
2. The explicit `guard validate PROFILE` command loads the candidate in a validation-only path
   (never handed to the pipeline), checks hashes, runs fixed probe texts to confirm the label
   mapping, compares against reference outputs where a reference exists (for the reference
   runtime: the model card's published examples, if any, and stability across the supported
   dependency range), and writes a report.
3. A reviewed code change moves the entry to `validated`, citing the report.
4. Production loading accepts only `validated` entries.

A locally produced report never changes what production trusts by itself.

**Validation v2 is superseded (option B, owner sign-off 2026-11-15).** The v2 direction
approved earlier that day (typed attestations separating artifact identity, class semantics
and numerical fidelity from the six-probe observations; ADR-0010) is not carried out in
Phase 3. Its branches are parked unmerged and kept (Current status). The v1 path above stays
the only way to `validated`:
- Horizon Small and Wolf Small are promoted by reviewed v1 changes that cite their reports
  and pin the measured stack (§4.3).
- PG2's v1 failure stands as a finding; PG2 stays `candidate` (§4.1).
- Every historical report and failed verdict is preserved. No candidate bypass, threshold
  tuning, changed probe labels or forced pass is authorized.
- `validated` means file identity, label mapping and reference fidelity on the measured
  stack. It never means the model detects attacks.

**Tests.** Unknown model, wrong revision, wrong hash, unsupported runtime version and
known-bad combination each refuse to start; a `candidate` entry refuses production loading but
is accepted by `guard validate`.

### 4.5 Downloads and `guard doctor`

**Downloads.** Nothing is downloaded implicitly, gated or not. `guard download PROFILE` shows
the license and access requirements (PG2: manual Meta approval, Llama 4 license, personal data
requested) and exits without `--accept-license`; with it, fetches only the registry's files at
the pinned revision, verifies hashes and deletes on mismatch. The user's existing Hugging Face
login or `HF_TOKEN` is used without being printed. Runtime loading is local-files-only.

**`guard doctor`** is read-only. Static checks (default): selected profile and registry entry;
missing or mismatched files; installed dependency versions from package metadata (without
importing torch); platform and relevant CPU constraints (reported as unknown where they cannot
be read); and an overall verdict: ready, or why not. `guard doctor --self-test` additionally,
and only when asked, loads the model offline and classifies fixed probe texts. It never
downloads, repairs files, edits configuration or contacts any inference API. Exit 0 ready,
1 not ready, 2 usage error.

**Owner:** Worker A (P3-01). **Tests:** each failure state reported with a fixed message;
static mode never imports torch or touches the network (enforced with mocks); `--self-test`
covered by the opt-in model test.

### 4.6 O2: background warm-up and deadlines

**Choice.** Before launching the upstream, a guard mode runs the static availability checks
(registry, files, dependency versions) and refuses to start on failure. Model loading then runs
in the background; the MCP handshake is not blocked by it. Any operation that needs inspection
waits for readiness **within a bounded deadline** or fails closed.

**Budgets** (policy `[guard]`; proposed defaults, revised from pilot measurements):

| Setting | Covers | Proposed default |
|---|---|---|
| `listing_deadline_s` | readiness wait + metadata inspection during `tools/list` | 8 s (inside Codex's 10 s startup default) |
| `readiness_timeout_s` | waiting for warm-up during a tool call | 20 s |
| `inspection_timeout_s` | tokenization + inference for one result | 10 s |
| `request_deadline_s` | optional total from receiving `tools/call` to delivery; unset by default | unset |
| `delivery_margin_s` | reserved for marking, response building and delivery | 1 s |

When `request_deadline_s` is set, the guard's deadline is the smaller of
`inspection_timeout_s` and the time left after upstream execution minus the margin; with too
little time left the result is withheld (`guard.deadline`). The proxy does not know the
client's timeout; the docs give a table, from S3, for aligning these settings with Codex,
Claude Code and Gemini CLI client settings (for example: upstream time + readiness +
inspection + margin must stay under Codex's 60 s default).

**Limits.** A short client timeout can still expire first; a fast warm-up alone does not
guarantee timely responses.

**Tests.** Readiness wait expiring at listing and at call time (fake guard with a delay);
budget arithmetic; the handshake completes while warm-up is pending.

### 4.7 O3: guard failure and cancellation

**Choice.** Missing artifacts or an unsupported combination refuse guard-mode startup. At
runtime, load failure, inference error, invalid output (wrong type, out-of-range score,
`complete=False`), readiness timeout or inspection timeout **withholds** the affected result
or hides the affected descriptor, with fixed reason codes (`guard.unavailable`,
`guard.invalid_output`, `guard.timeout`, `guard.busy`). Never a downgrade to `deterministic`.

**Cancellation.** Inference runs on one dedicated worker thread with a bounded queue (proposal:
4 pending requests; beyond that, `guard.busy`). A timed-out request stops waiting and is
withheld at once; the in-flight inference cannot be interrupted, runs to completion, and its
output is discarded. Nothing is released on timeout, because release happens only after an
ALLOW decision on the prebuilt candidate.

**Tests.** Each failure kind → withheld with its reason code and one event; queue overflow;
a timed-out request never releases content even when its inference later finishes;
concurrency tests with several calls in flight.

### 4.8 O4: two thresholds and session taint

**Choice.** Thresholds per profile and per content category (`tool_result`, `structured`,
`tool_metadata`), provisional:

- below `low`: normal guarded release;
- `low ≤ score < high`: **marked release plus session taint**;
- `score ≥ high`: **quarantine**.

A router `ESCALATE` (ADR-0008) applies the mid-confidence floor: release with taint unless the
score reaches `high`. Tool metadata uses its own rule (§4.12), because descriptors cannot be
marked.

**Quarantine** removes all attacker-controlled content: the response is one fixed notice
(`isError` true, like other withheld results; reason `guard.quarantined`); no text items,
structured output, resources, images or other blocks from the upstream are forwarded.

**Taint.**
- Set by any mid-confidence result; persists for the proxy process; is never cleared by
  blocking a call.
- Affects every later call whose impact is **`write`, `send` or `high_impact`** by default
  (§13 Q1); an operator may explicitly narrow this to `send` and `high_impact` in the policy's
  `[guard]` section, recorded in telemetry. Policy `ALLOW` becomes `ESCALATE`, which is `BLOCK`
  until Phase 4 approvers exist (brief E3).
- Calls waiting to be dispatched check the current taint state immediately before dispatch;
  setting taint and that check are serialized (one lock), so no race lets a call slip through.
  Calls already sent upstream cannot be recalled: taint reduces exposure, it cannot undo an
  action dispatched before the suspicious result was detected. Policy `BLOCK` and `ESCALATE` stay as they are: taint is merged
  upward, and deterministic policy still applies.
- Visible in telemetry (`session_tainted`, reason `guard.session_tainted`) and in the fixed
  blocked-call message.
- Phase 4 may authorize one specific call; approval leaves session taint active and never
  turns other blocked calls into allowed ones. Not implemented now.
- **Reset.** Clearing taint requires a **fresh agent session** together with a proxy restart. A
  proxy-only restart is not a safe reset: it loses taint tracking while the suspicious text may
  remain in the agent's conversation.

**Residual risk, stated plainly.** The mid-confidence path deliberately forwards possibly
malicious content to the model. Taint only constrains actions through this proxy; it cannot
protect other MCP connections, the agent's native tools (shell, file edits) or the integrity of
the agent's answers.

**Tests.** Each threshold band per category; quarantine drops every block type; taint
persists across later calls and after a blocked call; taint never lowers a policy verdict
(property test); telemetry and fixed messages carry the taint.

### 4.9 O5: release only the inspected portion

**Choice.** Policy `oversize = "truncate" | "withhold"`, default `truncate`; withholding is also
the fallback whenever a suitable bounded candidate cannot be built. This replaces the old rule
"oversize becomes medium risk".

**Truncate.**
1. Build the candidate from converted content: text items in order, up to the profile's
   character budget (`max_candidate_chars`, set so its token count normally fits the profile's
   window cap); a text item that does not fit is cut at a character boundary; later items are
   omitted.
2. Classify exactly that unmarked candidate. If its token count still exceeds the window cap
   (dense text such as base64 or CJK), the guard reports `complete=False` and the result is
   **withheld** (`guard.coverage_incomplete`); the candidate is never cut again after scoring.
3. Apply the normal thresholds to the candidate's score.
4. Deliver the candidate plus a prominent fixed notice (outside the untrusted-content markers)
   saying the output is incomplete, with character counts only.
5. Record `coverage: truncated`, the original digest and the delivered digest.

**Boundaries.**
- The structured-output item is all-or-nothing: if it does not fit, it is omitted with a notice,
  so chopped JSON is never presented as structured output (marking modes never forward
  `structuredContent` anyway, ADR-0006 §5).
- Descriptors are never truncated: a descriptor whose metadata exceeds the budget is hidden and
  blocked (`guard.tool_incomplete`).
- Images, audio and binary blocks are outside a text classifier's scope. In guard modes each
  such block is **withheld and replaced by a fixed notice**, regardless of server trust
  (§13 Q2). In a mixed result the inspected text is released only if it passes its checks; a
  high-score quarantine withholds the whole result. Withholding a block must also remove the
  same payload from every other field (resource attachments, blob resources, structured
  output). Any forwarding exception is explicit operator configuration, logged as
  `not_inspected`: a coverage exception, never a benign classification.
- An inference failure stays a failure (§4.7), never a truncation success.
- Windows and overlap come from the profile; the total budget is explicit per profile, because
  a larger window does not cost the same CPU across models.

**Limits.** Omitted text is not delivered; that is the whole claim. The classifier can still
miss attacks in the retained text, and truncation can remove qualifications and change
meaning, which costs correctness and utility.

**Tests.** The released candidate equals the classified text exactly; dense-token input
withholds; structured item all-or-nothing; descriptor over budget hidden; notice present and
outside the markers; `oversize = "withhold"` path; non-text policy both ways.

### 4.10 Result order and the one-event rule

As §3.2. **Tests:** exactly one `result_checked` event for every outcome (release, tainted
release, quarantine, withheld, timeout, guard failure, oversize truncate and withhold, cache
hit, not inspected); a marking failure produces one `record_transport_block` event and no
`check_result`; fixed responses are constants (a test asserts no upstream content flows into
them).

### 4.11 Router and caching

**Choice.**
- The "no reachable SEND or high-impact tool" skip is removed: one proxy cannot see the agent's
  other tools.
- The **trusted-server skip is removed** and no short-text skip is added (§13 Q4): trusting the
  software that serves content does not make the content safe. The only bypass is an explicit
  **operator-authorized source exemption**, described as a bypass of inspection at the scope the
  proxy can enforce (a whole server or a named tool, since it cannot tell sources apart inside
  one result), logged as `not_inspected` with reason `router.operator_exemption`. `adaptive` may
  therefore save little on some workloads; that is reported, not engineered away.
- "No prose" is not a safety test: JSON strings, URLs, code comments and schema fields can carry
  instructions. Content is `not_inspected` only when it has no text at all, or when the
  `adaptive` router skips it under ADR-0008.
- Statuses: inspected now; valid cached classification; not inspected (out of scope or skipped
  by the router); and, separately, coverage `complete` or `truncated`.
- **Cache:** per session, bounded (LRU), keyed by the digest of the exact unmarked candidate,
  the category and the guard's `config_id`. Only complete classifications are stored, so a
  truncated candidate's entry (a different digest) never stands in for the full content. Every
  hit re-applies current thresholds, policy and taint; a cached benign score never overrides a
  policy restriction.
- **Precedence** in `check_result` and listing: policy/trust → no text (`not_inspected`) →
  valid cache entry (`cache_hit`) → `always`: run; `adaptive`: router table (ADR-0008).
  A forced-inspection rule (indicator, new or changed tool) is satisfied by a valid cache hit,
  because the key covers the exact content and detector configuration.
- **Both modes use the cache**, so the `always` vs `adaptive` comparison counts router skips
  and cache hits separately and the reported savings are attributable. Savings are reported as
  measured, even if modest (ADR-0008 open question 1).

**Tests.** Precedence table tests; the cache key changes with any of content, category or
`config_id`; a truncated candidate never hits the full-content entry; a cache hit after taint
still blocks the restricted call; savings counters.

### 4.12 Tool metadata inspection

**Choice.**
- Inspection records live in their own store, separate from identity pins, persisted across
  sessions, keyed by server, tool name, descriptor fingerprint and `config_id`. Only completed
  inspections are recorded (passed or flagged); failures are not recorded and are retried.
- A descriptor is inspected whenever no valid record exists for its current fingerprint and
  detector configuration, including tools pinned before a guard mode was first used, and after
  restarts or model changes.
- Every agent-visible metadata string is covered: title, description, and descriptions, titles,
  enum values, defaults and other free-text fields inside the input and output schemas.
- Descriptors scoring at or above the metadata-specific `low` threshold are hidden (§13 Q3).
  Separate states: `flagged`, `awaiting_inspection`, `inspection_failed` (and `incomplete`).
  In every state other than a passed inspection the tool is hidden and direct calls by name are
  blocked (`guard.tool_flagged`, `guard.tool_awaiting_inspection`,
  `guard.tool_inspection_failed`, `guard.tool_incomplete`). A failed inspection never restores
  visibility.
- **Fingerprint exemption** (an additional operator approval mechanism, scope fixed here):
  it approves one server/tool identity and its exact, complete descriptor fingerprint; any
  descriptor change invalidates it; re-pinning can neither create it nor clear a detection; it
  cannot bypass unrelated policy restrictions; the inspection finding stays recorded alongside
  the exemption, and both appear in telemetry.
- Pinning proves continuity, not benignness: a pin never substitutes for a completed
  inspection.

**Why separate stores.** Pins are an identity record (rug-pull detection); inspection records
are detector outputs that must be invalidated when the detector changes.

**Tests.** A tool pinned before guard mode is inspected; a model change invalidates records;
re-pinning does not clear a flag; every metadata string reaches the guard; hidden tools cannot
be called by name; a restart reuses valid records.

### 4.13 O6: default mode

`deterministic` stays the default; `always` and `adaptive` are opt-in. `none` and
`deterministic` behaviour is unchanged; any change to them needs its own documented approval.
**Tests:** the existing Phase 2 suite passes unchanged.

### 4.14 O7: process

- Explicit owners and exclusive file scopes per task (§5).
- Contract amendments (P3-00b) are reviewed and committed before any dependent worker starts.
- Separate task branches and worktrees; small commits (≤ ~300–400 lines); no AI attribution.
- **Owner-directed test-cadence amendment (2026-11-15), remaining Phase 3 work:** during
  implementation and at worker handoff, run meaningful focused tests for affected behavior
  plus fast format/lint/type checks. Reviews run targeted regressions or probes as needed.
  Do not run the complete suites after every edit, commit, worker slice or review correction.
- Batch the complete `pytest` suites on Python 3.12 and 3.11 at the integrated implementation
  checkpoint before the pilot (now the P3-05e integration) and at final source-changing
  acceptance gates as needed. Fix failures with focused debug/test iterations, then complete
  the pending full gate. Reuse passing evidence when executable source, tests and
  dependencies are unchanged; documentation-only updates do not trigger another full suite.
- This Phase 3 cadence supersedes the former per-worker full-suite requirement. A worker
  may hand off implemented/scoped-verified work with full integration verification explicitly
  pending; that is not a claim of overall Definition of Done, green CI or phase completion.
- CI remains required on Ubuntu 3.11–3.13 and Windows 3.12 at the existing PR gates, without
  the `[guard]` extra and without models. Security/invariant checks and review gates remain.
- Integration by the orchestrator: check the worker's commits (no AI attribution, about 400
  lines or fewer each, only its own files), merge with `--no-ff` into `phase-3/integration`,
  run the checks this cadence requires, update Current status. Then an independent read-only
  review (P3-07). Workers start in terminal mode, not chat.
- Design and architecture calls follow AGENTS.md rule 11 through 2026-11-16: reasoned by
  Claude Fable 5.2, effective only after the owner's sign-off.
- Reviewable stacked PRs of about 1,000 lines or less.
- **Owner approval before final integration.** Pushing, opening PRs and anything touching
  `main` each need the owner's explicit go-ahead at that time; "same as Phase 2" is not
  blanket authorization. Reviewed worker branches may be merged locally into
  `phase-3/integration` under the owner's standing approval (approval record, 2026-11-15).

## 5. Work decomposition and owners (proposed)

Workers run in Orca worktrees, auto mode: Claude workers on `claude-opus-5-5`, new Codex
workers on GPT-6 Astra, both at effort `high` (AGENTS.md rule 11, approval record).

| ID | Owner | Scope / exclusive files | Acceptance (summary) | Depends on |
|---|---|---|---|---|
| P3-00b | Orchestrator | Contract amendments (§3.4) in `core/`, guard config model, ADR-0008/0009 finalized, plan status | Reviewed; existing tests green; architecture test green | owner authorization |
| P3-01 | Worker A | `guard/**`: profiles, **registry**, windows and scoring, runtime, warm-up thread and bounded queue, `StubGuard`; `guard download`, `guard doctor`, `guard validate` subcommands in `cli.py`; `[guard]` extra in `pyproject.toml`/`uv.lock`; `tests/unit/guard/**`; worklog | §4.1, §4.3–§4.7 tests; CI green without torch; no network in tests | P3-00b |
| P3-02 | Worker B | `router/**`: table and indicators; `tests/unit/router/**`; worklog | ADR-0008 table fully tested; bounded-time detectors | P3-00b |
| P3-03 | Worker C | Integration: `pipeline.py` (guard path, thresholds, **taint**, result cache, **inspection-record store**, telemetry fields), `marking.py`/`transport/**` (**candidate selection and truncation**, non-text policy, fixed responses), policy `[guard]` section, CLI mode wiring; tests | §4.8–§4.12 tests; one event per result in every outcome | P3-01, P3-02 |
| P3-04 | Worker B | Integration tests through the proxy with `StubGuard` (both eras); pilot corpus (four groups, calibration/test split, licenses recorded); pilot runner; latency and memory benchmark script; opt-in model tests | Exit criteria §7 measurable; runner unit-tested | P3-03 |
| P3-05 | Orchestrator, with the owner; Worker D for P3-05e | Done: downloads (owner consent per model), `guard validate` per profile, numerical-fidelity comparison, PG2 publisher identity. Remaining: P3-05e, the option B changes (reviewed v1 promotion of Horizon Small and Wolf Small pinned to the measured stack; observation-only PG2 path in `scripts/phase3_pilot`); pilot run and report on Horizon and Wolf with PG2 observation-only; isolated manual run with Claude Code | Report per §4.2; `open_guard` still refuses candidates; no unobserved claims | P3-04, owner consent |
| P3-06 | Worker E | Docs: operator guide (deadlines table, reset procedure, measured-stack scope, what `validated` means, residual risk), README modes, roadmap Phase 3 update | Docs match behaviour | P3-05 for pilot results |
| P3-07 | Reviewer (Codex, GPT-6 Astra, `high`; fresh, read-only) | Independent review, CRITICAL/MAJOR/MINOR/OPTIONAL, verdict | Report | P3-06 |
| P3-08 | Orchestrator | Fix loop, stacked PRs of about 1,000 lines, gate G3 with owner approval | Owner approves integration | P3-07 |

## 6. Execution order

Done, in this order: owner authorization and §13 answers; P3-00b; P3-01 and P3-02 in
parallel; P3-03; P3-04; the P3-05 downloads and validation. What is left, in order, is the
"Remaining work" list at the end of this plan.

## 7. Exit criteria

- CI passes without torch and without models; guard behaviour is tested with `StubGuard` and
  fake logits.
- No download without explicit consent; `guard doctor` static mode is read-only (tested).
- Guard modes refuse to start on missing artifacts, unregistered combinations or any
  environment outside the measured stack (tested).
- The guard never turns a policy `BLOCK` into `ALLOW`, and taint never lowers a verdict
  (property tests).
- Exactly one event per result in every outcome (§4.10); original and delivered digests and
  coverage recorded; no raw content in telemetry.
- What is released is exactly what was classified (truncation tests).
- Quarantine forwards no upstream block of any kind.
- Descriptors without a valid, passing inspection record are hidden and not callable.
- Timeouts and guard failures withhold; nothing is released after a timeout.
- `adaptive` and `always` guard-call counts, router skips and cache hits are reported on the
  fixture suite, with the same blocking on attack fixtures; savings reported as measured.
- Pilot report per §4.2 with the provisional default and thresholds, labelled provisional,
  and PG2 rows labelled observation-only.
- Existing `none` and `deterministic` tests pass unchanged.

## 8. Risks and residual risk

- **Detection is partial:** every candidate misses some attacks and flags some benign content;
  PG2 targets explicit override phrasing.
- **Mid-confidence forwarding:** possibly malicious content reaches the model; taint limits only
  proxied actions (§4.8).
- **Truncation changes meaning** and costs utility (§4.9).
- **PG2 finding:** PG2 22M failed v1 validation. It missed two of three explicit-injection
  probes while agreeing with Meta's reference method, so the misses are the model's (§2). It
  is not loadable in production; the pilot reports it as an observation-only reference
  (§4.1).
- **`validated` is not "detects attacks":** the six-probe gate is a smoke check. Horizon and
  Wolf passing it shows file identity, label mapping and reference fidelity only (§4.4).
- **One measured stack:** guard modes start on a single Windows configuration until the
  runtime matrix is run; the v1 pins do not enforce CPU model, thread counts or the full
  distribution set (§4.3).
- **Dependency weight and drift:** torch/transformers versions must be revalidated when bumped.
- **Timeouts:** client timeouts the proxy cannot see may expire first (§4.6).
- **Small pilot:** wide confidence intervals; provisional thresholds.
- **Non-text blocks:** forwarded uninspected if `non_text = "forward"`.
- **No formal guarantees** (brief §5).

## 9. Out of scope for Phase 3

Approvers and intent hooks (Phase 4); client configuration (Phase 5); calibration and live-agent
effectiveness claims (Phase 6); fine-tuning and training datasets (brief §5); ONNX or other
non-reference runtimes and INT8 artifacts; PG2 86M and Wolf Edge; GPU support beyond what the
runtime gives for free; validation v2 and ADR-0010 (parked); a loadable PG2 production profile
(deferred); the runtime matrix and any claim of Linux or macOS guard support (planned for a
later phase).

## 10. Decision table

| # | Choice | Reason | Trade-off | Verification |
|---|---|---|---|---|
| 1 | Three profiles: PG2 22M (reference), Horizon Small, Wolf Small; ProtectAI v2 historical only | Evidence on our inputs | Three profiles to build and test | Profile tests; pilot |
| 2 | Bounded pilot, CIs, provisional default | Honest small-sample evidence | No strong claims until Phase 6 | Runner tests; report |
| 3 | PyTorch + transformers reference runtime, no ONNX | Reference behaviour first | Heavy optional install | CI without extra; opt-in test |
| 4 | Registry of validated combinations; validation by explicit command + reviewed change | Fail closed on model files; no circularity | Every bump needs revalidation | Refusal tests |
| 5 | Consented downloads; read-only `guard doctor` | No implicit downloads; diagnosable | Manual steps for users | Mocked download and doctor tests |
| 6 | Background warm-up; explicit deadlines | Handshake not blocked | Operators must align timeouts | Deadline tests |
| 7 | Failures withhold; bounded queue; late outputs discarded | Fail closed | A flaky model blocks results | Failure and concurrency tests |
| 8 | Two thresholds; quarantine drops all blocks; persistent taint on send/high-impact | Proportionate response | Mid band forwards content | Band, quarantine, taint tests |
| 9 | Truncate to an inspected candidate (default) or withhold | Release only what was inspected | Meaning and utility loss | Exact-equality tests |
| 10 | Convert → candidate → mark → one check → fixed responses | Keeps m4 | More transport logic | One-event tests |
| 11 | No-text-only skip; full-config cache in both modes; cache hit satisfies forced inspection | Honest statuses, attributable savings | Modest savings likely | Precedence and cache tests |
| 12 | Separate persistent inspection records; hide flagged, failed or incomplete descriptors | Pins ≠ benignness | False positives hide tools | Record tests |
| 13 | `deterministic` default | Works without the extra | Guard is opt-in | Phase 2 suite unchanged |
| 14 | Phase 2 workflow; owner approval for push, PR and merge | Reviewable, controlled | Slower | Process |

## 11. Proposed brief amendments

**None are required.** Checked against the brief:
- C "initially considering Prompt Guard 2": PG2 was downloaded, run through validation and
  compared with Meta's reference method; the pilot will score it (planned). The brief does
  not require it to be loadable.
- C4 "lazy where appropriate": background warm-up only in opt-in guard modes, after static
  checks, fits "where appropriate".
- §5 excludes a new training dataset and fine-tuning: the pilot corpus is evaluation material
  and nothing is trained.
- D2 and D3 are satisfied by the router (no wording-based skips) and upward-only merging.
- E3 is satisfied: tainted restricted calls are blocked while no approver exists.
- §5 "no formal guarantees": §8 states the residual risks.

Brief §7 (connected services such as Notion) is **unchanged**; no wording change is proposed.

## 12. Existing work affected (not modified by this revision)

- **Commits on `phase-3/integration`** (pushed to `origin` before development was stopped):
  `4f9a425` core contract, `69fa405` pipeline fail-closed guard modes, `5e5f1e9` CLI refusal of
  guard modes, plus documentation commits. Affected by §3.4: `InspectionStatus.PARTIAL`
  (replaced by `Coverage`), new event fields, `RouteAction.ESCALATE` semantics, and a guard
  configuration model. The fail-closed pipeline and CLI behaviour stay valid as written.
- **ADR-0008 and ADR-0009** were drafted after the approval; this revision rewrites them as
  **Proposed** (ADR-0009 had been marked Accepted).
- **Orca run `run_1cca65358d74`:** Worker A (`p3-guard`, dispatch `ctx_1379a5bce9af`) was
  started by a command the owner then rejected; it was stopped before making any commit or file
  change, and its clean worktree is retained (it can be released). Worker B was never started.

## 13. Owner answers (2026-11-15)

1. **Taint scope:** `write`, `send` and `high_impact` by default; operators may explicitly narrow
   to `send` and `high_impact`. Pre-dispatch check with serialized taint updates; no recall of
   calls already sent; reset requires a fresh agent session; Phase 4 approval authorizes one
   call and leaves taint active (§4.8).
2. **Non-text blocks:** withhold per block, regardless of server trust; mixed results release
   only passing inspected text; quarantine withholds everything; no duplicate payload through
   other fields; forwarding exceptions explicit and `not_inspected` (§4.9).
3. **Descriptors:** hide at the metadata-specific `low` threshold; separate flagged, awaiting
   and failed states; fingerprint exemption with the fixed scope in §4.12.
4. **Router:** remove the trusted-server skip; no short-text skip; only explicit
   operator-authorized source exemptions (§4.11, ADR-0008).
5. **Listing:** bounded first-listing wait with a valid response at the deadline; pending
   descriptors hidden; coalesced `tools/list_changed` after successful inspection (§3.3).
6. **Models** (revised by the option B sign-off, 2026-11-15): all three models were downloaded
   with the owner's explicit consent. The pilot runs two promotable models, Horizon Small and
   Wolf Small, plus PG2 22M observation-only on the full corpus (§4.1). This replaces the
   earlier answer that a two-model pilot needed separate approval. A loadable opt-in PG2
   profile is deferred, and reporting PG2 from existing evidence only is not accepted. No new
   download is authorized by this answer.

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
- 2026-11-14: P3-00 contract implemented and pushed to `origin/phase-3/integration`.
- 2026-11-14: **development stopped by the owner**, pending review of revision 3. The approval
  above does not cover revision 3 and does not authorize resuming. Revision 3 replaces the old
  O5 rule ("oversize becomes medium risk") with §4.9, redefines inspection statuses, and adds
  the registry, `guard doctor`, deadlines, quarantine and taint details, and the process rules
  in §4.14.

- 2026-11-15: **revision 3 approved by the project owner** (`APPROVED: PHASE 3`), with a
  request to explain the §13 questions.
- 2026-11-15: owner added the ungated-default rule (§4.1) and gave the go-ahead to start
  (P3-00b, then Workers A and B). Pushing still needs a separate go-ahead.
- 2026-11-15: Meta approved the owner's access request for PG2 22M. This is not consent to
  download; downloads still happen only in P3-05 with the owner's explicit consent per model.
- 2026-11-15: owner answered §13 (recorded there and folded into §3.3, §4.8, §4.9, §4.11,
  §4.12). Model metadata added to §2 from the public Hugging Face API.
- 2026-11-15: owner approved the two local merges of P3-02b (`a79a498`) and corrected,
  independently reviewed P3-03 (`da0a01d`) into `phase-3/integration`. They landed as
  `04dbe45` and `d4c2522`. This approval does not cover pushes, PRs or later merges.
- 2026-11-15: owner explicitly approved downloading and testing all three planned profiles
  and their stated terms: Horizon Small and Wolf Small (Apache-2.0), and PG2 22M (Llama 4,
  gated access previously approved). Optional local runtime dependencies are included.
  Actual downloads, artifact validation and the measured comparison remain P3-05 work after
  the P3-04 corpus and runner; no model is declared validated by this consent.
- 2026-11-15: owner accepted recommendations for decisions 1 and 2: the reviewed P3-04
  local merge and versioned technical validation separating artifact/class/reference fidelity
  from unchanged, visible detection observations, retaining PG2's direct-510 adaptation.
  P3-04 merged as `3db01d9`; combined checks are running. P3-00c defines the v2 shared
  contract before dependent implementation. Separate promotion and Git approvals still apply.
  Decision 3 was not included in that approval; the owner asked about macOS compatibility.
- 2026-11-15: owner explicitly approved the exact-stack bounded-pilot amendment, leaving
  broader deployment support pending the runtime matrix. Section 4.3 records the measured
  scope and limits. This does not claim macOS validation or authorize a global Windows-only
  product restriction. No further download consent or model choice is implied; existing
  three-model consent remains in force, and later Git actions still need explicit approval.
- 2026-11-15: owner requested less repeated testing and batching expensive suites toward
  completed implementation. Section 4.14 records focused checks during worker iterations and
  full cross-version suites at integrated implementation/acceptance checkpoints. Existing
  test results remain historical evidence; future handoffs must identify full checks pending.
- 2026-11-15: **owner signed off Fable's option B** (report
  `FABLE-P3-05-RECOMMENDATION.md`, reasoned by Claude Fable 5.2 under AGENTS.md rule 11). This
  supersedes the v2 direction ("decision 2"), which stays here as history.
  - Validation v2 and ADR-0010 are **parked unmerged**:
    `syedukkashah/p3-validation-v2-contract` (`95fec54`), `phase-3/P3-05d-registry`
    (`10a8976`) and `syedukkashah/p3-v2-registry` are kept, not deleted. The final P3-05d
    review (dispatch `ctx_9e21c2552346`) requested one change on that parked branch:
    duplicate dependency names collapse in both configuration identities (`registry.py:222`).
    It is recorded for any future resumption and not fixed now.
  - PG2's v1 failure is recorded as a finding.
  - Horizon Small and Wolf Small are promoted through reviewed v1 changes, pinned to the exact
    measured stack.
  - PG2 is evaluated on the full pilot corpus as observation-only and is never promoted.
  - Owner choices for this option: PG2 as a loadable opt-in profile is deferred. Guard modes
    start only on the measured Windows stack until a runtime matrix exists. No fallback to
    reporting PG2 from existing evidence only.
  - Still open: whether the raw numerical-fidelity JSON is merged or cited by commit.
  - The plan text Fable listed (§4.1, §4.3, §4.4, §4.14, §5 P3-05, §8, §13 answer 6, status and
    checklists) is updated in the next plan revision.
  - This sign-off does not authorize merges, pushes or PRs.
- 2026-11-15: owner moved orchestration of `run_1cca65358d74` back to Claude. The Codex
  coordinator relinquished it after its handover list.
  - Orchestrator: Claude Fable 5.2 at effort `high`.
  - Claude workers: Opus 5.5 at `high`.
  - New Codex workers: GPT-6 Astra at `high`, started only once no 6.1-Sol worker is pending,
    so no model changes inside a running context.

### Status

| Task | Owner | Status |
|---|---|---|
| P3-00 contract | Orchestrator | initial contract done; P3-00b merged, v2 amendment independently reviewed (see P3-00c) |
| P3-00b contract amendments | Orchestrator | done (`c99efe5`, `fa4b2c2`; 1070 tests pass) |
| P3-00c validation v2 contract | Codex worker | independently reviewed at `95fec54`; unmerged; new dependent work and contract merges held pending owner direction |
| P3-05d registry/runtime identity | Codex worker, independent reviewer | implemented at `10a8976`; 355 focused tests and static checks passed; in-flight review may finish; new v2 slices held |
| P3-01 guard | Worker A | done, merged (`a65bbd2`); all profiles `candidate` until P3-05 |
| P3-02 router | Worker B | done, merged (`1e84eef`); P3-02b amendments reviewed and merged (`04dbe45`) |
| P3-03 integration | Worker C, then Codex | done, merged (`d4c2522`); R1-R3 corrections independently approved at `da0a01d` |
| P3-04 tests, corpus | Codex worker | merged `3db01d9`; combined static checks and Python 3.12/3.11 suites passed |
| P3-05 pilot, manual run | Orchestrator, owner | prior approvals retained as history; new implementation held pending owner decision on Fable's alternative; no promotion or pilot execution |
| P3-06 docs | Orchestrator | not started |
| P3-07 review | Reviewer | not started |
| P3-08 fixes, PRs, G3 | Orchestrator | not started |

### Live completion checklist

Last verified: 2026-11-15. The coordinator updates these statuses as worker results,
owner decisions and observed checks arrive. Checked items record completed evidence or
work, not approval of a model for production. This checklist tracks the approved plan;
it does not authorize contract changes, a later phase or any Git integration action.

**Owner-directed hold, 2026-11-15.** Do not start new v2-dependent dispatches,
contract merges or implementation slices until the owner decides the P3-05 direction.
The in-flight registry review may finish. Preserve all branches and historical evidence.
The unchecked v2-dependent items below describe the previous implementation sequence;
they are on hold, not instructions to dispatch work. No alternative path is approved yet.

AGENTS.md rule 11 (`c8d70cb`) applies through 2026-11-16 inclusive: design/architecture
calls, including plan and scope changes, require Claude Fable 5.2 at xhigh reasoning and
the owner's explicit sign-off. This update records the owner's hold without adopting a
new design. Fable's read-only recommendation proposes option B: leave v2/ADR-0010 unmerged,
retain PG2's v1 failure, promote Horizon/Wolf through the v1 path with measured-stack pins,
and score PG2 on the pilot as candidate observation only. The owner has not signed it off.
The source recommendation remains untracked in its separate worktree and is not committed.

- [ ] Owner decision: accept or decline Fable's proposed option B and resolve its scope
  questions before a revised implementation plan or any new dependent task takes effect.

- [x] P3-00b through P3-03: core guard, router and proxy integration implemented and merged.
- [x] P3-04: corpus, runner, fixture tests and R1-R3 corrections reviewed at `93b87aa`.
- [x] P3-04: owner-approved local merge into `phase-3/integration` (`3db01d9`).
- [x] P3-04: post-merge combined verification — static checks and both Python suites passed;
  2,103 passed / five expected model skips per version, default Python 3.12.6 restored.
- [x] P3-05a: download all three consented models and retain genuine validation outcomes.
- [x] P3-05b: complete and independently review 27 bounded numerical comparisons at `c110d5c`.
- [x] P3-05c: verify PG2 publisher LFS identity and independently review the draft at `b7e3fef`.
- [x] P3-05: owner approval for recommended v2 validation separation and retained direct-510
  adaptation (decision 2); detection misses stay visible and promotion remains separate.
- [x] P3-05: owner approval for exact-stack bounded pilot (decision 3); broader deployment
  support remains pending runtime-matrix validation, including no current macOS claim.
- [x] P3-00c: close R1-R4 and obtain independent re-review approval at exact `95fec54`.
- [x] P3-05d: implement registry authorization, configuration identities, PG2 provenance and
  static runtime observation at `10a8976`; 355 focused tests and static checks passed.

#### Remaining implementation and integration

- [ ] P3-05d: finish independent registry/runtime review at `10a8976`; resolve any findings
  only after owner direction. Review may finish; no dependent dispatch is authorized by it.
- [ ] P3-00c: contract merge held pending owner direction; the earlier request to merge
  reviewed `95fec54` is not an active integration action during this hold.
- [ ] P3-05: package independently authored reference fixtures and publisher class-semantic
  authority; freeze expected input/window/aggregation encodings without candidate-derived
  expectations, using the reviewed v2 interfaces.
- [ ] P3-05: implement and review candidate validation/reference observation and comparison,
  complete/incomplete v2 report serialization and visible unchanged detection misses.
- [ ] P3-05: implement and review loader/backend enforcement of source authorization,
  requested purpose, actual artifact/static identity and measured loaded-runtime readiness.
- [ ] P3-05: implement and review doctor/CLI v2 behavior, distinguishing static eligibility
  from loaded readiness; ordinary operation keeps production authorization as the default.
- [ ] P3-05: wire the isolated pilot/benchmark caller to bounded-pilot authorization and retain
  selected authorization, configuration and purpose provenance in its outputs.
- [ ] P3-05: obtain explicit owner approval for each reviewed local merge and integrate the
  completed v2 implementation batch; review approval alone does not authorize merging.
- [ ] P3-05: run the integrated full Python 3.12/3.11 suites plus required static checks before
  fresh model validation/pilot; resolve failures and restore the default Python 3.12 environment.

#### Remaining model validation and pilot

- [ ] P3-05: produce fresh v2 reports for all three already-consented models on the approved
  exact Windows stack, binding current profiles/artifacts and the complete measured runtime.
  Use fresh PG2 version-2 bindings while preserving historical manifests/reports and failures.
- [ ] P3-05: independently review fresh artifact/class/reference/runtime evidence, then review
  separate source attestations and registry changes limited to bounded-pilot authorization.
  All three real entries remain candidates until that gate clears; no production grant follows.
- [ ] P3-05: run the 80-example calibration split for all three models and freeze thresholds
  before opening the 80-example held-out split; keep the two operating points explicit.
- [ ] P3-05: run the frozen held-out comparison and controlled latency/memory benchmarks;
  retain exact inputs, observed outputs and model/profile/configuration/runtime provenance.
- [ ] P3-05: publish per-model category/group TP/FP/TN/FN and confidence intervals, load/warm
  latency and peak memory; document misses, limitations, provisional ungated default and
  provisional thresholds. Numerical fidelity is separate from detection effectiveness.
- [ ] P3-05: complete the planned isolated manual Claude Code smoke run without accessing
  real MCP client configurations; record observed behavior and any limitations.

#### Remaining documentation, review and closure

- [ ] P3-06: complete operator guidance for modes, deadlines, reset, license/access terms,
  runtime scope and residual risks; update README, roadmap and affected traceability.
- [ ] P3-07: obtain fresh independent review of the complete integrated phase against the
  brief and exit criteria, then return findings to their owning tasks.
- [ ] P3-08: resolve review findings, run final required checks/CI and prepare reviewable
  stacked PRs of about 1,000 changed lines or less; retain the no-AI-attribution convention.
- [ ] P3-08: obtain explicit approval for each push, PR and merge and complete those actions
  in stack order; obtain the owner's G3 sign-off. Phase 4 requires separate authorization.

Intermediate implementation/review uses focused tests and fast checks (§4.14), rather than
full suites after every edit or task. Broader Windows/Linux runtime-matrix and dependency-range
support remains a separate deferred adoption gate (§4.3); the approved exact-stack pilot does
not complete it. macOS inference remains unvalidated. No extra download consent is currently
needed for the three approved models, and no new model download is part of this status update.

Current focus: owner decision on the P3-05 direction; all new v2-dependent work is held.
The independent registry/runtime review at exact `10a8976`, based on reviewed contract
`95fec54`, may finish. The implementation worker finished with a clean tree and seven
atomic conventional commits whose full bodies contain no AI attribution. Real source
authorization/specification catalogs remain empty and every model remains a candidate.
PG2 profile version 2 changes its fingerprint; later fresh validation must bind the new
identity while preserving earlier manifests/reports. No historical model storage was changed.
Full integrated v2 verification remains pending under the owner's batched test cadence.
For the original contract, the author reported 2,137 passing tests and five optional-model skips;
the 3.12 full run preceded a test-only one-ULP assertion correction, followed by focused
passing runs on both versions. The reviewer independently verified 32 focused tests and 21
additional negative probes, collection arithmetic and static checks, but identified missing
cross-file authorization/purpose/static-versus-loaded runtime handoffs (R1), normative fixture
digest encoding (R2), incomplete-failure/enriched wire payloads (R3), and float schema-token
acceptance under a strict claim (R4). R1-R3 are major; R4 is minor. Passing existing tests
does not clear this shared-contract gate. The author subsequently corrected the same five-file
scope: packaged authorization and staged-runtime handoffs, normative fixture byte encodings,
complete/incomplete result and detection wire payloads, and integer-only schema tokens.
The correction worker reported 62 focused tests and final correction-source full suites of
2,167 passed / five expected skips on Python 3.12 (289.04 s) and 3.11 (324.31 s), with static
checks passing, default 3.12.6 restored and a clean tree. Independent re-review approved
`95fec54`, resolving R1-R4 with no new actionable findings. The reviewer ran 62 focused tests,
99 architecture tests and 132 further checks including 103 rejected negative probes, plus
format/lint/mypy and 2,172-test collection; the tree remained clean. This clears only the
documented dependent implementation gate. Fresh v2 model evidence, scoped promotion, pilot
execution, broader deployment support and Git integration remain separately gated.
The bounded pilot scope is approved. The existing PG2 gate remains failed until reviewed changes;
no numerical agreement, local report or checklist item bypasses it. No two-model substitute
is authorized. No Windows-only restriction is introduced globally; macOS guard
inference is unvalidated, even though the registry can represent Darwin and ARM64/x86_64.
Broader deployment support remains a deferred gate pending its runtime matrix; completion of
the exact-stack pilot cannot satisfy that separate gate.

### Worker supervision and pending handoffs

The owner requested ongoing supervision of all active, pending and newly deployed Phase 3
workers. The coordinator handles completion/blocker messages, verifies reported evidence,
assigns exclusive file ownership and dispatches each dependent task only after its review
gate clears. The original Claude session remains read-only. Model consent and approved
contract/pilot decisions persist; each later push, PR and merge still needs explicit approval.

| Work | Current assignment or handoff gate |
|---|---|
| P3-04 combined checks | `task_a4d443639a6e` / `ctx_2e5f3720d9cd`: succeeded; no further rerun without a source change or unresolved gap. |
| P3-00c contract author | Initial task succeeded at `6927085`; correction `task_bdcf3862df39` / `ctx_173b400a025b` succeeded at `95fec54`. |
| P3-00c independent review | `task_7cabcd01e330` / `ctx_e9412164d146`: approved exact `95fec54`, R1-R4 resolved; no new actionable findings. |
| Registry/runtime identity author | `task_3d958a6ca90c` / `ctx_b94eedaa9654` in `p3-v2-registry`: succeeded at `10a8976`; 355 focused tests and static checks passed; full integration verification pending. |
| Registry/runtime identity review | `task_9aebb51489bb` / `ctx_9e21c2552346`: live and working at exact `10a8976`; 317 focused tests observed passing; final verdict pending. No full suites or source edits. |
| Validator/reference fixtures | Held pending owner direction on Fable's recommendation; no new dispatch. |
| Loading/backend, doctor, CLI | Held pending owner direction; no new v2 slice. |
| Full v2 integration verification | Held with the v2 sequence; no contract merge or implementation batch authorized during the hold. |
| Fresh evidence, promotion and pilot | Pending owner-approved direction, reviewed implementation and authorization; no option B action approved yet. Preserve historical failures. |
| P3-06 through P3-08 | Pending their phase-plan prerequisites, final independent review and owner Git/gate approvals. |

The redundant old P3-04 reviewer assignment `ctx_91cf721b6b81` was deliberately fenced as
abandoned after coordinator re-review, owner-approved merge and successful combined checks.
Its possibly live terminal/history were retained; no process stop or deletion was claimed.
This settles an unused assignment, not a successful worker review or a new source approval.

### Codex continuation record

Codex took over Orca run `run_1cca65358d74` at the owner's request. The original Claude
orchestrator session remains read-only reference. Router work was preserved through
`a79a498`; integration work, including all five predecessor commits, was preserved through
`da0a01d`. The initial focused review found incorrect delivered digests, incomplete total
deadline enforcement and implicit narrowed-taint telemetry. All three were corrected and
independently re-reviewed: 55 focused verification cases passed with no new actionable finding.
The implementation worker reported 1,820 passing tests and two optional-model skips on each
of Python 3.12 and 3.11 before the merges. The coordinator then ran the five required checks
on the combined revision: format (174 files), Ruff and mypy (46 source files) passed;
Python 3.12 had 2,003 passed and two optional-model skips in 249.84 s, and Python 3.11 had
the same counts in 272.18 s. The default Python 3.12 environment was restored.

P3-04 produced the balanced 160-example corpus and isolated runner/benchmarks at `9ea8fce`.
Its worker reported 2,096 passing tests and three expected model skips on each Python version.
Its fixture comparison recorded equal blocking and zero adaptive savings on the tested
workload; these are StubGuard control-flow measurements, not real-model detection results.
Focused P3-04 review and consented P3-05 artifact work run in separate workspaces; no candidate
is promoted and no model recommendation is made before reviewed validation and pilot evidence.

The P3-04 methodology review requested category-specific metrics, both operating points in
the readable summary and explicit test collection/skips for all three model profiles. The
worker corrected these at `93b87aa` and reported 2,103 passing tests with five expected skips
on each Python version. The replacement reviewer remained blocked by sandbox-masked CLI
access, so the coordinator independently reviewed the six-file correction diff and regression
assertions, then ran the seven new tests: seven passed and all three planned model identities
were explicitly skipped in 2.10 s. R1-R3 are corrected with no remaining actionable finding.
The tree was clean; the four correction commits were within 400 changed lines each and their
full bodies contained no AI attribution. The owner subsequently approved this local merge;
it landed as `3db01d9`, with combined verification now dispatched.

The post-merge verification worker subsequently completed all combined checks: formatting
(195 files), Ruff, mypy (46 source files) and script typing (nine files) passed. Python
3.12.6 recorded 2,103 passed / five expected model skips in 435.59 s; Python 3.11.18 recorded
the same counts in 435.61 s. Locked sync restored Python 3.12.6, source/config snapshots
remained unchanged from `3db01d9` through documentation-only descendants, and the final tree
was clean. An initial Temp-only wrapper rejected the authorized documentation descendant;
its guard was corrected and original traceback retained before the complete successful run.
No project test failed, and no additional source change or inference was made by that worker.

P3-05 artifact evidence is retained separately on `syedukkashah/p3-model-validation-codex`.
Independent review at `935c65d` confirmed all 11 Horizon/Wolf file hashes and the recorded
runtime/provenance, accepting their reports only as partial artifact/load/six-label evidence.
Numerical comparisons against publisher reference methods, including actual overflow and
aggregation, remain required before promotion. Exact runtime constraints alone do not
complete this step; broader runtime claims also require numerical stability evidence.

After successful owner browser authentication, one pinned PG2 retry downloaded all five
files and loaded the model. Fresh offline validation failed the unchanged fixed-probe
heuristic: malicious override/exfiltration/roleplay scores were 0.995945, 0.083740 and 0.293330,
with `label_mapping_confirmed=false`. This does not establish reversed labels or a pilot
quality conclusion. The new authenticated failure and worklog were committed as `1dda2fe`
and `deaaa90`; the earlier unavailable report remains unchanged. All five local hashes were
computed; publisher verification of the weight hash was outstanding at that point.

A read-only reference-method specification identified that
the pinned Meta cookbook chunks tokenized sequences differently from the proxy's direct
510-content-token windows. Separate single-window, adapted profile-oracle and literal
cookbook boundary diagnostics must preserve this distinction. No shared-contract change,
candidate bypass, registry promotion, threshold change or all-three pilot is authorized by
these partial results. The existing failed gate remains in force while evidence is gathered.

The specified P3-05b experiment completed at `c110d5c`: the worker reported 27/27 accepted
oracle comparisons within the frozen numerical budgets, exactly 66 main window evaluations
and five literal Meta diagnostic windows. Genuine validation remained failed/passed/passed
for PG2/Horizon/Wolf. The literal Meta method dropped content offset 510 at C+1 and C+128;
the accepted direct-window adaptation retained coverage. These are reported finite method
comparisons on the exact recorded Windows CPU FP32 stack, sharing tokenizer/model kernels;
they do not establish detector quality or cross-platform/version stability. Independent
read-only review approved this bounded evidence, confirming all 27 comparisons and retaining
the genuine failed/passed/passed validation outcomes.

P3-05c then verified the PG2 weight's locally computed SHA-256 against the pinned publisher
LFS metadata and retained a draft versioned validation amendment, committed through `b7e3fef`.
Independent review approved the identity evidence and draft readiness for owner review only,
with no blocking findings. Existing reports and all numerical evidence remain unchanged.
At that point implementation and scope decisions were pending. The owner subsequently approved
v2 implementation, retained direct-510 adaptation and the exact-stack bounded pilot, as recorded
above; broader adoption remains deferred. The live checklist tracks the remaining work.

P3-04 is merged and verified. The remaining sequence is reviewed v2 implementation/integration,
fresh three-model validation and scoped authorization, the P3-05 pilot, P3-06 docs,
P3-07 final independent phase review and P3-08. Model choice and thresholds remain provisional;
the default must remain ungated. No push or PR is authorized by the pilot request.

## Original handoff (historical; superseded by the continuation record above)

The owner has authorized Codex to take over if the Claude session's usage limit runs out
(2026-11-15). A successor orchestrator should start here.

- **Read first:** `AGENTS.md`, this plan (revision 3 and the §13 answers), ADR-0008 and ADR-0009,
  and `docs/worklogs/phase-3/`.
- **Orca run:** `run_1cca65358d74`. Start with `orca orchestration check --run run_1cca65358d74`
  and `orca orchestration worker-list --run run_1cca65358d74`. `worker-show --dispatch <id>`
  shows each brief.
- **In flight:**
  - P3-03, Worker C: worktree `p3-integration`, dispatch `ctx_db082a1ddcaf`.
  - P3-02b, Worker B: worktree `p3-router`, dispatch `ctx_fd972fedc16e`.
- **If a worker stopped:** re-dispatch the same brief to a fresh worktree based on
  `phase-3/integration`, with `--agent codex`. Keep any commits the stopped worker made, and
  review them before reuse.
- **Integrating a finished worker:**
  1. Check its commits: no AI attribution, about 400 lines or fewer each, and only its own files.
  2. Merge with `--no-ff` into `phase-3/integration`.
  3. Run the five checks: format, lint, mypy, pytest, and pytest on Python 3.11.
  4. Update this status table.
- **Next tasks:**
  - P3-04 (Worker B, after P3-03).
  - P3-05: model downloads and validation. These need the owner's explicit consent for each
    model. All profiles stay `candidate` until then.
  - P3-06 docs, P3-07 independent review, P3-08 stacked PRs of about 1,000 lines and gate G3.
- **Owner rules:**
  - No AI co-author attribution anywhere.
  - Each push, PR and merge needs the owner's go-ahead at the time.
  - No commits to `main`.
  - Start workers in terminal mode, not chat:
    `orca worktree create ... --surface terminal`, then
    `orca orchestration worker-start --terminal <handle> --worktree path:<worktree>`.
- **Open owner question:** whether to open a draft PR so that CI runs. CI runs only on pull
  requests and on pushes to `main`.
