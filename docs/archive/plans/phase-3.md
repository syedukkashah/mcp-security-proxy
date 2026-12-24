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

From S2 (checked 2026-11-06), S3, the owner's reviews and the P3-05 evidence.

- **PG2 22M** (`meta-llama/Llama-Prompt-Guard-2-22M`) is **gated manually** under the Llama 4
  Community License (the access form asks for personal data). Meta's reference code takes the
  maximum score over non-overlapping 512-token chunks; Meta's production scanner truncates
  instead and runs a whitespace pre-pass. PG2 targets explicit override attempts;
  data-shaped manipulation is expected to pass.
- **Horizon Small** (`Horizon-Labs/prompt-injection-guard-small`) and **Wolf Small**
  (`patronus-studio/wolf-defender-prompt-injection-small`) both publish ONNX artifacts in
  their own repositories; those are candidates for later validation, not trusted equivalents.
- **Model metadata (public Hugging Face API, 2026-11-15, before any download):**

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
  those files**.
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
current fingerprint, the proxy updates the visible list and sends `tools/list_changed`: at
least one notification, with completions that coincide combined (§13 Q5; P3-07 finding 2, owner
2026-11-16: wording corrected, true coalescing deferred). Automatic refresh depends on client support;
explicit re-listing is the fallback. A failed inspection never restores visibility.

### 3.4 Contract (P3-00 as amended by P3-00b, merged)

- `InspectionStatus` is `inspected | cache_hit | not_inspected`; coverage is a separate
  `Coverage` enum (`complete | truncated`) on result events. "Partial inspection" does not
  exist: what is released is always fully inspected or not inspected.
- `GuardResult.complete` is a guard self-check: `complete=False` means the guard could not
  cover its whole input, which the pipeline treats as a failure, never as a score.
- Optional event fields (ADR-0004 §6 additive rule): `coverage`, `delivered_content`,
  `session_tainted`, `readiness_wait_ms`, `guard_latency_ms`.
- `check_result(..., inspected=<unmarked candidate>, synthesized=n)`; truncation is reported
  through `ResultNote` members (`result.output_truncated`, `result.non_text_withheld`).
- `RouteAction.ESCALATE` means "run the guard and apply the mid-confidence floor" (ADR-0008).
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
2. Classify exactly that unmarked candidate; since P3-09 the strings of one `classify` call are
   joined with a newline and windowed as one document. If its token count still exceeds the window cap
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
- Descriptors are never truncated: a descriptor whose metadata exceeds the budget, or whose
  joined document exceeds the window cap (P3-09), is hidden and blocked (`guard.tool_incomplete`).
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
  enum values, defaults and other free-text fields inside the input and output schemas. Since
  P3-09 they are scored as one document in a fixed order (name, title, description, input
  schema, output schema; object keys sorted).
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
- Contract changes are reviewed and committed before any dependent worker starts.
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

## 5. Work decomposition and owners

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
| P3-07 | Reviewer (Claude Fable 5.2; fresh, read-only; owner, 2026-11-16, replaces the planned Codex review) | One final whole-phase review, CRITICAL/MAJOR/MINOR/OPTIONAL, verdict | Report | P3-06, P3-09i, smoke run |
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
- **Schema key order (P3-09):** the guard reads schema keys in sorted order while the agent reads
  the served order; text arranged across keys can read differently in the two. Forwarding
  canonical schemas is a separate transport design call (P3-07 finding 14).
- **No formal guarantees** (brief §5).

## 9. Out of scope for Phase 3

Approvers and intent hooks (Phase 4); client configuration (Phase 5); calibration and live-agent
effectiveness claims (Phase 6); fine-tuning and training datasets (brief §5); ONNX or other
non-reference runtimes and INT8 artifacts; PG2 86M and Wolf Edge; GPU support beyond what the
runtime gives for free; validation v2 and ADR-0010 (parked); a loadable PG2 production profile
(deferred); the runtime matrix and any claim of Linux or macOS guard support (planned for a
later phase).

## 10. Decision table

Removed in revision 4. It restated §4 row by row and had drifted from it; §4 (one subsection
per decision) with ADR-0008 and ADR-0009 is the decision record.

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

## 12. Existing work affected

Resolved. The pre-revision-3 commits on `phase-3/integration` (`4f9a425` core contract,
`69fa405` fail-closed guard modes in the pipeline, `5e5f1e9` CLI refusal of guard modes) were
amended by P3-00b (§3.4); their fail-closed behaviour stays valid. ADR-0008 and ADR-0009 were
rewritten as Proposed for revision 3.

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
   descriptors hidden; `tools/list_changed` after successful inspection (§3.3).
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
- 2026-11-15: owner gave **standing approval** for the orchestrator to merge reviewed worker
  branches locally into `phase-3/integration` without asking each time. Pushes, PRs and
  anything touching `main` still need the owner's explicit go-ahead each time.
- 2026-11-15: owner chose **evidence option (b)**, which settles the question left open in the
  option B entry. Only the four validation reports, the PG2 identity record and the
  numerical-fidelity README and summary were merged (`614f286`, `docs/research/phase-3/`).
  The raw fidelity cases and the P3-05 worker log stay on the unpushed evidence branch
  (`b7e3fef`).
- 2026-11-15: plan revision 4 (P3-05p, a Claude Fable 5.2 design session) applies the signed-off
  option B to §4.1, §4.3, §4.4, §4.14, §5, §8 and §13 answer 6, and replaces the status table,
  live checklist, supervision table, Codex continuation record and original handoff with the
  two sections below. The removed text stays in Git history (`fac0eb7`). It makes no new
  decision and authorizes no push or PR.
- 2026-11-15: owner **signed off the P3-05t design call** (Claude Fable 5.2), made on the
  calibration split only, before the held-out split was run:
  (1) `wolf-small` becomes the provisional default, subject to the held-out check;
  (2) thresholds stay frozen at low 0.5 and high 0.9 for all three profiles and all three
  categories (frozen file SHA-256 `ca39e1833dc3686462f736faeb19841e959cdc09a00516d8dba48200aa89b37c`);
  (3) held-out check: the choice returns to a design call if Wolf flags at least as many benign
  held-out examples as Horizon, or at least five fewer attacks of 40 at `low`; nothing changes
  automatically; (4) Wolf's calibration gap (two malicious descriptors scored near zero) is
  accepted for Phase 3. The default-profile code change is made once, after the held-out run.
  The owner also asked how to reduce misses and false positives; that is input for later
  design work, not a Phase 3 change.
- 2026-11-16: smoke-run preparation found a blocker: the guard counted each string of one
  check as its own document against `max_windows`, so in guard modes with a real model every
  realistic tool was hidden (`guard.coverage_incomplete`). The owner **signed off the P3-09
  design call** (Claude Fable 5.2, `docs/research/phase-3/P3-09-window-coverage-design.md`),
  all six decisions: (1) one `classify` call is one document, its strings joined with a newline
  in the guard; (2) descriptor object keys walked in sorted order, with the stated residual
  risk; (3) an input-assembly version in `config_id`, so old inspection records are re-inspected;
  (4) `max_windows` unchanged, and a descriptor over the cap is `incomplete`; (5) a dated
  ADR-0009 amendment (points 2, 8, 14, 16), no profile version bump; (6) pilot numbers stand,
  no held-out re-run, plus a calibration-only assembly check with its pre-set rule.
  Implementation is P3-09i. This sign-off authorizes no push or PR.
- 2026-11-16: P3-09i implemented on `syedukkashah/p3-window-impl` (`582e008`, 10 commits);
  the worker's focused checks passed. The orchestrator ran, on the measured stack: the
  calibration-only assembly check (frozen thresholds; Wolf: 0 of 7 benign fixture descriptors
  flagged, malicious wrapped 16/20 vs unwrapped 18/20; Horizon: 0 of 7, 18/20 vs 20/20; rule
  not triggered), the opt-in real-guard transport test (7 passed; one Horizon case skipped
  because Horizon flagged the `guard_pilot` `read` descriptor, a score and not coverage), and a
  scripted dry run through the proxy (all benign and injected tools inspected and listed; the
  injected `fetch_page` result quarantined). Output: `artifacts/phase3/p3-09/` (untracked).
- 2026-11-16: owner changed the review process: **no Codex review**. Phase 3 gets **one final
  whole-phase review by Claude Fable 5.2**, replacing P3-07; the Codex P3-09r review
  (`ctx_55ff01e08ef5`) was stopped before it produced anything. Unmerged worker branches
  (P3-09i) are merged into `phase-3/integration` once that review greenlights. Pushes, PRs and
  `main` still need explicit go-ahead.
- 2026-11-16: **manual smoke run done** by the owner: one Claude Code session in an isolated
  folder with its own `CLAUDE_CONFIG_DIR` and `--strict-mcp-config` (no real client configuration
  read or modified), mode `adaptive`, Wolf Small, the `benign` and `injected_result` fixture
  servers, proxy code from the unmerged P3-09i branch. Observed (client transcript and proxy
  events): the first listing showed every tool `awaiting_inspection` while Wolf loaded; about
  six seconds later all six tools passed inspection and Claude Code re-listed after
  `tools/list_changed`; `delete_file` stayed hidden by policy; `read_file` was released with
  untrusted-output markers (text and structured blocks); the injected `fetch_page` result scored
  0.99999 and was quarantined; `send_email` was blocked (`policy.rule_escalate`,
  `escalation.unavailable`). Limits: fixture servers only, one session, the measured Windows
  stack only, no Horizon, no real third-party server. Cosmetic notes for P3-07: duplicated router
  reason codes in `result_checked`; one re-listing reports `inspected` where `cache_hit` is
  expected.
- 2026-11-16: **P3-07 final review** (Claude Fable 5.2, read-only, on `a090693`):
  **GREENLIGHT WITH FIXES**, 0 CRITICAL, 0 MAJOR, 7 MINOR, 8 OPTIONAL
  (`docs/research/phase-3/P3-07-final-review.md`). Under the owner's rule, `phase-3/integration`
  was fast-forwarded to the reviewed head (`11fa57b`). The assembly-check output was committed
  (`ca5fd3e`). Owner answers: finding 2, correct the docs only (at least one `tools/list_changed`
  notification; true coalescing deferred, no behaviour change); finding 7, mark ADR-0008 and
  ADR-0009 Accepted, dated 2026-11-16. The remaining MINOR findings and the small OPTIONAL ones
  (9, 10, 14, 15) go to P3-08a; OPTIONAL 8, 11 and 12 are recorded for later phases, not fixed
  in Phase 3. Fixes made after the review are not reviewed again (owner, 2026-11-16).
- 2026-11-16: P3-08a (final-review fixes) merged as `5b5f5be`: findings 1-7 and OPTIONAL 9, 14
  and 15 fixed; OPTIONAL 10 skipped (an early incomplete result would need a fabricated score
  that `guard validate` or the pilot could read as benign). Full checks on `5b5f5be`, without the
  guard extra: format, Ruff and mypy pass; pytest 2,265 passed, 13 skipped on Python 3.12.6 and on
  3.11.18. **Phase 3 is ready for the P3-08 pull requests**, which need the owner's go-ahead.
- 2026-11-16: P3-08 pull requests. With the owner's go-ahead, 24 stacked PRs (#25-#48) were
  opened; every tip passed local checks and the final tree matched `phase-3/integration`. CI
  found one Linux-only test failure (an inspection store under a regular file fails on the read
  on Linux and on the write on Windows; both fail closed); the test was fixed (`465c0e1`), no
  product code changed. An end-to-end run of the real proxy against the fixture servers passed
  in all four modes (`adaptive` and `always` quarantined the injected result; no content in the
  event logs). The owner chose a **single PR**: #25-#48 were closed as superseded and **#49**
  (`phase-3/integration` to `main`) passed CI on Ubuntu 3.11/3.12/3.13 and Windows 3.12.
- 2026-11-16: **gate G3 passed.** The owner merged #49 into `main` with a merge commit
  (`7f84629`). **Phase 3 is complete.** Phase 4 starts only after `APPROVED: PHASE 4.`

### Current status

Last updated: 2026-11-16 (Claude orchestrating). **Phase 3 is complete: merged to `main` as
`7f84629` (PR #49, gate G3).** Since revision 4: the pilot and the P3-05t
default, the P3-09 window coverage fix and the smoke run, recorded in the approval record. The
signed-off option B and parked v2 branches remain unchanged.

| Task | Owner | Status |
|---|---|---|
| P3-00, P3-00b contract | Orchestrator | done, merged (`c99efe5`, `fa4b2c2`) |
| P3-01 guard | Worker A | done, merged (`a65bbd2`) |
| P3-02 router | Worker B | done, merged (`1e84eef`); P3-02b amendments merged (`04dbe45`) |
| P3-03 integration | Worker C, then Codex | done, merged (`d4c2522`); corrections approved at `da0a01d` |
| P3-03f listing queue fix | Astra implementer and fresh Astra reviewer | approved at `0adae64`; merged (`d6cb0f0`) under the standing merge approval |
| P3-04 tests, corpus, runner | Codex worker | done, merged (`3db01d9`); corrections reviewed at `93b87aa` |
| P3-05 downloads, validation, fidelity, PG2 identity | Codex workers, owner | done; evidence merged per option (b) (`614f286`) |
| P3-00c validation v2 contract, P3-05d registry identity | Codex workers | **parked unmerged** (option B); not Phase 3 work |
| P3-05e option B changes | Worker D | merged (`2c89e6a`) |
| P3-05 pilot and manual smoke run | Orchestrator, owner | pilot done (held-out: Wolf 27/40 attacks, 1/40 benign; Horizon 31/40, 5/40); P3-05w default switch, evidence and docs merged (`2aea926`); smoke run done 2026-11-16 on the P3-09i code (see the approval record) |
| P3-06 docs | Worker E, then Astra, Worker G | initial docs merged (`1731e9f`); follow-up merged (`d4aa176`); pilot results and listing-note removal merged in P3-05w (`2aea926`); P3-09 and smoke-run status added on `phase-3/final-candidate` |
| P3-09 window coverage | Fable 5.2 (design), Opus worker (P3-09i) | design signed off (`76f85b0`); implementation `582e008` merged into `phase-3/final-candidate` for the final review; real-model checks and dry run passed |
| P3-07 final review | Claude Fable 5.2 | done: GREENLIGHT WITH FIXES (`docs/research/phase-3/P3-07-final-review.md`); integration fast-forwarded (`11fa57b`) |
| P3-08 fixes, PRs, G3 | Orchestrator | done: P3-08a fixes (`5b5f5be`), Linux test fix (`465c0e1`), single PR #49 merged by the owner (`7f84629`); G3 passed |

- **Registry:** Horizon Small and Wolf Small are `validated` on `phase-3/integration` with
  the approved v1 measured-stack pins; PG2 remains `candidate`, observation-only in the pilot.
  Wolf Small is the provisional default (P3-05t sign-off, kept after the held-out check;
  merged in P3-05w, `2aea926`).
- **Last full verification:** on `5b5f5be` (2026-11-16), without the guard extra: format,
  Ruff and mypy passed; 2,265 passed, 13 skipped (opt-in model tests) on Python 3.12.6 and 3.11.18.
- **Fixture comparison (P3-04, `StubGuard`):** `adaptive` and `always` blocked the same attack
  fixtures, with zero adaptive savings on that workload. This measures control flow, not a
  real model.
- **Parked branches and evidence:** as recorded in the option B and evidence option (b)
  entries above. ADR-0010 exists only on the parked contract branch.
- **Consents in force:** download and local testing of all three models (no further download
  is needed), and reviewed local merges into `phase-3/integration`. Nothing else is
  pre-approved.
- **Orca run:** `run_1cca65358d74`.
- **Handoff:** Codex's continuation record is
  [CODEX-CLAUDE-HANDOFF.md](../worklogs/phase-3/CODEX-CLAUDE-HANDOFF.md). Claude resumed
  orchestration on 2026-11-15 and merged the reviewed P3-03f fix under the owner's standing
  merge approval, which the owner gave in Claude's session. Claude's abandoned P3-03f
  worktree (`p3-listing-fix`) is superseded and is not merged.

### Remaining work

In dependency order; this is the live completion checklist. Each change is reviewed before
its local merge. Pilot and manual smoke work run on the measured Windows stack only (§4.3).
Intermediate workers use focused checks; full suites are batched at integration (§4.14).

- [x] **P3-05e:** merge the v1 Horizon/Wolf promotions and observation-only PG2 pilot path
   (`2c89e6a`); v2 and ADR-0010 remain parked.
- [x] **P3-03f:** reviewed fix `0adae64` merged (`d6cb0f0`).
- [x] **Integrated checkpoint:** passed on `d4aa176` (see Current status).
- [x] **Pilot (orchestrator, owner).** Done 2026-11-15: calibration, owner-signed freeze
   (P3-05t), held-out test and benchmark; Wolf kept as default under the held-out rule
   (benign 1/40 vs 5/40; attacks 27/40 vs 31/40). Evidence and docs: P3-05w (Worker G).
   Original item: Horizon Small and Wolf Small, with PG2 observation-only:
   run the 80-example calibration split, freeze thresholds, run the 80-example held-out test,
   then the latency and memory benchmark. Report per-category and per-group TP, FP, TN, FN
   with confidence intervals, misses and limits, and the provisional ungated default and
   thresholds (§4.2).
- [x] **Manual smoke run** (done 2026-11-16, see the approval record). One isolated Claude Code run through the proxy, without reading or
   modifying any real MCP client configuration; record what was observed and its limits.
- [x] **P3-06 docs:** Astra follow-up merged (`d4aa176`); remove the listing-limitation note;
   after the pilot, finalize the operator guide, README modes, roadmap
   and traceability (§5) with observed results and limitations.
- [x] **P3-07 final review** by Claude Fable 5.2 (owner, 2026-11-16; replaces the planned Codex
   review), fresh and read-only, of the integrated phase and the unmerged P3-09i branch against
   the brief and §7. Findings go back to their owning tasks; P3-09i is merged after greenlight.
- [x] **P3-08.** Fix the findings, run the final checks, and prepare stacked PRs of about 1,000
   changed lines each. CI runs only on pull requests and on pushes to `main`, so CI evidence
   waits for the owner's go-ahead to open PRs. Reviewed local worker merges into this phase
   retain the owner's standing approval; pushes, PRs and anything touching `main` require
   explicit go-ahead, in stack order; then owner gate G3. Phase 4 needs its own
   `APPROVED: PHASE 4.`
