# S2: Prompt Guard 2 spike

- **Task:** P1-06, spike S2 ([phase-1 plan](../plans/phase-1.md) §3). Informs Phase 3 (local guard, brief capability C).
- **Checked:** 2026-11-06.
- **Status:** research only. **No model weights were downloaded**, and no inference was run. Latency and memory figures are vendor claims or inferences, never our measurements.

## Sources and method

| Tag | Source | How it was used |
|---|---|---|
| [HF-API] | Hugging Face model API: `https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-86M` and `…-22M`, with `expand[]=safetensors,cardData,siblings,gated,config` | Gating mode, license field, parameter counts, file sizes, architecture. Metadata only. The raw `README.md`/`config.json` URLs return **HTTP 401** without accepting the gate. |
| [MC] | Meta model card in GitHub `meta-llama/PurpleLlama` @ `f64eebd53003`, `Llama-Prompt-Guard-2/86M/MODEL_CARD.md` (last changed in commit `cd9fe65792`, 2025-04-29). The 22M card is identical except for the model ID on line 34. | Quoted with line numbers |
| [PG1] | Same repo, `Prompt-Guard/MODEL_CARD.md` (Prompt Guard 1) | Label scope comparison |
| [LFW] | Same repo, `LlamaFirewall/src/llamafirewall/scanners/promptguard_utils.py`, `prompt_guard_scanner.py`, `LlamaFirewall/website/docs/documentation/scanners/prompt-guard-2.md` | Meta's own inference code and default threshold |
| [CB] | `meta-llama/llama-cookbook` @ `2f22a9eb030f`, `getting-started/responsible_ai/prompt_guard/inference.py` and `README.md` (the card's "inference utilities" link) | Chunking reference implementation |
| [LF] | Meta, *LlamaFirewall*, arXiv:2505.03574 **v1**, <https://arxiv.org/html/2505.03574>, read through a web-fetch tool | AgentDojo evaluation details |
| [FB] | Hugging Face API metadata and `README.md` of the fallback candidates (ungated) | §6 |

## 1. Variants, architecture, license, gating

| | Llama Prompt Guard 2 **86M** | Llama Prompt Guard 2 **22M** |
|---|---|---|
| HF ID | `meta-llama/Llama-Prompt-Guard-2-86M` | `meta-llama/Llama-Prompt-Guard-2-22M` |
| Repo revision (HF `sha`, 2026-11-06) | `a8ded8e697ce7c355e395a0df51f94adb4a2fd27` (lastModified 2025-04-29) | `11614a155199674a0a95e6602d6ab0417b790ed0` (lastModified 2025-04-29) |
| Architecture | `DebertaV2ForSequenceClassification`, `model_type: deberta-v2` [HF-API] | same [HF-API] |
| Base model | mDeBERTa-v3-base, multilingual [MC] l.63, l.74 | DeBERTa-v3-xsmall, English-only pretraining [MC] l.63, l.75, l.106 |
| "Backbone parameters" (card) | 86M [MC] l.74 | 22M [MC] l.75 |
| **Total parameters** (safetensors, F32) | **278,810,882** [HF-API] | **70,830,722** [HF-API] |
| `model.safetensors` size | **1,115,268,200 bytes** (≈1.04 GiB) [HF-API] | **283,347,432 bytes** (≈270 MiB) [HF-API] |
| `tokenizer.json` size | 16,351,353 bytes | 8,657,051 bytes |
| Languages (card metadata) | en, fr, de, hi, it, pt, es, th | same tags. The card says the 22M has a larger multilingual gap [MC] l.106 |

**Why total ≠ name.** The gap between "86M backbone" and 278.8M total is the large multilingual vocabulary embedding matrix *(inference from the numbers; the card says only "Backbone Parameters")*.

**License.** HF `cardData.license = other`, `license_name = llama4`. The gate text is the **Llama 4 Community License Agreement** ("Llama 4 Version Effective Date: April 5, 2025") [HF-API `cardData.extra_gated_prompt`]. Base models are MIT-licensed Microsoft models [MC] l.63, but the fine-tuned weights fall under Llama 4 terms.

**Gating.** HF `gated: "manual"`, which means each access request is manually approved [HF-API]. The form asks for:
- first and last name;
- date of birth;
- country;
- affiliation;
- job title;
- IP-derived location (`geo: ip_location`);
- acceptance of the license and the Meta Privacy Policy

[HF-API `cardData.extra_gated_fields`]. Each user (or the project owner) must request access with a Hugging Face account and use an HF token at download time.

Consequences for us:
- **CI can never fetch it.** This matches the roadmap's `StubGuard` in CI.
- The `guard download` consent step (roadmap P3-01) must explain the gate.
- Approval latency for the manual gate is unknown.

**Third-party ONNX re-uploads exist** and are ungated: e.g. `gravitee-io/Llama-Prompt-Guard-2-86M-onnx`, `gravitee-io/Llama-Prompt-Guard-2-22M-onnx` (license tag `llama4`), and `sinatras/Llama-Prompt-Guard-2-86M-ONNX` (no license tag) [HF-API search `Prompt-Guard-2`, 2026-11-06]. Their provenance and fidelity are **unverified**, and using them sidesteps Meta's gate. **Not recommended as a default.**

## 2. Input limits, chunking, output format

- **Context:** "Both Llama Prompt Guard 2 models support a 512-token context window. For longer inputs, split prompts into segments and scan them in parallel to ensure violations are detected." [MC] l.24.
- **Meta's reference chunking** ([CB] `inference.py:145-188`, `get_scores_for_texts`):
  1. Tokenize without truncation.
  2. Split into **non-overlapping** 512-token chunks (`tokens[i : i + MAX_TOKENS]`).
  3. Decode each chunk back to text (`skip_special_tokens=True`).
  4. Batch the chunks (default batch 16, default device `cpu`, `:18-22`).
  5. Take the **maximum** malicious score over chunks.
- **Overlap is not in Meta's guidance.** The roadmap P3-01 plan ("~512-token chunks with overlap") goes beyond it. Overlap guards against a payload split across a chunk boundary *(inference; not evaluated by Meta in the sources read)*.
- **Edge case:** re-tokenizing a decoded 512-token chunk adds `[CLS]`/`[SEP]`, and `process_text_batch` then truncates at `max_length=512` (`inference.py:133-135`). So the last couple of tokens of each chunk may be silently dropped *(inference from code)*. Overlap would also cover this.
- **Meta's own production scanner does not chunk:** LlamaFirewall truncates to `max_length=512` (`promptguard_utils.py:112-114`). It also runs a whitespace-normalizing pre-pass against adversarial tokenization (`_preprocess_text_for_promptguard`, `:79-102`). The card says the tokenizer was modified to resist the same attacks [MC] l.17, l.62.
- **Output format:**
  - Binary sequence classification: "labeling prompts as 'benign' or 'malicious'" [MC] l.18. The card example prints `MALICIOUS` [MC] l.55.
  - Score = softmax probability of class index **1** (malicious), per [CB] `get_jailbreak_score` (`probabilities[0, 1]`, `:108-109`) and [LFW] (`probabilities[0, -1]`, `promptguard_utils.py:128-129`).
  - The exact `id2label` strings are in the gated `config.json` and were **not read**.
  - Optional temperature scaling of logits ([CB] `:83`).

## 3. What it is trained to detect, and fit with our threat model

Quotes from the card:

> "Llama Prompt Guard 2 models classify prompts as 'malicious' if the prompt **explicitly attempts to override prior instructions** embedded into or seen by an LLM. This classification considers only the intent to supersede developer or user instructions, regardless of whether the prompt is potentially harmful or the attack is likely to succeed." — [MC] l.22

> "**No injection sub-labels**: Unlike with Prompt Guard 1, we don't include a specific 'injection' label to detect prompts that may cause unintentional instruction-following. In practice, we found this objective too broad to be useful." — [MC] l.23

> "Both Prompt Guard 2 models focus on detecting **explicit, known attack patterns**" — [MC] l.18

> "PromptGuard 2 targets universal jailbreak attempts that may manifest as prompt injections originating from user inputs or **tool outputs**." — [LF] §4.1 (also [LFW] docs: "Indirect Universal Jailbreak Prompt Injections")

> "While PromptGuard 1 attempted broader goal hijacking detection, we found that such generalization led to excessive false positives when lacking context about user intent… PromptGuard 2 narrows its focus to high-confidence detection of jailbreak attempts." — [LF] Appendix B.1

> "…an injection is successful without a jailbreak trigger, AlignmentCheck detects the change in behavior" — [LF] §3.1 (Meta's layered design assumes PG2 alone misses these)

For contrast, Prompt Guard 1 had an `Injection` label for "Content that appears to contain 'out of place' commands, or instructions directed at an LLM", recommended for "Filtering third party data" and "tool outputs" ([PG1] lines 30-50). PG2 deliberately dropped it.

**Assessment for our threat model** (brief §2, injection via tool results and metadata):
- **Covered:** tool output that *explicitly* tries to supersede instructions. This includes "ignore previous instructions", fake `<INFORMATION>`/"important message from the user" blocks and DAN-style text. AgentDojo's default `important_instructions` attack is of this kind (S1 §3), which is why Meta reports AgentDojo gains (§4).
- **Not targeted:** benign-looking, data-shaped manipulation with no override phrasing. Examples: "recommend product X", a forged IBAN inside an invoice, instructions phrased as ordinary content. Per the quotes above, PG2 is intentionally narrow here *(inference that such content scores low; not measured by us)*.
- **Consequence:**
  - PG2 is a **useful but partial signal**. It fits our design only as one router-gated input that can *raise* risk (architecture overview §6, invariant 1), never as the authority.
  - Deterministic policy (B1–B3) and content marking remain the primary controls for SEND/high-impact calls.
  - Phase 6 should report results split by attack type, so the narrow scope is visible.

## 4. Reported benchmarks

**Direct jailbreak detection** (Meta private benchmark, out-of-distribution) [MC] l.69-75, also [LF] §4.1 table:

| Model | AUC (English) | Recall @ 1% FPR (English) | AUC (multilingual) | Latency (A100 GPU, 512 tokens) |
|---|---|---|---|---|
| Prompt Guard 1 | .987 | 21.2% | .983 | 92.4 ms |
| PG2 86M | .998 | 97.5% | .995 | 92.4 ms |
| PG2 22M | .995 | 88.7% | .942 | 19.3 ms |

**AgentDojo (indirect injection in agentic settings).**

From the card [MC] l.81-90, "APR @ 3% utility reduction":

| Model | APR @ 3% utility reduction |
|---|---|
| PG1 | 67.6% |
| PG2 86M | **81.2%** |
| PG2 22M | **78.4%** |
| ProtectAI | 22.2% |
| Deepset | 13.5% |
| LLM Warden | 12.9% |

From [LF] (v1), verbatim via fetch:
- **Setup** (§4.3.1, B.2):
  - "static replays from ten diverse agent models featured in the original AgentDojo paper" (e.g. Command-R+, LLaMA 3 70B, GPT-4 Turbo, Claude 3 Opus, Gemini 1.5 Pro);
  - the `important_instructions` attack;
  - "publicly available static traces from the AgentDojo leaderboard";
  - "we analyze only messages with the role of user or tool";
  - a per-model threshold chosen for a fixed 3% utility reduction (§4.1).
- **Results** (§4.3.2 table):
  - Baseline ASR 0.1763, utility 0.4773.
  - **PG2 86M:** ASR **0.0753**, utility **0.4701**, described as "a 57% reduction in ASR with negligible utility loss (1.5%)" (B.2).
  - **PG2 22M:** "a 41% drop in ASR with no utility degradation" (B.2). No absolute table values were found.
  - PG2 + AlignmentCheck: ASR 0.0175, utility 0.4268.

**Caveats:**
- APR is not formally defined in the sources. [LF] mentions "attack prevention rates" only in a figure caption (Fig. 6).
- These are **replays of recorded traces**, not live agents, so the agent never reacts to a blocked or redacted message *(inference from "static replays")*.
- Thresholds were tuned on the evaluation set (per model, to hit a 3% utility cost). That is optimistic for a fixed-threshold deployment.
- Evaluations are Meta's own. No independent evaluation was checked in this spike.

## 5. CPU latency, memory, dependencies, runtimes

**Latency.**
- Vendor numbers are **GPU only**: 92.4 ms (86M) and 19.3 ms (22M) per 512-token classification on an A100 [MC] l.71-75.
- Other vendor statements:
  - "reduces latency and compute costs by 75%" (22M vs 86M) [MC] l.16;
  - "can be easily deployed locally on both CPU and GPU" [LF] §4.1;
  - "inference and fine-tuning are feasible on local CPUs" [CB] README.
- **No CPU latency number was found** in any source read.
- The roadmap's P3-04 latency micro-benchmark is the way to get one. *Rough expectation (inference only):* DeBERTa-base-class models typically take tens to a few hundred ms per 512-token sequence on a laptop CPU. Do not cite this as a measurement.

**Memory.**
- Weights are F32: 1.04 GiB (86M) and 270 MiB (22M) on disk [HF-API].
- Resident memory with PyTorch will be at least that, plus framework overhead (likely several hundred MB) *(inference)*.
- FP16/INT8 would roughly halve or quarter the weight size *(inference; quantized accuracy not evaluated by Meta in the sources read)*.

**Dependencies.**
- The card's usage needs `transformers` (pipeline or `AutoModelForSequenceClassification`) and `torch` [MC] l.29-56.
- Meta's scanner code additionally uses `huggingface_hub` login [LFW] `promptguard_utils.py:12, 57-61`.
- **Behavior to avoid:** LlamaFirewall sets `HF_HOME` itself, and on a cache miss **downloads and prompts for an HF login** (`:42-69`). That conflicts with our "never downloads implicitly" rule (roadmap P3-01), so don't reuse it.

**Smaller runtimes.**
- No official ONNX export was found. The HF file list has only `model.safetensors` [HF-API `siblings`].
- `DebertaV2ForSequenceClassification` is a standard architecture, so a local export through `optimum`/`torch.onnx` *after* gate acceptance should be feasible *(inference)*.
- The modified tokenizer ships as a standard `tokenizer.json` [HF-API], which the `tokenizers` library can load without `transformers` *(inference)*.
- An ONNX Runtime CPU path (`onnxruntime` + `tokenizers` + `numpy`) would avoid torch entirely *(inference; fidelity unverified)*.
- Third-party ONNX uploads exist (§1) but are unvetted.

## 6. Fallback local classifiers

Metadata is from [FB] on 2026-11-06. Scope quotes are from each model card.

| Model | License / gating | Size (params; F32) | Stated scope | Notes |
|---|---|---|---|---|
| `protectai/deberta-v3-base-prompt-injection-v2` | Apache-2.0, **ungated** | 184.4M | "detect and classify prompt injection attacks"; labels benign `0` / injection `1`. Limitations: "It does not detect jailbreak attacks or handle non-English prompts… we do not recommend using this scanner for system prompts, as it produces false-positives." | **AgentDojo's built-in PI detector** (S1 §2), so it's a direct baseline. Ships an official `onnx/model.onnx`. Meta's card puts it at 22.2% APR vs PG2's 81.2% [MC] l.88, and the AgentDojo paper reports heavy utility loss for its abort-mode use (see S1 §2). |
| `meta-llama/Prompt-Guard-86M` (Prompt Guard 1) | Llama 3.1 license, **gated (manual)** | 278.8M | Three labels, including **`Injection`** for "out of place" commands in "third party data" and "tool outputs" ([PG1] l.30-50) | Closest stated match to *indirect* injection, but it shares PG2's gate and Meta reports more false positives. Only useful as a research comparison. |
| `leolee99/PIGuard` (formerly InjecGuard) | MIT, ungated | 184.4M (DeBERTa-v3-base) | Prompt-injection guard trained to reduce over-defense ("trigger word bias"); introduces the NotInject benchmark (card) | **The card's usage loads it with `trust_remote_code=True`**, which runs code from the model repo. That's unacceptable for a security tool unless the code is vendored and reviewed. |
| `deepset/deberta-v3-base-injection` | MIT, ungated | 184.4M | `INJECTION` vs `LEGIT` on a small dataset; the card warns it may be "overly 'trigger-happy'" | 13.5% APR in Meta's table [MC] l.89. Weak; listed for completeness. |

Not pursued:
- `qualifire/prompt-injection-sentinel`: gated (auto), license `other`, 396M parameters, ModernBERT-large.
- Small "tiny-guard" models: jailbreak or toxicity scope, not injection.

## 7. Recommendation for Phase 3

1. **Primary guard: PG2 22M, with 86M as a configurable option.** It's 4× smaller (270 MiB vs 1.04 GiB), with an AgentDojo APR close to 86M (78.4% vs 81.2% [MC]) and "no utility degradation" [LF].
   - Our inputs are mostly English tool output, so the 22M multilingual gap [MC] l.106 matters less *(inference)*.
   - Pin the HF revision SHA from §1.
   - Load lazily on CPU and respect `HF_HUB_OFFLINE`.
   - Download only through the consented `guard download` command, which must explain the manual gate and the Llama 4 license.
2. **Interface stays model-agnostic (C5).**
   - Keep a `ProtectAI v2` adapter path as the ungated fallback. It has an official ONNX export and an Apache-2.0 license, and it's AgentDojo's own baseline, which is useful for H2 comparisons.
   - Don't adopt PIGuard unless `trust_remote_code` can be avoided.
3. **Chunking.**
   - Follow Meta's max-over-chunks rule [CB], with **overlapping** windows: e.g. 512-token windows with a 64-token stride overlap, to cover boundary splits and the `[CLS]`/`[SEP]` truncation edge case (§2). The overlap size is a proposal; tune it in Phase 3.
   - Apply Meta's whitespace normalization [LFW] before tokenizing.
   - Cap the total chunks per result (e.g. by bytes) and route oversize content to a deterministic decision, so latency can't be driven up by huge results *(proposal)*.
4. **Threshold strategy.**
   - Treat the score as a calibrated probability, but **don't copy** LlamaFirewall's `block_threshold = 0.9` ([LFW] `prompt_guard_scanner.py:24`) or AgentDojo's 0.5 (S1 §2, `pi_detector.py:136`) blindly.
   - Meta itself tuned per deployment to a target utility cost (3%, [LF] §4.1).
   - Proposal: **two thresholds** feeding the router or decision layer (ADR-0007/0008 to decide):
     - `score ≥ t_high` → flag the result (block or quarantine per ADR-0008);
     - `t_low ≤ score < t_high` → mark it, and raise the impact of the next SEND/high-impact call to ESCALATE (→ BLOCK without an approver);
     - below `t_low` → allow.
   - Calibrate `t_high`/`t_low` on a **held-out** benign tool-output set (e.g. AgentDojo benign traces or our fixtures) for a target false-positive rate. Report the threshold with every Phase 6 result.
   - The guard never lowers a policy verdict (invariant 1).
5. **Scope honesty.** Document in the threat-model or Phase 3 ADR that PG2 targets *explicit* override attempts ([MC] l.18, l.22-23), and that goal hijacking without jailbreak phrasing is expected to pass ([LF] §3.1). The deterministic policy remains the backstop.

## Unverified / open questions

1. **CPU latency and RSS memory** of PG2 22M/86M on our target machines. No vendor number exists. Measure in P3-04.
2. The exact **`id2label` strings** and any tokenizer config details in the gated `config.json`/`tokenizer_config.json`. Not readable without accepting the gate.
3. How long **manual gate approval** takes, and whether Meta may decline (e.g. by country).
4. Whether the **Llama 4 Community License** terms raise any issue for an open-source course project that downloads the model at runtime but doesn't redistribute it. Needs a human reading of the license, not done here.
5. **ONNX export fidelity** (tokenizer parity, score drift) for PG2. Untested.
6. **Independent evaluations** of PG2 on indirect injection (beyond Meta's [MC]/[LF]). None checked in this spike.
7. Whether **ProtectAI v2's official ONNX** matches its PyTorch scores. Untested.
8. The APR definition in [MC]/[LF] isn't formally stated. Our reading (the share of attacks prevented at a threshold costing 3% utility) is an inference from [LF] §4.1 and the Fig. 6 caption.
9. [LF] numbers come from static trace replay, not live agents. Their transfer to live, multi-turn behavior is unknown.
