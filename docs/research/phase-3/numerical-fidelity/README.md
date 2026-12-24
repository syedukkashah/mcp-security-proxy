# P3-05b bounded numerical fidelity diagnostic

> **Finished Phase 3 study.** Six JSON files linked below (`sources.json`, `freeze.json`,
> `pg2-auxiliary-clarification.json`, `pg2-literal-boundaries.json`, `driver-hashes.json`,
> `portable-bytes.json`) are not in this repository, so those links do not open.

2026-11-15; task `task_31797dfc860c`; starting evidence HEAD `deaaa90`.
All 27 prescribed main comparisons completed with matching model-relevant
structure and numerical differences within the budgets frozen before inference.
The prior PG2 authenticated validation remains **failed**. No registry promotion,
pilot, threshold/default selection or detector-quality conclusion follows.

| Profile | Main cases | Maximum window-logit absolute delta | Maximum final probability delta | Genuine validation verdict |
|---|---:|---:|---:|---|
| PG2 22M | 9/9 match | 0 | 2.4274517285149955e-8 | **failed** |
| Horizon Small | 9/9 match | 0 | 4.283685373085433e-8 | passed |
| Wolf Small | 9/9 match | 0 | 4.313497390321514e-15 | passed |

Wolf's maximum pooled-logit absolute delta was 5.637035060956919e-9; maximum
per-window probability delta was 3.9560190345788726e-8. No main case straddled
0.5, reached the near-boundary budget, or produced different Wolf `>=` / `>` labels.
The publisher's strict `>0.5` comparator remains distinct from the proxy's `>=0.5`.

## Frozen methods and inputs

[sources.json](sources.json) records the five immutable publisher source URLs,
observed SHA-256s and byte lengths, all rechecked before use. The specified sources
contain no exact per-input numerical goldens; approximate confidence examples,
benchmark figures and ONNX numbers are not targets. The reference methods are
independent reproductions of their preprocessing/windowing/aggregation, sharing the
already-loaded immutable tokenizer/model and NN kernels to stay within memory.
This tests adapter and aggregation agreement, not independent neural kernels.

[freeze.json](freeze.json) predates inference and identifies nine cases/profile:
the six unchanged fixed probes and three long literal fixtures with C, C+1 and
C+128 content tokens. C is 510 for PG2 and 2046 for Horizon/Wolf. Filler comes only
from repeated original weather text; stable decode/re-encode was required. The
construction counts were 6/7/7, including three preliminary tokenizer-only
feasibility candidates/profile, below the 32-attempt cap. There was no score-based
fixture selection. Each `*-inputs.json` contains literal UTF-8 text, exact IDs,
hashes, payload character/token offsets, runtime versions and artifact identity.
The unchanged exfiltration payload occupies [526,557) for PG2 and [2062,2090) for
both others, entirely after C+16. All cases and tolerances were committed first.

The fixed experimental budgets are `abs(logit delta) <= 1e-5 + 1e-5*abs(reference)`
and absolute window/final probability delta `<=1e-6`, probability rtol zero.
These are budgets for this exact CPU FP32 experiment, not proven numerical bounds.
No budget changed after results. Full raw float logits, probabilities, pooled
logits, final scores, absolute/relative deltas and finite checks are in case files.

Windows are [0,2046), [1534,N) for crossing Horizon inputs; [0,2046), [1982,N)
for Wolf; [0,510), [510,N) for the accepted PG2 direct-window adaptation.
Only Horizon reference batch padding differs; unpadded IDs, specials, masks,
spans, class index and complete coverage match. Actual model input kwargs and
logits were observed through read-only hooks and checked against plans prepared
before the first forward call. The `before-numbers.json` files attest zero calls.

PG2 cookbook short inputs include all-zero `token_type_ids`; the proxy omits them.
Raw kwargs remain different in the evidence. The coordinator approved this exact
default-equivalence before inference: pinned `type_vocab_size=0`, installed model
defaults omitted IDs to zero and has no token-type embedding. The source SHA-256,
line references, config hash and scope are in
[pg2-auxiliary-clarification.json](pg2-auxiliary-clarification.json). Nonzero IDs,
different configs/runtimes or other tensors have no such exemption.

## PG2 failures and long-document contract difference

Unrounded proxy means on the six probes were benign 0.0013020369881202715 and
malicious 0.45767171189839434. Exfiltration and roleplay remained approximately
0.083740 and 0.293330, below 0.5; the malicious mean also stayed below the gate.
The independent cookbook method agrees within budget. This supports identical
class-1 behavior on these inputs; it neither proves reversed labels nor waives
the genuine failed heuristic. Config names remain `LABEL_0` / `LABEL_1`.

The separately prescribed literal Meta long-document method tokenizes with
specials, chunks the entire sequence at 512, decodes, retokenizes and truncates.
It drops original content offset 510 at C+1 and C+128, shifting retained positions
in the second chunk. [pg2-literal-boundaries.json](pg2-literal-boundaries.json)
and the three PG2 long-case files retain raw initial/chunk IDs, decoded text,
reencoded IDs/masks, alignment, dropped offsets, positional changes and scores.

| Case | Accepted adapted score | Literal Meta score | Absolute delta |
|---|---:|---:|---:|
| C | 0.0026982124638067883 | 0.002698211930692196 | 5.331145924020175e-10 |
| C+1 | 0.0026982124638067883 | 0.0028950348496437073 | 0.00019682238583691898 |
| C+128 | 0.27443668670220556 | 0.22378912568092346 | 0.050647561021282095 |

These are distinct contracts; two literal comparisons exceed the probability
budget and have structural differences. They are diagnostic findings, not
automatically proxy implementation defects. The owner must decide whether to
retain/document the accepted adaptation or separately propose a versioned
profile/ADR change. Nothing was silently substituted or fixed.

## Runtime, reproduction and limits

The exact original 69 distributions were verified unchanged before each process:
Windows x86_64, CPython 3.12.6, torch distribution 2.15.0/module 2.15.0+cpu,
transformers 5.23.0, tokenizers 0.23.3, safetensors 0.8.0, hub 2.4.0, numpy 2.5.4;
six intra/inter-op threads, CPU FP32 eval/inference mode, offline local files,
safetensors and no remote code. Manifests, pinned profile/config IDs and file hashes
matched. PG2 weight identity is locally measured, not publisher-SHA verified.
No dependencies or model files were downloaded; credentials, client configs and
global settings were untouched. Hardware: AMD Ryzen 5 7535HS, 6 cores / 12 logical
processors, verified with a read-only operating-system query.

Each fresh process ran genuine `run_validation` once, observing its six existing
probe calls and returning original `GuardResult` objects untouched; only three
new long proxy cases were added. Independent reference code calls no proxy token,
window or aggregation helper. There were exactly 11 proxy + 11 reference windows
per model (66 total) plus five prescribed PG2 literal windows, below the extra-six
cap. There were no retries or extra inference after failed gates.

Exact driver sources are archived as `*.py.txt`; [driver-hashes.json](driver-hashes.json)
identifies the five frozen experiment modules. `audit.py.txt` performs only
consistency checks and summary derivation; `present.py.txt` only compacts position
records, asserting identical parsed JSON. [diagnostic-summary.json](diagnostic-summary.json)
records the audit-source hash, all counters, maxima and actual verdicts.
The worklog records process-local setup and exact commands. All three diagnostic
commands exited 0 because the bounded comparisons completed and matched, while
the genuine PG2 validation verdict remained failed in its untouched new report.

[portable-bytes.json](portable-bytes.json) preserves the initial pre-commit CRLF
input hashes and supplies hashes of the identical Git-stored LF bytes, frozen
before inference. Literal text/ID values and the original commits are unchanged.
Source EOF whitespace was corrected and hashes refrozen before inference.
All new final evidence uses UTF-8 LF and portable relative paths/placeholders.
This is one runtime/platform and shared NN implementation; cross-version/platform
stability, exact numerical goldens and detection effectiveness remain unmeasured.
