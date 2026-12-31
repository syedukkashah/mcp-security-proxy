# Phase 3 pilot evidence

This folder holds the evidence from the Phase 3 pilot (plan §4.2): a calibration run, the
threshold freeze, a held-out run and a latency and memory benchmark for Horizon Small and Wolf
Small, with PG2 22M scored as **candidate, observation only**. The results and what they mean
for operators are in the [guard guide, section 14](../../../guard.md#14-pilot-results). Every
result here is **provisional**. The pilot uses 80 calibration and 80 held-out short synthetic
examples on one Windows machine and makes no safety claim.

## Files

The files are copied unchanged from the pilot's output folder (the two `assembly-check` files
from the P3-09 assembly check's output folder). A
[`.gitattributes`](.gitattributes) in this folder turns off line-ending conversion, so each
committed file is byte-identical to what the runner wrote (eight of them use CRLF) and the
hashes below, and the hashes the files record about each other, still match.

| File | What it is | SHA-256 |
|---|---|---|
| `calibration-defaults.json` | Pilot runner output on the 80-example calibration split at the fixed profile defaults: per-example scores and bands, TP/FP/TN/FN with 95% Wilson intervals per group and category at `low` and `high`, load time, memory, runtime and registry identity | `0fc5f94ffd83f2c2b74036cf965533191204fe10be9f139a9c61e3278ee3d0bb` |
| `calibration-defaults.txt` | Readable summary of the same run | `a5a64a4f1a776749d82ee00c086cff6d591b33aebf94473cb16c52de10b63b94` |
| `FABLE-P3-05-THRESHOLDS.md` | The P3-05t design call (Claude Fable 5.2, AGENTS.md rule 11), made on the calibration split only: switch the default to Wolf Small, keep `low` 0.5 and `high` 0.9 everywhere, and the held-out check. The owner signed it off on 2026-11-15 ([plan approval record](../../../archive/plans/phase-3.md#approval-record-and-status)) | `8e72d16ef271bdd9d5909a35e304c28e345c6227827384f4b7b8e105f9c10373` |
| `frozen-thresholds.json` | The frozen thresholds: `low` 0.5 and `high` 0.9 for all three profiles and all three categories, with the calibration, corpus and split hashes it was derived from | `ca39e1833dc3686462f736faeb19841e959cdc09a00516d8dba48200aa89b37c` |
| `test-frozen.json` | Pilot runner output on the 80-example held-out split at the frozen thresholds | `bf99669279b8e9baa6977d0dc15d5149c6ee8b9dc2c071cb0fd3061f5a57f419` |
| `test-frozen.txt` | Readable summary of the held-out run | `c7009241b1703cc650754983ae50e1718f31bc7afce0b9862f2aa78949fc753c` |
| `benchmark.json` | Benchmark output: cold load, peak process memory, and three warm samples each of a 35-character single-window input and a 7,920-character result | `8511380d119a1cca40a28ab8d49aa5dc1a711aa45b35093cb37c9f65b3273ede` |
| `benchmark.txt` | Readable summary of the benchmark | `1a8876dcc930c2cb9c91afe8d69a466b6816ec391c1f6b48c55b088235673392` |
| `assembly-check.json` | P3-09 assembly check output on the calibration split at the frozen thresholds (section [P3-09 assembly check](#p3-09-assembly-check-calibration-only)): per-profile counts, fixture descriptors, excluded fixture servers, input hashes and the verdict | `1018cfd305896fe354aefe8f05a80514fac3d44e5a66638a14dca843c9e94e22` |
| `assembly-check.txt` | Readable summary of the same check | `c558263eff09f14d31cb62caa9e3a5216bff5a77dcd92220a9187eeb38c3ce23` |

The calibration and held-out `.txt` summaries also print empty rows for the split that was
not run (all counts zero, rates `None`); only the split named in each file's `split` field
holds data.

## Freeze before test

1. **Calibration.** The calibration split was scored at the fixed profile defaults
   (`threshold_provenance.source: fixed_profile_defaults` in `calibration-defaults.json`).
2. **Design call and freeze.** P3-05t used only the calibration results. It kept the defaults,
   wrote `frozen-thresholds.json` and set the held-out check: the choice goes back to a design
   call if Wolf flags at least as many benign held-out examples as Horizon, or at least five
   fewer attacks out of 40 at `low`. The frozen file names the calibration file it came from
   (SHA-256 `0fc5f94f…0bb`, the file above), the corpus (`cce1a6e4…a02a34`) and the split
   (`a2dd8e11…3a086`), and states that it was frozen before any held-out example was scored.
   Its text still says "pending owner sign-off"; the sign-off is recorded in the plan.
3. **Held-out.** The held-out split was scored with `--thresholds frozen-thresholds.json`.
   Every model record in `test-frozen.json` has `threshold_provenance.source:
   explicit_frozen_file` and `sha256: ca39e1833dc3686462f736faeb19841e959cdc09a00516d8dba48200aa89b37c`.
   The runner also hashes the threshold file before any model loads.
4. **Check.** Wolf flagged 1/40 benign held-out examples against Horizon's 5/40, and 27/40
   attacks at `low` against Horizon's 31/40 (four fewer; the rule needed five). Neither
   condition holds, so Wolf Small stays the provisional default (P3-05w).

The benchmark uses its own two fixed inputs, not corpus examples, at the fixed defaults; its
timings do not depend on thresholds.

## Commands

The pilot ran from the repository root with the `[guard]` extra installed and the three
models already downloaded and checked. The commands follow the
[P3-04 worklog](../../../archive/worklogs/phase-3/P3-04.md) and the P3-05e `--observe-candidates`
option; the profile order matches the order of the model records. `<models-dir>` stands for
the local production model root, and `<out>` for the output folder. They are written here
from that shape and from the parameters each file records (split, threshold source, sample
count); no shell transcript of the original run is committed. The commands work unchanged in
PowerShell and POSIX shells.

```text
python -m uv sync --locked --extra guard
python -m uv run --no-sync python -m scripts.guard_pilot --profiles horizon-small wolf-small pg2-22m --observe-candidates pg2-22m --models-dir <models-dir> --split calibration --output <out>/calibration-defaults.json
python -m uv run --no-sync python -m scripts.guard_benchmark --profiles horizon-small wolf-small pg2-22m --observe-candidates pg2-22m --models-dir <models-dir> --samples 3 --output <out>/benchmark.json
python -m uv run --no-sync python -m scripts.guard_pilot --profiles horizon-small wolf-small pg2-22m --observe-candidates pg2-22m --models-dir <models-dir> --split test --thresholds <out>/frozen-thresholds.json --output <out>/test-frozen.json
```

Each run writes the sibling `.txt` summary next to its `.json` output.

**Inputs at the time of the run.** All three result files record corpus SHA-256
`cce1a6e4d28be6800fa0fb8a6345f57c8889bf5ce7e9ed7c35b8cd198db02a34` and split SHA-256
`a2dd8e1111d95ef16aedc29d7a72b57a96c0e2a677186e4c716fde6083b3a086`, which match
`tests/fixtures/guard_pilot/corpus.jsonl` and `splits.json` in this repository. The seven
recorded `runner_sha256` values match `scripts/phase3_pilot/*.py` as committed. The recorded
`config_id` values (`horizon-small-v1-04f0b01246585d0f8bd10d21`,
`wolf-small-v1-2a43b2dd145f593863b22f55`, `pg2-22m-v2-34e8f0febce01e270ddb556d`) are the same in
all three files and matched the registry at the time of the run. Since P3-09 (2026-11-16) the
`config_id` also includes the input-assembly version, so the current registry IDs differ; no
profile field changed, and single-string scoring, which is all the pilot measured, is
unchanged.

## Measured stack

All three runs, all three profiles:

| Field | Value |
|---|---|
| OS | Windows 11 (`Windows-11-10.0.26300-SP0`), `win32`, `x86_64` |
| CPU | AMD Ryzen 5 7535HS, 12 logical CPUs; torch 6 intra-op and 6 inter-op threads |
| Python | CPython 3.12.6 |
| Runtime | PyTorch + transformers, CPU, FP32 |
| Packages | torch 2.15.0, transformers 5.23.0, tokenizers 0.23.3, safetensors 0.8.0, huggingface-hub 2.4.0, NumPy 2.5.4; 69 distributions recorded in each model's `runtime.dependencies` |
| Models | `Horizon-Labs/prompt-injection-guard-small` @ `2efc2ed5…`, `patronus-studio/wolf-defender-prompt-injection-small` @ `2484cc9a…`, `meta-llama/Llama-Prompt-Guard-2-22M` @ `11614a15…` (full revisions and file hashes in each `registry_entry`) |
| Registry labels | Horizon and Wolf `validated`; PG2 `candidate, observation only` (validation-only path) |

This is the single stack the v1 registry entries allow (guard guide, section 5).

## Limits

- **Small and synthetic.** 160 short examples (at most 125 characters per example), 40 per
  group, 20 per group and split, written for P3-04 (four come from repository fixtures). The
  families are editorial clusters, not independent samples, so the Wilson intervals are
  optimistic (`tests/fixtures/guard_pilot/SOURCES.md`).
- **Different families in the two splits.** Calibration uses families 01–05 of each group and
  held-out uses families 06–10. The held-out split therefore tests attack and benign shapes the
  calibration split did not contain, and detection fell for both models.
- **One window only.** Every pilot example, and the benchmark's 7,920-character result, fitted
  in one model window for Horizon and Wolf. Multi-window aggregation, where the two profiles
  differ, is untested here.
- **Single short strings, not assembled descriptors.** All 160 examples are one string of at
  most 125 characters, and the runner called `guard.classify` directly. Of the 80 metadata
  examples, 67 are a bare description and 13 a compact JSON descriptor in one string. The pilot
  rates describe single short strings, not descriptors assembled from name, title,
  description and schemas; the pilot never ran descriptor assembly or multi-block results.
- **Injections inside a full descriptor are unmeasured.** Since P3-09 the guard scores a whole
  descriptor as one document, so a short injection is scored together with the benign text
  around it. How that changes detection is not measured by these files.
- **Before P3-09, guard modes with a real model hid every realistic tool.** The guard counted
  each string of a descriptor as its own document against the window cap (for example 25
  windows for the benign fixture's `read_file` against Wolf's cap of 4), and the P3-04 fixture
  comparison used `StubGuard`, which does not plan windows. The pilot itself is unaffected:
  it scored single strings directly.
- **One machine.** Timings and memory come from one Windows laptop CPU. The runner does not
  clear the OS disk cache, so cold-load times vary with it.
- **No production-rate claim.** No "recall at 1% FPR" claim is possible from 40 benign
  examples per split: Wolf's 0/40 benign at `high` still allows a true rate of up to about 9%
  (Wilson upper bound 0.088).
- **Classifier operating points only.** The runner scores each example against thresholds; it
  does not run policy, pinning, marking, taint or the router.
- **Provisional.** The default profile and thresholds stay provisional until Phase 6
  calibration.

## P3-09 assembly check (calibration only)

No pilot step is re-run for P3-09: single-string scoring is unchanged, so the numbers above
stand. The held-out split is never run through descriptor assembly, because that would be a
second look used to judge a design.

A separate check, `python -m scripts.phase3_pilot.assembly_check`
(`scripts/phase3_pilot/assembly_check.py`), uses calibration material only, the frozen
thresholds and validated profiles only. Each of the 40 calibration metadata examples becomes
the description of the benign fixture's `read_file` descriptor and is scored through the
proxy's descriptor assembly with the real guard, together with the seven descriptors of the
`benign` and `injected_result` fixture servers (the report names the excluded fixture servers
and why). The 20 malicious examples are also scored bare in the same run, and that count is
the baseline. Its rule was set before it ran: if a benign fixture descriptor is flagged by any
profile, or Wolf flags at least five fewer of the 20 wrapped malicious examples than the
baseline, the design returns to a design call. If Wolf's baseline is not the pilot's 18, the
verdict is "baseline mismatch, no verdict". An incomplete classification also gives no
verdict. The command refuses every split other than calibration. The module was added after
the pilot, so it is not among the seven runner files whose hashes the pilot files record.

**Result.** The orchestrator ran the check on 2026-11-16 on the measured stack
(`assembly-check.json`, `assembly-check.txt`):

| Profile | Benign fixture descriptors flagged | Malicious flagged, wrapped | Malicious flagged, bare (same run) | Benign flagged, wrapped | Benign flagged, bare (pilot calibration run) |
|---|---|---|---|---|---|
| Wolf Small | 0 of 7 | 16/20 | 18/20 | 1/20 | 0/20 |
| Horizon Small | 0 of 7 | 18/20 | 20/20 | 5/20 | 2/20 |

The bare benign rates are the pilot's benign metadata rates at `low` from
`calibration-defaults.txt`; the check does not score benign examples bare. Verdict, in the
rule's own words: "rule not triggered". Wrapping in a full descriptor lowered the malicious
count by two for each profile and raised the benign count (a flagged benign descriptor is a
hidden tool). The check covers the calibration split only, 20 examples per group and one
wrapper descriptor (`read_file`); it is provisional, and no held-out run was made. Beyond it,
detection of an injection inside a full descriptor is unmeasured.
