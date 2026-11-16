# P3-09: window coverage for multi-string inputs

**Status:** design call (AGENTS.md rule 11, Claude Fable 5.2, 2026-11-16), **signed off by the
owner on 2026-11-16 (all six decisions: yes)**. No model, pilot or proxy was run to write it.
Implementation is task P3-09i.

## Cause

Two parts of the code disagree about what one `classify` call is.

- The pipeline sends the strings of **one candidate** (one descriptor, or one category of one
  result). The character budgets assume one continuous document: Wolf's 19,000 is 2.4 × (2,046 +
  3 × 1,982) tokens (`catalog.py`).
- The guard treats **each string as its own document** with at least one window, and counts
  them all against `max_windows` (`windows.plan_windows`, `scoring.aggregate`).

So the cap limits the number of strings, not the length. `read_file` has 25 strings in about 170
characters and needs 25 windows against a cap of 4.

## 1. One call is one document

**Decision.** The guard joins a call's strings in order with one newline and windows the joined
text as a single document. The join is a pure function in `guard/windows.py`, called by
`score_texts`. `_metadata_texts` and `_texts` keep returning every string.

Reasons:

- **Coverage.** Every character of every string is in the document, so nothing can be dropped
  and the cap is reached only by length.
- **It is the publishers' method.** Document → windows → the profile's aggregation. The maximum
  over separate strings was the proxy's own addition and was never measured.
- **Split injections.** Scored one by one, fragments spread over keys or blocks look harmless.
  Joined, they are adjacent.
- **Latency and memory.** One forward pass for a normal descriptor instead of one per string;
  the worst case stays `max_windows`.
- **Consistency.** The router and `ContentDigest.of_result` already join with a newline.
- **Single strings are unaffected.** A one-string call computes exactly what it does today.

Rejected:

- **A higher or per-category cap.** It keeps scoring bare keywords such as `type` alone, which
  the models were not measured on, and it changes a validated profile.
- **Packing tokens into shared windows.** Same result as the join, with more code.
- **Joining in the pipeline.** The guard contract would keep the trap for the next caller, and
  the pipeline has no versioned identity with which to retire stored records.

**Cost.** A short injection inside a long benign descriptor is scored together with the benign
text. Results already work this way (the 7,920-character benchmark result is one window), and an
attacker can already pad inside a single string. For descriptors the effect is unmeasured;
section 5 adds a check.

**Key order.** `ToolDescriptor.fingerprint()` ignores schema key order, but `_metadata_texts`
walks keys in the order served. A joined document depends on order, so a server could pass
inspection in one order and later serve another under the same fingerprint and stored record.
Decision: walk object keys in sorted order (lists keep theirs), so the score depends only on
what the fingerprint covers. Residual risk: the agent reads the served order, as with pins.
Closing that means forwarding schemas in canonical order, a transport change for P3-07 to judge.

**Cache and determinism.** `candidate_cache_key` stays as it is. Inspection records persist,
and a descriptor with at most four strings could pass under the old scoring, so the registry's
`config_id` gains an input-assembly version. Old records are ignored and those tools are
inspected once more.

## 2. The bound for long inputs

`max_windows` stays, with the same values. It now bounds the length of the joined document,
which was its purpose. Beyond it, `complete=False` and withholding with
`guard.coverage_incomplete` stay correct.

Both categories use the same rule. They differ only before the guard: results are cut to the
character budget by the transport; descriptors are never cut.

One correction: a descriptor over the window cap now ends as `inspection_failed` and is inferred
again on every listing. The outcome cannot change, so it becomes `incomplete`
(`guard.tool_incomplete`), as plan §4.9 says for over-budget descriptors.

## 3. ADR-0009 and the profiles

A dated amendment to ADR-0009; no point is reversed.

- Point 2, "window size, overlap and special-token allowance, score transform, document
  aggregation": add that the document is the newline join of one call's strings.
- Point 8, "`tool_metadata` (every free-text metadata string, including schema fields)": add
  the fixed order (name, title, description, input schema, output schema; keys sorted).
- Point 14, "a candidate the guard cannot fully cover is withheld … descriptors are never
  truncated": add that cover means the window cap on the joined document, and that a descriptor
  over it is `incomplete`.
- Point 16, "keyed by fingerprint and `config_id`": `config_id` now includes the assembly
  version.

**Profiles.** No field changes and no version bump. The validation reports and the
numerical-fidelity evidence stand, because they score single strings. Only the `config_id`
strings change; they already differ between the validation reports and the pilot files.

## 4. Tests that would have caught it

- **Real planner, fake model.** A `LocalGuard` over a fake backend (one token per word, scores
  by marker) with each catalog profile's real `WindowSpec`. These fail on today's code:
  - a 25-string descriptor passes, and a result with six short blocks is released;
  - a marker split across two strings is flagged;
  - a joined document over the cap gives `complete=False`: the result is withheld and the
    descriptor is `incomplete`;
  - a schema with reordered keys yields the same classified text.
- **Stdio integration** (existing `integration` marker, in CI): the same guard against the
  `benign` and `injected_result` fixture servers; all benign tools are listed and callable.
  `StubGuard` and `FakeGuard` stay for control-flow tests only.
- **Opt-in real model through the transport:** markers `integration` and `model`, environment
  variable `MCP_GUARD_TRANSPORT_MODELS=1`, validated profiles only, never in CI. It asserts
  coverage, not scores: every `tools_checked` event is `passed` or `flagged`, and a six-block
  short result has no `guard.coverage_incomplete`. A separate test asserts the four `benign.py`
  tools are listed; a failure there stops the smoke run and is not a reason to tune.

## 5. Pilot evidence

All 160 pilot examples are one string of at most 125 characters, and the runner called
`guard.classify` directly. Of the 80 metadata examples, 67 are a bare description and 13 a
compact JSON descriptor in one string. The pilot never ran descriptor assembly or multi-block
results.

The docs must state:

- the pilot rates describe single short strings, not assembled descriptors;
- detection of an injection inside a full descriptor is unmeasured;
- before P3-09, guard modes with a real model hid every realistic tool, and the P3-04 fixture
  comparison used `StubGuard`.

**No pilot step is re-run.** Single-string scoring is unchanged, so the pilot numbers stand.
The held-out split is not run through assembly: that would be a second look used to judge a
design.

**New check, calibration material only, frozen thresholds.** Each of the 40 calibration
metadata examples becomes the description of the `read_file` descriptor and is scored through
`_metadata_texts` and the real guard, together with the fixture servers' own descriptors. Rule
set now: if a benign fixture descriptor is flagged, or Wolf flags at least five fewer of the 20
malicious examples than unwrapped (18), the design returns to a design call. The named fallback
is to also score the description alone, as a second call. Nothing changes automatically.

## Owner decisions

1. One call = one document, joined by a newline in the guard: yes / no.
2. Sorted key order for descriptor strings, with the stated residual risk: yes / no.
3. Assembly version in `config_id` (old inspection records are re-inspected): yes / no.
4. `max_windows` unchanged; a descriptor over the cap is reported as `incomplete`: yes / no.
5. ADR-0009 amendment (points 2, 8, 14, 16), no profile version bump: yes / no.
6. Calibration-only assembly check with its rule; no held-out re-run: yes / no.

## Files and tests a worker would change

- `guard/windows.py`: join function, assembly version. `guard/runtime.py`: `score_texts` joins.
  `guard/registry.py`: assembly version in `config_id`.
- `guard/scoring.py`, `guard/stub.py`, `core/protocols.py` (`Guard.classify`, `GuardResult`):
  docstrings; `StubGuard` reports one window.
- `pipeline.py`: sorted keys in `_metadata_texts`; coverage-incomplete descriptor → `INCOMPLETE`.
- Unit tests: `tests/unit/guard/test_guard_{windows,runtime,registry,stub}.py`;
  `tests/unit/fakes.py` (the planning guard); `tests/unit/test_pipeline_guard_listing.py` (the
  `incomplete` case at line 423 changes); `tests/unit/test_pipeline_guard_results.py`.
- Integration: `tests/integration/transport/test_proxy_guard_modes.py`; new
  `tests/integration/transport/test_proxy_real_guard.py`; a six-block tool in
  `tests/fixtures/servers/result_blocks.py` if none exists.
- Docs: ADR-0009; `docs/plans/phase-3.md` (§4.9, §4.12, approval record); `docs/guard.md`
  (§8.3, §11, §14.8); `docs/research/phase-3/pilot/README.md`.
