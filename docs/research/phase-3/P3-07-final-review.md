# P3-07: final Phase 3 review

- **Reviewed:** branch `phase-3/final-candidate` at `a090693` against `main`
  (`git diff main...HEAD`: 177 commits, 138 files).
- **Date:** 2026-11-16. Read-only: nothing was edited, staged, committed or run. No model, pilot,
  proxy or test suite was run for this review; test results quoted below are the orchestrator's.
- **Ground truth:** `docs/project-brief.md` (C, D, H), `docs/plans/phase-3.md` (§3, §4, §7, §8,
  approval record), `AGENTS.md`.

## 1. Verdict

**GREENLIGHT WITH FIXES.**

No CRITICAL or MAJOR finding. 7 MINOR and 8 OPTIONAL findings; none blocks the fast-forward of
`phase-3/integration` to this head. The MINOR findings should be fixed in P3-08 before the pull
requests are opened. Finding 1 (documentation of the assembly check) is the most important one,
because it concerns honesty of the operator guide.

The fail-closed design holds in the code I read. I found no path that releases a result or lists
a tool without a complete, valid inspection, and no path where the guard or taint lowers a
verdict.

## 2. Findings

### What was checked and found sound

- **Guard failures withhold.** Load failure, inference error, busy queue, timeout, invalid
  output and incomplete coverage all become a fixed `BLOCK` reason (`pipeline.py`,
  `_classify_all`, `_wait_ready`, `_validated_guard_result`). An exception inside the pipeline
  becomes `_internal_error`, never `ALLOW`.
- **Verdicts only go up.** Guard and taint decisions are combined only through
  `merge_decisions`. Taint only adds `ESCALATE` to an `ALLOW` (`pipeline.py:676-693`). A policy
  `BLOCK` at listing skips inspection and exemption (`pipeline.py:1184`).
- **Released text equals classified text.** The transport selects the candidate, marks and
  rebuilds the reply from that candidate only, then calls `check_result` once and returns the
  prebuilt reply only on `ALLOW` (`transport/server_side.py:327-458`,
  `transport/mapping.py` `guarded_client_result`). `structuredContent` and `_meta` are never
  copied in guard modes.
- **Quarantine forwards nothing.** Every non-`ALLOW` outcome returns one of three constant
  texts (`mapping.guard_blocked_result`).
- **Hidden means not callable.** `_call_tool_state` defaults to `awaiting_inspection`; every
  state except `passed` and `exempted` blocks the call by name.
- **Telemetry.** Events carry digests, scores, fixed reason codes and states; no text field.
  Log lines carry exception type names or reason codes only.
- **No implicit download.** The only network path is `guard download` with
  `--accept-license`. Loading is local-files-only, safetensors only, `trust_remote_code=False`.
  The pilot children set `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`.
- **Measured stack.** `open_guard` refuses candidates, unknown profiles, missing files and any
  environment outside the registry pins before the upstream starts (`cli.py` `run`, exit 2).
- **Policy `ALLOW` always has an impact.** `unknown_tool` accepts only `escalate` or `block`
  (`policy/model.py:30`), so the taint test `decision.impact in taint_impacts` cannot be
  bypassed by a rule-less tool in Phase 3.
- **Rules 7 and 8.** No product brand, no machine-specific absolute path, no secret and no AI
  attribution trailer in the 177 commits or the changed files.

### MINOR

**1. The docs call the assembly check and the smoke run "planned", and do not state the
check's results.** (docs; observation d)

- `docs/guard.md:776-778`: "A calibration-only assembly check … is planned".
- `docs/guard.md:769-770`: "that manual run is planned separately".
- `docs/research/phase-3/pilot/README.md:154-155`: "no result is recorded here yet".
- `docs/traceability.md:14` says the opposite: the check was "observed passing on the measured
  stack (2026-11-16)".
- `docs/plans/phase-3.md:805-812` records that both ran on 2026-11-16, with output in
  `artifacts/phase3/p3-09/`, which is untracked.

Failure scenario: an operator reads the guide and learns that the effect of descriptor assembly
is unmeasured, while the project holds a measurement that is not favourable in every respect.
Wrapped in a full descriptor, Wolf flagged 16 of 20 malicious calibration examples against 18
bare, and Horizon 18 against 20. Wrapped benign examples were flagged 1 of 20 by Wolf and 5 of
20 by Horizon, against 0 of 20 and 2 of 20 bare in the pilot (`docs/guard.md:581`, `:609`). A
flagged benign descriptor is a hidden tool. "Observed passing" in the traceability matrix also
says more than "the pre-set rule was not triggered".

Fix:

- State in `docs/guard.md` §14.8 and in the pilot README that the check ran, with all four
  counts per profile, the 0 of 7 fixture descriptors, and the verdict in the rule's own words
  ("rule not triggered").
- Label it: calibration split only, 20 examples per group, one wrapper descriptor
  (`read_file`), provisional, no held-out run.
- Keep the sentence that detection inside a full descriptor is otherwise unmeasured.
- Replace "planned" for the smoke run with a pointer to the plan's record and its limits.
- Commit the check's `.json` and `.txt` output next to the pilot files, with SHA-256, or cite
  it by commit. I could not read that output, so the 1/20 and 5/20 figures here come from the
  task brief, not from a file I saw.
- Change "observed passing" in `docs/traceability.md` to "rule not triggered" with the counts.

**2. `tools/list_changed` is sent once per completed inspection, not once per batch.**
(pipeline, transport, docs)

- `pipeline.py:1147-1152` sets the event on every deferred completion.
- `transport/server_side.py:190-196` forwards one notification per wake.
- `docs/guard.md:451-452`, `docs/architecture/overview.md` §9 and plan §3.3 say "one coalesced"
  notification.

Failure scenario: six tools miss the listing deadline while the model loads. Inspections then
complete one after another on the single guard thread. The client can receive up to six
notifications and re-list up to six times; each re-list waits on the inspections still running
and emits a full set of `tools_checked` events. Nothing is released early, so this is noise and
load, not a safety problem. `test_inspections_missing_the_deadline_await_then_notify_once`
gathers all tasks before it looks at the event, so it cannot see this.

Fix, either:

- remember that a current inspection completed, and set the event only when no deferred
  inspection is left; or
- keep the behaviour and correct the three documents ("at least one notification; completions
  that coincide are coalesced").

The first changes when tools become visible, so it is a small design call for the owner.

**3. One inspection is reported as `inspected` twice.** (pipeline; observation b)

`pipeline.py:1123-1153` and `pipeline.py:1199-1231`. A key deferred by the first listing emits
its own event when its task ends. If a re-listing is waiting on the same task
(`asyncio.wait`, line 1197), its loop then emits a second event from the same telemetry object,
still marked `inspected` (only `guard_invocations` was zeroed).

Failure scenario: counting `inspection == "inspected"` events gives more inspections than the
guard ran, which will distort the Phase 6 tables.

Fix: after the deferred event is emitted for a `passed` or `flagged` result, set that
telemetry's `inspection` to `cache_hit` and clear both latency fields, as
`_begin_tool_inspection` does at lines 1013-1015. Add a test: list, re-list while the task is
held, release, and assert one `inspected` and one `cache_hit` event.

**4. Router reason codes are duplicated in `result_checked` events.** (pipeline; observation a)

`pipeline.py:1326`. In `adaptive` mode the router is asked once per category (`tool_result`,
`structured`) and each answer's reasons are appended without removing repeats.

Failure scenario: a result with text and appended structured output carries `router.default`
twice; reason-code counts in later analysis are inflated.

Fix: keep the first occurrence of each code (`dict.fromkeys`) when the event's reason codes
are built, and assert uniqueness in `test_one_event_per_result_and_no_text_in_telemetry`.

**5. `pytest.skip` inside the proxied block is reported as a task-group error.** (tests,
transport; observation c)

`tests/integration/transport/test_proxy_real_guard.py:225`. The harness wraps the session in
`anyio.create_task_group()` (`tests/unit/transport/transport_harness.py:440`). anyio 4.16
wraps any exception that leaves the block in an exception group, so pytest sees "unhandled
errors in a TaskGroup" instead of a skip with its reason.

Failure scenario: Horizon flags the `read` descriptor (a score, not a coverage failure) and
the opt-in run shows a failure. The plan records this case as "skipped".

Fix: decide inside the block, skip outside it. Store the reason in a variable, leave the
`async with`, then call `pytest.skip`.

**6. A result that is partly exempted is reported as fully inspected.** (pipeline, docs)

`pipeline.py:1327-1328` and `:1346`. In `adaptive` mode with a source exemption, one category
can match an indicator row (guard runs) while the other reaches row 5 (skipped).

Failure scenario: text with a URL from a `send` tool is scored and passes; the appended
structured output is skipped and released unclassified. The event says
`inspection: inspected` and `guard.passed`. `docs/guard.md` §7.2 says exempted content is
recorded as `not_inspected` with `guard.source_exempted`. The operator did choose the
exemption, so nothing is released against policy; the record is what is wrong.

Fix: add `guard.source_exempted` to the decision whenever any category was skipped, and say in
§7.2 that `inspection` describes the categories that were scored.

**7. ADR-0008 and ADR-0009 still say "Proposed".** (docs)

- `docs/decisions/0008-adaptive-router.md:3`: "accepted when P3-02 lands". P3-02 merged
  (`1e84eef`).
- `docs/decisions/0009-local-guard.md:3-5`: "this text awaits the owner's review". Plan
  revision 3 was approved on 2026-11-15 and the ADR was amended on 2026-11-16.
- `docs/architecture/overview.md` lists both as "(Proposed)".

Failure scenario: a reader cannot tell whether the implemented design is accepted. The status
is the owner's to set; I report the mismatch and do not change it.

Fix: with the owner's word, mark both Accepted with the date, or state what is still open.

### OPTIONAL

**8. The router's mid-confidence floor is not re-applied on a cache hit.** (pipeline)
`pipeline.py:1319-1322`. A repeat of content that first got `guard.mid_confidence` through a
strong indicator is reported as `guard.passed`. Taint is sticky and was already set by the
first occurrence, so authorization is unaffected. ADR-0009 point 15 says every hit re-applies
thresholds, policy and taint. Fix: store the escalation flag with the cached score.

**9. Pending-call entries are not removed on two failure paths.** (transport)
`transport/server_side.py:393` and `:422` call `record_transport_block` without `call_id`
(`pipeline.py:886-887`). Entries stay until the 4,096-entry bound evicts them. No effect on
decisions. Fix: pass the call ID.

**10. An over-cap document still runs inference.** (guard) `guard/runtime.py:100-104` scores
the kept windows although the result is always withheld. Fix: return the incomplete result
before the forward passes.

**11. Only registered files in the model directory are hashed.** (guard) The directory is
handed to the loader after the hash check (`guard/loading.py:45-47`); an extra file, or a file
swapped between check and load, is not caught. This needs local write access to a proxy-owned
directory, which is outside the threat model. Fix, if wanted: refuse a directory that holds
unregistered files.

**12. State keyed by descriptor fingerprint is never evicted.** (pipeline) `_tool_states`,
`_tool_telemetry` and the persistent record file grow with every distinct fingerprint
inspected. Whether an upstream can drive this depends on the policy defaults for new and
changed tools. Fix: drop state for fingerprints that are no longer current.

**13. Plan and overview text not yet updated.** (docs) The design listed plan §4.9 and §4.12
for the P3-09 wording; only the approval record has it (`docs/plans/phase-3.md:422-428`,
`:509-510`). `README.md` and `docs/architecture/overview.md` name `phase-3/integration` as the
place of the work; update them at the merge.

**14. Schema key order (the design left this for P3-07 to judge).** (transport, docs) The
guard reads schema keys in sorted order; the agent reads the served order. A server can
arrange text across keys so that it reads differently in the two orders. The same gap exists
for pins, and the old per-string scoring was no better. My judgement: not a Phase 3 blocker.
Forwarding schemas in canonical order changes the transport contract (ADR-0006), so it is a
separate design call. Fix now: add one line to `docs/guard.md` §13 and plan §8; §11 already
mentions it.

**15. Property-test coverage of "the guard never lowers a verdict".** (tests) One Hypothesis
test covers it for calls (`tests/unit/test_pipeline_guard_taint.py:175-190`). Listing and
result paths have example tests only. The code is monotone by construction. Fix: one small
property test over policy verdict, guard score and mode for `check_tools`.

## 3. Exit criteria (plan §7)

CI has not run on this branch (P3-08). "Local" means the orchestrator's run on `a090693`:
2,256 passed, 13 skipped, on Windows with Python 3.12 and 3.11.18. Linux and Python 3.13 have
not executed this code.

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | CI passes without torch and models; `StubGuard` and fake logits | partly | Local only. `.github/workflows/ci.yml` runs `uv sync --locked` without the extra; `tests/unit/guard/test_guard_imports.py`; `test_guard_scoring.py`; `model` tests skip. CI evidence pending. |
| 2 | No download without consent; static doctor read-only | met | `tests/unit/test_cli_guard.py:120`, `:177`; `tests/unit/guard/test_guard_download.py:65`; `test_guard_doctor.py:77`. |
| 3 | Refuse to start on missing artifacts, unregistered combinations, other environments | met | `tests/unit/guard/test_guard_loading.py:119-141`; `test_guard_promotion.py:226-242`; `test_guard_registry.py:81-175`; `cli.py` `run` exits 2 before the upstream. |
| 4 | Guard never turns `BLOCK` into `ALLOW`; taint never lowers a verdict (property tests) | met, thin | `tests/unit/test_pipeline_guard_taint.py:175` (Hypothesis); `test_pipeline_guard_listing.py:277`. See finding 15. |
| 5 | One event per result; both digests and coverage; no raw content | met | `tests/unit/test_pipeline_guard_results.py:343`, `:630`; `tests/unit/transport/test_transport_guard.py:213`, `:278`, `:300`. Findings 3, 4 and 6 concern event contents, not the count per result. |
| 6 | Released equals classified (truncation tests) | met | `tests/unit/transport/test_transport_guard.py:70`; `tests/integration/transport/test_proxy_guard_modes.py:191`; `tests/unit/test_marking_guard.py`. |
| 7 | Quarantine forwards no upstream block | met | `tests/unit/transport/test_transport_guard.py:178`, `:110`. |
| 8 | Descriptors without a valid passing record are hidden and not callable | met | `tests/unit/test_pipeline_guard_listing.py:93`, `:154`, `:188`, `:215`, `:263`. |
| 9 | Timeouts and failures withhold; nothing released after a timeout | met | `tests/unit/test_pipeline_guard_results.py:419`; `test_pipeline_guard_deadlines.py:67`; `tests/unit/transport/test_transport_guard_deadlines.py:97`; `test_proxy_guard_modes.py:223`, `:246`. |
| 10 | `adaptive` and `always` counts reported; same blocking; savings as measured | met | `test_proxy_guard_modes.py:136` (two guard result calls, two cache hits, no skip in each mode); docs report zero savings. |
| 11 | Pilot report, provisional, PG2 observation-only | met | `docs/guard.md` §14; `docs/research/phase-3/pilot/`. Spot-checked against `test-frozen.txt`, `calibration-defaults.txt`, `benchmark.txt` and `frozen-thresholds.json`: every number I compared matches. Finding 1 concerns the later assembly check, not the pilot. |
| 12 | Existing `none` and `deterministic` tests pass unchanged | met, with expected edits | Three existing test files changed: the help text and "adaptive is refused" in `tests/unit/test_cli.py`, the mode table and two new note codes in `tests/unit/test_core_structured.py`, and guard parameters in the transport harness. No `none` or `deterministic` assertion was weakened. |

### P3-09i against the signed-off design

| Decision | Status | Where |
|---|---|---|
| 1. One call is one document, joined by a newline in the guard | implemented | `guard/windows.py:84-88`; `guard/runtime.py:96-100`; `test_guard_runtime.py:379-403` |
| 2. Sorted key order for descriptor strings | implemented | `pipeline.py:249-275`; `test_pipeline_guard_listing.py:581` |
| 3. Assembly version in `config_id` | implemented | `guard/windows.py:41`; `guard/registry.py`; `test_guard_registry.py:215` |
| 4. `max_windows` unchanged; over-cap descriptor is `incomplete` | implemented | `pipeline.py:1113-1116`; `test_pipeline_guard_listing.py:561` |
| 5. ADR-0009 amendment, points 2, 8, 14, 16; no profile bump | implemented | `docs/decisions/0009-local-guard.md:94-130`; `test_guard_profiles.py:32` |
| 6. Calibration-only assembly check with its rule; no held-out run | implemented; results undocumented | `scripts/phase3_pilot/assembly_check.py`; refuses other splits (`:131`, `:290`); finding 1 |

The coordinator's clarifications are in the code: clause 1 applies to every profile run, the
baseline is Wolf's bare count measured in the same run, a baseline other than 18 gives
"baseline mismatch, no verdict", Horizon's wrapped counts are informational, and an incomplete
classification gives no verdict. The design's test list is covered, including the planning
guard over a fake backend and the opt-in real-model transport test.

## 4. Orchestrator observations

| | Observation | Result | Reason |
|---|---|---|---|
| a | Duplicated router reason codes | **confirmed**, cosmetic | One router call per category, reasons appended without removing repeats (`pipeline.py:1326`). Finding 4. |
| b | Re-listing reports `inspected` where `cache_hit` is expected | **confirmed** | The re-listing waits on an inspection the first listing deferred; that inspection is then reported by its deferred event and again by the re-listing, both `inspected`. No second guard call happens. It shows up because of finding 2. Finding 3. |
| c | `pytest.skip` shows as a task-group error | **confirmed** | The skip is raised inside an anyio task group, which wraps it in an exception group. Finding 5. |
| d | Wrapped benign examples flagged 1/20 and 5/20 | **confirmed: the docs must state it** | The guide still says the check is planned. The bare pilot rates were 0/20 and 2/20. Finding 1. |

## 5. Proposed PR stack for P3-08

Each pull request carries files in their final state, with the P3-09 fix and the review fixes
folded in, so no PR replays a known bug. Sizes are changed lines from
`git diff --numstat main...HEAD`. I did not run anything, so P3-08 must run format, Ruff, mypy
and pytest at the tip of each PR before opening it.

Constraints that fix the order:

- `--strict-markers` is on: the `model` marker in `pyproject.toml` must land with or before
  the first `model`-marked test (PR 6).
- `test_guard_promotion.py` and the registry cite the validation reports, so those reports
  land first (PR 3).
- `guard/__init__.py` re-exports the whole package, so it grows across PRs 4 to 7.
- `pipeline.py` (1,083 lines) and `cli.py` must be split by hunk; follow the P3-03 commit
  boundaries.
- The protocol changes in PR 2 need the small `pipeline.py` edits that keep `main`'s code
  type-correct.

| PR | Content | Lines |
|---|---|---|
| 1 | Plan and rules: `docs/plans/phase-3.md`, roadmap status, `AGENTS.md` | 942 |
| 2 | Contract: `core/*`, `policy/model.py`, ADR-0008, ADR-0009, `test_core_guard_types.py`, `test_core_structured.py`, `policy/test_guard_section.py` | about 950 |
| 3 | Docs-only evidence: four validation reports, PG2 identity record, numerical-fidelity README and summary, research README | 1,621 |
| 4 | Guard, pure parts: `profiles.py`, `catalog.py`, `windows.py`, `scoring.py` and their tests | 1,183 |
| 5 | Guard, identity: `environment.py`, `registry.py`, `artifacts.py` and their tests | 1,129 |
| 6 | Guard runtime: `runtime.py`, `stub.py`, `guard_fakes.py`, `test_guard_runtime.py`, `test_guard_stub.py` | 1,044 |
| 7 | Guard loading and the extra: `transformers_backend.py`, `loading.py`, `probes.py`, `guard/__init__.py`, `pyproject.toml` (extra, marker), `uv.lock`, `test_guard_loading.py`, `test_guard_imports.py`, `test_guard_model.py` | 641 + 871 lock |
| 8 | Guard commands as modules: `download.py`, `doctor.py`, `validate.py` and their tests | 918 |
| 9 | Router detectors: `normalize.py`, `indicators.py`, `test_router_indicators.py`, `test_router_scan.py` | 1,178 |
| 10 | Router table and inspection store: `table.py`, `router/__init__.py`, `policy/inspections.py`, `test_router_table.py`, `test_inspections.py` | 806 |
| 11 | Pipeline, result path: guard hunks of `check_result`, cache, bands, deadlines; `tests/unit/fakes.py`; contract, cache and deadline tests | about 1,060 |
| 12 | Pipeline, taint: `check_call` hunks; `test_pipeline_guard_results.py`, `test_pipeline_guard_taint.py` | about 950 |
| 13 | Pipeline, listing: metadata inspection hunks; `test_pipeline_guard_listing.py` | about 1,100 |
| 14 | Marking and transport: `marking.py`, `transport/*`, harness, `test_marking_guard.py`, `test_transport_guard.py`, `test_transport_guard_deadlines.py` | 1,055 |
| 15 | CLI: `cli.py`, `test_cli.py`, `test_cli_guard.py`, `test_guard_promotion.py` | 840 |
| 16 | Integration: `test_proxy_guard_modes.py`, `test_proxy_real_guard.py`, fixture server `guard_pilot.py` | 721 |
| 17 | Pilot corpus: `corpus.py`, `metrics.py`, package files, `tests/fixtures/guard_pilot/`, `test_corpus.py`, `test_metrics.py`, `conftest.py` | 818 |
| 18 | Pilot runner: `experiment.py`, `measurement.py`, `cli.py`, `guard_pilot.py`, `guard_benchmark.py`, `test_experiment.py`, `test_loading.py` | 983 |
| 19 | Pilot observation and reporting: `observation.py`, `test_observation.py`, `test_category_reporting.py`, `test_model_availability.py`, `test_guard_pilot_models.py` | 800 |
| 20 | Assembly check: `assembly_check.py`, `test_assembly_check.py` | 590 |
| 21 | Operator docs: `docs/guard.md`, `README.md`, `docs/architecture/overview.md`, `docs/traceability.md`, P3-09 design | about 1,130 |
| 22 | Docs-only pilot evidence: `docs/research/phase-3/pilot/` and the assembly-check output from finding 1 | about 21,900 |
| 23 | Docs-only worklogs: `docs/worklogs/phase-3/` | 3,197 |
| 24 | Docs-only proposals: `docs/product-ideas.md`, PX-01, PX-02 (input for later phases, not a Phase 3 deliverable) | 767 |

PRs 9 and 10 depend only on PR 2 and can be reviewed in parallel with PRs 4 to 8. PR 21 links
to files in PR 22, so open them together or check that links resolve.

Where the fixes go: findings 2, 3, 4, 6, 8 and 12 in PRs 11 to 13; finding 9 in PR 14;
finding 5 in PR 16; findings 10 and 11 in PRs 6 and 7; findings 1, 7, 13 and 14 in PRs 1, 2,
21 and 22; finding 15 in PR 13.

## 6. What was not reviewed, and why

- **Nothing was executed.** The brief forbids running tests, models, the pilot or the proxy.
  Every statement about behaviour comes from reading code and tests.
- **Linux and Python 3.13.** The suites ran on Windows only. Portability was checked by
  reading (`pathlib` use, the `resource` and `/proc/cpuinfo` branches in
  `scripts/phase3_pilot/measurement.py`); CI will be the first real run.
- **The assembly-check output and the smoke-run transcript.** Both are untracked and not in
  this worktree. Their numbers are quoted from the plan and the task brief.
- **MCP SDK internals.** Taint is checked "immediately before dispatch" on the assumption that
  the SDK does not suspend between entering `call_tool` and its first write. The proxy side has
  a test (`test_transport_guard.py:369`); I did not read the installed SDK source.
- **The large evidence files line by line.** `calibration-defaults.json`, `test-frozen.json`
  and `benchmark.json` (about 21,000 lines) were spot-checked through their `.txt` summaries.
  The validation reports and the numerical-fidelity record were not re-derived.
- **`uv.lock`.** Generated; not read.
- **Worklogs and the PX proposals.** Skimmed for rule 7 and rule 8 only (pattern search). They
  are records and later-phase input, not Phase 3 behaviour.
- **Model quality.** Detection quality is the pilot's subject and stays provisional until
  Phase 6. The owner's sign-offs were taken as decided.
- **Real MCP client configurations.** Never read, as required.
