# P6-07b follow-up: deterministic readiness deadline regression

Date: 2026-11-30. Worker: owner-authorized GPT-6.1 Sol, effort high; review/design
owner: Astra orchestrator. Branch `syedukkashah/p6-readiness-test`, base `704d805`.

## Evidence and source review

The adapter's exact-base CI run at `3bc9067436506f132866ae863d3ab6b4b323eb69`
failed Linux Python 3.12 at
`test_guard_readiness_uses_only_time_remaining_after_receive`. The supplied
`test-3.12.log` records `readiness_wait_ms=177.38510700019106` against the test's
`< 150` assertion: `1 failed, 4794 passed, 58 skipped in 492.20s (0:08:12)`.
The preceding assertions for `BLOCK` and `guard.deadline` passed.

Source review found no demonstrated product bug:

- `DefensePipeline.check_call` preserves the supplied receive timestamp in its pending call.
- `request_budget` subtracts both receive-time age and `delivery_margin_s` from the request
  deadline; `_budget` selects this remaining budget for readiness.
- `_wait_ready` passes that budget to `asyncio.wait_for`, translates its `TimeoutError` to
  `guard.deadline`, and records elapsed readiness time in `finally`.
- `_inspect_result` returns the blocked decision before result classification on readiness
  failure; `check_result` selects the delivery digest and emits the result event.

An elapsed-time ceiling measures scheduler performance, not the timeout argument. Timeout
handling can run late, so a delayed fail-closed response can exceed 150 ms while retaining
the security behavior. The historical CI scheduler state was not captured: scheduling delay
is consistent with the evidence, not a separately measured cause of that particular run.
There was no blind retry of that CI run.

## Patch and acceptance criteria

Only `tests/unit/test_pipeline_guard_deadlines.py` and this worklog changed. Product files
were read only. The local setup helper accepts a delivery margin; other callers retain zero.
The readiness regression now covers four combinations:

| Delivery margin | Readiness budget after 30 ms receive-time age | Simulated elapsed readiness |
|---|---|---|
| 0 ms | 20 ms | 20 ms / 180 ms |
| 5 ms | 15 ms | 20 ms / 180 ms |

The test replaces the pipeline module's `time` reference with a controlled monotonic and
performance clock. It never changes the shared `time.monotonic` function or the event-loop
clock. After real listing/setup, it replaces only the pipeline module's `asyncio` reference
with a readiness timeout spy. The spy captures the real pipeline-computed timeout, delegates
the received coroutine to real `asyncio.wait_for(..., timeout=0)` to cancel it and raise
`TimeoutError` without a scheduling race, and advances the pipeline clock to model timeout
delivery. The budget calculation and timeout-reason selection remain production code.

Every case asserts exactly one captured budget (within floating-point tolerance), `BLOCK`,
`guard.deadline`, unchanged guard calls, zero result guard invocations, selection of only the
blocked reply, one result event, and the fixed blocked delivery digest. Readiness telemetry
must be present, nonnegative, and equal the simulated elapsed time, including the 180 ms
overshoot that would fail the old 150 ms ceiling. Existing real-time readiness and inference
timeout tests in `test_pipeline_guard_results.py` remain and passed.

## Negative controls

A throwaway scratch harness recompiled one method at a time **in memory**, using the live
pipeline module globals, then ran only the four readiness cases. No product source was
written. Each control ran in a separate process and required pytest exit 1:

| Mutation | Observed assertion failure | Real pytest output |
|---|---|---|
| Ignore supplied receive timestamp in `check_call` | 50 ms / 45 ms received instead of 20 ms / 15 ms | `4 failed, 10 deselected in 0.84s` |
| Replace readiness budget with a fresh full request timeout | 50 ms received instead of 20 ms / 15 ms | `4 failed, 10 deselected in 0.81s` |
| Omit delivery margin in `request_budget` | 20 ms received instead of 15 ms in both margin cases | `2 failed, 2 passed, 10 deselected in 0.83s` |

These expected failures establish that preserving only the blocked verdict cannot make the
new regression pass with an incorrect budget.

## Commands and real results

Checks used the already installed shared project environment, Python 3.12.6, with
`PYTHONPATH` set to this worktree's `src` and `PYTHONDONTWRITEBYTECODE=1` for pytest. In the
commands below, `python` denotes that interpreter; no dependency installation or sync ran.

```text
python -m pytest tests/unit/test_pipeline_guard_deadlines.py -q -p no:cacheprovider
14 passed in 3.01s

python -m pytest tests/unit/test_pipeline_guard_deadlines.py tests/unit/test_pipeline_guard_results.py tests/unit/test_pipeline_guard_cache.py tests/unit/test_pipeline_guard_contract.py tests/unit/test_pipeline_guard_listing.py tests/unit/test_pipeline_guard_taint.py tests/unit/guard/test_guard_stub.py -q -p no:cacheprovider
187 passed in 5.08s

python -m ruff format --check .
424 files already formatted

python -m ruff check .
All checks passed!

python -m mypy
Found 10 errors in 2 files (checked 109 source files)
```

Formatting initially reported this test file; the two indicated wrapping changes were
applied, and the format check above passed. Mypy exited 1: the shared environment lacks
`tomlkit` and its submodules, producing eight `import-not-found` errors in unchanged
`clients/display.py` and `clients/codex.py`, plus two consequent `no-any-return` errors
at lines 450 and 316 respectively. No dependency was installed and no unrelated source
was changed to suppress them. This is a validation limitation, not a passing type check.

## Deviations, blockers and handoff

No implementation-scope deviations; no product bug or architectural change demonstrated.
Full pytest, `ci_local`, model execution/downloads and live client configurations were not
run or accessed, as directed. No push, merge, rebase, force push or branch deletion.

The patch is ready for orchestrator review and propagation into the pending branches. The
adapter retains the single CI slot; CI and a complete-environment mypy check remain for
the coordinator. The missing local `tomlkit` dependency is the only check limitation.
The local task commit contains these two files and can be identified with
`git log --oneline 704d805..HEAD`; the exact commit is included in the worker completion.
