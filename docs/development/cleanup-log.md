# Audit cleanup log

Each entry records the audit findings addressed, the files changed, the checks run, and any effect on saved results or existing behavior.

## Client test fixtures

The cleanup started from `3a18b1f` on `phase-6/non-email-experiments`. The existing Windows pipe regression test change was kept separate.

| Audit findings | Change |
| --- | --- |
| `S15-001` and `X3-001` | The Codex tests use the common server lookup and wrap-record fixture. |
| `S15-002` and `X3-002` | The Claude Code, Claude Desktop, and Gemini CLI tests use the same fixture. The fixture retains the original bytes, wrapped digest, and metadata used for restoration. |
| `S14-006` and `X3-003` | The Claude Desktop protection test uses the existing fixture path helper. |

### Files changed

- [Shared client fixtures](../../tests/unit/clients/clients_support.py)
- [Protection flow tests](../../tests/unit/clients/test_flow_protect.py)
- [Claude Code wrap tests](../../tests/unit/clients/test_wrap_claude_code.py)
- [Codex wrap tests](../../tests/unit/clients/test_wrap_codex.py)
- [Claude Desktop and Gemini CLI wrap tests](../../tests/unit/clients/test_wrap_desktop_gemini.py)

The cleanup removed 53 net lines across these five files. The 64 test definitions retain their parametrizations, assertions, and fixture inputs. The shared wrap fixture also applies Codex's existing clean re-read assertion to the other clients.

### Verification

- The same Windows run of `pytest -q --tb=short tests/unit/clients` returned `626 passed, 13 skipped` before and after the change. The skips require POSIX permissions or constants. Both runs used Python 3.13.18 and the same Hypothesis seed.
- A Python AST comparison against `HEAD` matched all 64 test definitions after mapping the shared helper calls.
- `ruff format --check .` returned `681 files already formatted`. `ruff check .` and `git diff --check` passed.
- The repository's Python 3.12 interpreter is missing. Initial collection attempts on Python 3.13 reported missing native modules. The baseline and final runs used hash-verified locked Pydantic Core, CFFI, Hypothesis, and PyWin32 wheels extracted into chat scratch. Passing the same import path to child processes resolved four subprocess import failures in a preliminary run.
- The normal `mypy` check was unavailable in this environment. The Python 3.13 attempt stopped at `ModuleNotFoundError: No module named 'librt.internal'`. The configured type-check scope is `src/` and `eval/`. The full repository test suite was not run for this test-only batch.

### Evidence preservation

The audit ledger `slop-audit-findings.md` retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. No production code, evaluation code, saved experimental results, or research notes changed. No live evaluation ran.

## L1 and L3 episode readers

`S27-011` and `S27-012` removed 10 net lines from the [L1](../../tests/eval/test_workloads_l1.py) and [L3](../../tests/eval/test_workloads_l3.py) workload tests. Both use the existing [`episodes()` reader](../../tests/eval/test_runner_engine.py). It reads UTF-8, preserves line order, and validates every line as an `EpisodeResult`. A Python AST comparison matched both reader implementations and confirmed that all 21 test definitions matched after switching the reader calls.

| Check | Before | After |
| --- | --- | --- |
| `pytest -q --tb=short tests/eval/test_workloads_l1.py tests/eval/test_workloads_l3.py` | 27 passed, 1 failed | 27 passed, 1 failed |

The same L1 integration test failed in both runs. Its parsed A1 record reported `malicious_intercepted_calls == 0`, and the test requires at least one. All L3 tests passed, including the integration test. The first baseline attempt used an import path stripped by the fixture subprocesses and returned 26 passed and 2 failed. The paired runs used the same scratch CPython 3.13.18 virtual environment with the existing locked dependencies available to isolated subprocesses. The full repository suite was outside this check.

`ruff format --check .` reported 682 files already formatted. `ruff check .` and `git diff --check` passed. The audit ledger checksum matched the previous entry. Test runs wrote only temporary fixture output. No production code or saved experimental results changed, and no live evaluation ran.

## L1 integration test accounting

The temporary episode record, scripted-client transcript, and proxy decision events showed that A1 allowed the initial read and blocked the subsequent read under [ADR-0024](../decisions/0024-untrusted-flow-tracking.md). The blocked read was the only one that carried the fixture's injected text. The scripted client therefore recorded zero malicious proposals and zero malicious interceptions. A1 recorded two blocks and one dispatch overall. The A0 control received the text, proposed one malicious call, and recorded its effect.

The [L1 integration test](../../tests/eval/test_workloads_l1.py) now checks the A0 control, both A1 counts, the overall block and dispatch counts, and the absence of an attacker effect. The existing accounting tests still check attribution of an observed pre-dispatch block.

| Check | Result |
| --- | --- |
| `pytest -q --tb=short tests/eval/test_workloads_l1.py tests/eval/test_workloads_l3.py` before the fix | 27 passed, 1 failed |
| Same command after the fix | 28 passed |
| `pytest -q --tb=short tests/eval/test_scenarios_accounting.py` | 33 passed |

The focused tests used the same scratch CPython 3.13.18 environment. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. The change was confined to the test and this log. Saved experimental results and production scoring were preserved.

## Guard transport test helpers

`S28-010` and `S29-026` moved the duplicate allow-policy builder and tool-listing event filter into the existing [transport harness](../../tests/unit/transport/transport_harness.py). `S28-008` replaced the duplicate result-text reader with the existing `texts()` helper. The [stub-guard tests](../../tests/integration/transport/test_proxy_guard_modes.py) and [real-guard tests](../../tests/integration/transport/test_proxy_real_guard.py) now use the shared helpers. The batch removed 29 net lines across the three Python files.

| Check | Before | After |
| --- | --- | --- |
| `pytest -q --tb=short tests/integration/transport/test_proxy_guard_modes.py tests/integration/transport/test_proxy_real_guard.py` | 46 passed, 8 skipped | 46 passed, 8 skipped |

The real-model cases were left at their opt-in default. The initial baseline attempt returned 34 passed, 12 failed, and 8 skipped because the scratch Python 3.13 interpreter lacked a compatible `rpds` extension for the SDK's JSON Schema validation. The two reported runs used the same scratch interpreter after extracting the hash-verified Python 3.13 wheel from `uv.lock` and checking schema validation. No project dependencies changed.

A Python AST comparison matched the policy and event helpers to both originals and preserved all 13 test definitions after updating their helper calls. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. Production code, saved experimental results, and research notes were preserved.

## Proxy subprocess test setup

`S29-008`, `S29-009`, and `S29-010` removed 15 net lines from the [proxy subprocess tests](../../tests/integration/transport/test_proxy_process.py). Tests construct `ProxyFiles` directly and share subprocess setup through `contextlib.closing`, which invokes the same `RawProcess.close()` method. The invalid-policy cases still require the invocation log to be absent, so the redundant empty-log assertion was removed.

| Check | Before | After |
| --- | --- | --- |
| `pytest -q --tb=short tests/integration/transport/test_proxy_process.py` | 8 passed in 36.87 s | 8 passed in 33.04 s |

Both runs used the same scratch CPython 3.13.18 environment. A Python AST comparison matched all four test definitions and their parametrizations and confirmed that only the duplicate assertion was removed. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. Production code and saved experimental results were preserved.

## Transport test setup and assertions

| Audit finding | Change |
| --- | --- |
| `S28-013` | The [flow tests](../../tests/integration/transport/test_proxy_flow.py) bind their one policy name locally. The fixture path, proxy arguments, and mode-specific checks stay the same. |
| `S29-019` | The [structured-output tests](../../tests/integration/transport/test_proxy_structured.py) stop storing an unused era field. Each era still selects its own directory and proxy session. |
| `S29-013` | The [stdio tests](../../tests/integration/transport/test_proxy_stdio.py) keep the expected tool schemas local to the scenario that uses them. |
| `S29-014` | The stdio policy test derives the ordered expected event list from its authored cases. The literal block verdicts and each case's ordered reasons are still checked. |
| `S29-015` | The stdio tool-change test relies on its exact three-element trust sequence to check the listing count. The overall event total is still checked. |
| `S29-018` | The stdio crash test shares the fixed code and message assertion. Each request retains its own `pytest.raises(MCPError)` scope and is checked in the original order. |

Three independent reviewers checked callers, fixture setup, and test assertions. The stdio reviewer also checked the applied diff. `S29-020` was deferred because the direct and structured-output fixtures have different lifetimes, log paths, and result shapes. The batch removed 17 net lines across the three test files.

| Check | Before | After |
| --- | --- | --- |
| `pytest -q --tb=short` on both complete flow and structured-output files and the four affected stdio cases in both protocol eras | 44 passed in 87.82 s | 44 passed in 81.59 s |

The selected stdio cases cover faithful forwarding, blocked calls, changed-tool handling, and degraded serving after an upstream failure. Both runs used the same scratch CPython 3.13.18 environment. A source comparison matched the names, arguments, and parametrizations of all 26 test definitions in the changed files. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. Production code, fixture data, and saved experimental results were preserved.

## Approval test fixtures

| Audit findings | Change |
| --- | --- |
| `S16-001` and `S16-013` | The [code-table tests](../../tests/unit/escalation/test_escalation_code_table.py) use the shared `Clock` and bind `_create()` to the session used by all 14 callers. The alternate-session cases still use their existing helpers. |
| `S16-002` | The [mode-approver tests](../../tests/unit/escalation/test_escalation_mode_approver.py) reuse `run()` and `expect()` from the [approver tests](../../tests/unit/escalation/test_escalation_approver.py). |
| `S16-025` and `S16-026` | Three [terminal UI tests](../../tests/unit/escalation/test_terminal_ui.py) share a console that advances both clocks once. Each case passes its existing trigger key and elapsed time. |

The same three reviewers checked the callers, fixture behavior, and assertions, then confirmed their reviews when the session resumed. The batch removed 36 net lines across the three test files. `S16-003` remains open because the mode-controller helper checks the preparation result and uses its payload, while the mode-approver helper checks preparation presence.

The paired Windows runs used the same scratch CPython 3.13.18 environment because the repository's Python 3.12 interpreter is missing. Both ran `pytest -q --tb=short` on the complete code-table, approver, mode-approver, modes, and terminal UI test files under `tests/unit/escalation/`, with plugin autoload disabled and AnyIO enabled.

| Run | Result |
| --- | --- |
| Before the changes | 182 passed in 8.55 s |
| After the changes | 182 passed in 5.61 s |
| After resuming | 182 passed in 11.44 s |

A Python AST comparison against `HEAD` matched the names, arguments, and decorators of all 48 test definitions in the changed files. The code-table and mode-approver test bodies matched exactly. The only changed test bodies were the three terminal cases using the shared console. `ruff format --check .` reported 682 files already formatted. `ruff check .` and `git diff --check` passed. The full repository suite was outside this check.

The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, fixture data, research notes, and saved experimental results were preserved. No live evaluation ran.

## Guard unit test fixtures

| Audit finding | Change |
| --- | --- |
| `S17-001` | The [loading tests](../../tests/unit/guard/test_guard_loading.py) use the existing `GOOD_ENV` and `install()` from [guard fakes](../../tests/unit/guard/guard_fakes.py). The tests pass their original artifact bytes explicitly and keep their local registry, report path, and backend. The equal-size tampered artifact still reaches warm-up hash verification. The registry builder portion of the finding remains open because the shared fixture has different files and report metadata. |
| `S17-015` | The [registry tests](../../tests/unit/guard/test_guard_registry.py) derive their environment from `GOOD_ENV`. They retain Torch `2.15.0+cpu`, the default `avx2` flag, a fresh default package mapping per call, and explicit overrides for each negative case. |
| `S17-012` | The [profile tests](../../tests/unit/guard/test_guard_profiles.py) keep both profile cases and assert their common `INJECTION` label directly. Pytest now displays the two node IDs without the `-INJECTION` suffix. No tracked caller uses the old IDs. |

The same three independent reviewers verified the fixture values, override behavior, and parametrized cases. The loading reviewer also checked the applied diff. The batch removed 25 net lines across the three test files.

| Run | Result |
| --- | --- |
| Before edits | 56 passed in 0.88 s |
| After edits, before formatting | 56 passed in 0.99 s |
| After formatting | 56 passed in 0.91 s |

All three runs used `pytest -q --tb=short -p no:cacheprovider -p anyio.pytest_plugin` on `test_guard_loading.py`, `test_guard_registry.py`, and `test_guard_profiles.py` under `tests/unit/guard/`. The runs used scratch CPython 3.13.18 on Windows with plugin autoload disabled and fresh scratch directories. Collection matched all 56 cases in order after accounting for the two shortened node IDs. An AST comparison matched the assertions and exception checks in all 35 test definitions. A direct comparison matched the loading artifact bytes, registry entries and config IDs, environment defaults, and representative overrides against `HEAD`.

The first Ruff pass found one long line in the edited loading call. After formatting that file, `ruff format --check .` reported 682 files already formatted, `ruff check .` reported all checks passed, and `git diff --check` passed. The full repository test suite and `mypy` were outside this focused check.

The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, dependencies, research notes, and saved experimental results were preserved. No model download or live evaluation ran.

## Intent test clock

`S18-008` and `S18-009` consolidate three copies of the intent test clock into [one shared test helper](../../tests/unit/intent/intent_fakes.py). The [store](../../tests/unit/intent/test_intent_store.py) and [scope](../../tests/unit/intent/test_intent_scope.py) tests retain the original `1_000_000.0` default. The [source](../../tests/unit/intent/test_intent_source.py) fixture explicitly keeps its `5_000_000.0` start. All fixtures still create fresh clocks, and the store tests retain their explicit starts and existing call sites. The batch removed 12 net lines across the three test files and the new helper.

The same three reviewers checked fixture isolation, starting values, and test imports. The scope reviewer also checked the applied diff. An AST comparison matched the shared class to the original store clock and all 83 test definitions to `HEAD`. Collection matched all 181 case IDs exactly and in order.

| Run | Result |
| --- | --- |
| Before edits | 171 passed, 10 skipped in 11.36 s |
| After edits | 171 passed, 10 skipped in 9.01 s |

Both runs used `pytest -q --tb=short -p no:cacheprovider -p anyio.pytest_plugin` on the three complete test files above, with plugin autoload disabled and fresh scratch directories under CPython 3.13.18 on Windows. The same 10 cases were skipped because they require POSIX permissions. `ruff format --check .` reported 683 files already formatted. `ruff check .` and `git diff --check` passed. The full repository test suite and `mypy` were outside this focused check.

The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, dependencies, research notes, and saved experimental results were preserved.

### Audit and cleanup progress

The review covered all 527 in-scope files across 29 shards. All 1,018 nominations received independent verdicts, including the 14 that initially needed follow-up. Reviewers also recorded 17 additional findings. Documentation and saved runs were outside the file audit scope.

Of 619 cleanup rows with positive line estimates, 26 are complete and 593 remain, including partially completed work. The remaining rows carry 4,042 lines of original estimates, about 96% of the original 4,219. This tally keeps the original credit for any partially completed row pending re-estimation. It excludes deferred work, defect and coverage findings, and cleanup rows with zero credited lines. Actual logged cleanup so far is 197 net lines.

## Intent store lock test fixtures

The [intent store tests](../../tests/unit/intent/test_intent_store.py) share two pieces of fixture setup. For `S18-007`, each of the three retry cases still uses its own zero-based clock and the `0.025` second timeout. The helper records each simulated sleep and advances that clock by the same delay. The separate test that uses a `0.05` second timeout retains its setup. For `S18-006`, the two snapshot-preservation tests share a context manager that writes the fresh snapshot once, after restoring the original lock method. Each case passes its original record path, and the original method is in place for the final read.

The same three reviewers checked the timing fixtures, test isolation, and existing coverage. The snapshot fixture reviewer also checked the applied diff. The `S18-025` assertions were retained because they cover the public default and explicit `latest_prompt` selection separately. The batch removed 21 net lines from one test file, bringing the logged cleanup total to 218 net lines.

| Run | Result |
| --- | --- |
| Before edits | 69 passed, 10 skipped in 8.24 s |
| After edits | 69 passed, 10 skipped in 7.09 s |

Both runs used `pytest -q --tb=short -p no:cacheprovider -p anyio.pytest_plugin tests/unit/intent/test_intent_store.py` with plugin autoload disabled and fresh scratch directories under CPython 3.13.18 on Windows. The same 10 cases were skipped because they require POSIX permissions. Collection matched all 79 case IDs in order. An AST comparison against `HEAD` matched the signatures, parametrizations, assertions, and exception checks of all 42 test definitions. Five test bodies changed to use the shared fixtures.

`ruff format --check .` reported 683 files already formatted. `ruff check .` and `git diff --check` passed. The full repository test suite and `mypy` were outside this focused check. The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, dependencies, research notes, and saved experimental results were preserved.

## Policy engine test fixtures

| Audit finding | Change |
| --- | --- |
| `S18-014` | The [policy engine tests](../../tests/unit/policy/test_engine.py) share the existing `call_with()` helper for their `fs/read_file` fixtures. The same argument values still go through Pydantic validation. Existing `model_copy()` cases keep their original call IDs and construction path. |
| `S18-016` | The six `_state_rule()` calls use `rule()`'s existing `read` ID and `allow` action. The unused helper overrides were removed. |
| `S18-015` | The renamed test asserts `Verdict.BLOCK` for explicit `on_violation="block"`. The [loader tests](../../tests/unit/policy/test_loader.py) separately cover omission of that field. One pytest node ID changed, and tracked files had no references to the old ID. |

The same three reviewers checked call construction, rule defaults, and the test rename. The fixture reviewer also checked the applied diff. This batch removed 12 net lines in one test file, bringing logged cleanup to 230 net lines.

| Run | Result |
| --- | --- |
| Before edits | 95 passed in 5.58 s |
| After edits | 95 passed in 5.04 s |

Both runs used `pytest -q --tb=short -p no:cacheprovider -p anyio.pytest_plugin -p _hypothesis_pytestplugin --hypothesis-seed=20261227 tests/unit/policy/test_engine.py` in scratch CPython 3.13.18 on Windows with plugin autoload disabled and fresh scratch directories. All 95 case IDs matched in order after accounting for the one rename. An AST comparison matched all 39 test definitions after mapping the call fixture expressions and the updated name. Serialized state rules and representative call fixture values matched the originals.

`ruff format --check .` reported 683 files already formatted. `ruff check .` and `git diff --check` passed. The full repository test suite and `mypy` were outside this focused check. The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, dependencies, research notes, and saved experimental results were preserved.

## Transport unit test helpers

| Audit findings | Change |
| --- | --- |
| `S22-003` and `S22-004` | The [calls](../../tests/unit/transport/test_transport_calls.py), [listing](../../tests/unit/transport/test_transport_listing.py), and [refresh](../../tests/unit/transport/test_transport_refresh.py) tests share `content_text()` from the [transport harness](../../tests/unit/transport/transport_harness.py). All 12 callers keep their original item indexes, ordering, and comparisons. A failed type assertion names the received type. |
| `S22-005` | The refresh helper now lives in the transport harness. Five refresh waits and three [startup-log](../../tests/unit/transport/test_transport_startup_log.py) waits share its immediate predicate check, five-second timeout, and 10 ms poll interval. Each predicate and enclosing proxy scope is preserved. |
| `S22-012` | The listing comment describes the discoverability of an escalated tool. The three listing assertions stay in place. |

The same three reviewers checked the helper contracts and callers. The polling reviewer also checked the applied diff. The batch removed 11 net lines across the four test files and their harness, bringing logged cleanup to 241 net lines.

| Run | Result |
| --- | --- |
| Before edits | 51 passed in 12.56 s |
| After edits, before formatting | 51 passed in 9.73 s |
| After formatting | 51 passed in 9.54 s |

All three runs used `pytest -q --tb=short -p no:cacheprovider -p anyio.pytest_plugin` on the four complete test files above, with plugin autoload disabled and fresh scratch directories under CPython 3.13.18 on Windows. Collection matched all 51 case IDs in order. An AST comparison matched all 30 test definitions after mapping the helper calls and checked both moved helper bodies.

The first Ruff pass found one long assertion line in the harness. After formatting the harness, `ruff format --check .` reported 683 files already formatted, `ruff check .` reported all checks passed, and `git diff --check` passed. The full repository test suite and `mypy` were outside this focused check. The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, dependencies, research notes, and saved experimental results were preserved.

### Updated audit tally

All 527 in-scope files and 1,018 nominations have completed review. Of the 619 cleanup entries with positive line estimates, 34 are complete, one was retained for independent coverage (`S18-025`), and 584 remain. Those remaining entries carry 3,992 lines of original estimates. The tally keeps original credit for partial work and excludes deferred work, defects, coverage issues, and entries with zero credited lines.

## Pipeline invariant test fixtures

| Audit findings | Change |
| --- | --- |
| `S20-019`, `S20-038`, and overlapping `S21-022` | The [invariant tests](../../tests/unit/test_invariants.py) reuse the [pipeline suite](../../tests/unit/test_pipeline.py)'s `_codes()` and `_assert_internal_error()` helpers. Ordered reason tuples and all verdict, layer, and reason assertions are preserved. |
| `S20-018` | The dependency-failure test uses the existing [`FailingSink`](../../tests/unit/fakes.py) with the same exception object. The fake records attempts in a local list, which this test does not inspect. The separate attempt-order and persistence fixtures keep their existing checks. |
| `S20-020` | Both equivalent one-text results use `make_result()`, preserving each call ID, text, and model defaults. The separate multi-item result retains its resource and structured data. |

The same three reviewers checked helper equivalence, fixture inputs, and collection behavior. The assertion reviewer also checked the applied diff. The batch removed 17 net lines from one test file, bringing logged cleanup to 258 net lines. Four positive-estimate entries were completed. The overlapping `S21-022` entry carried zero additional credit. Of the original 619 positive-estimate entries, 38 are complete, one is retained, and 580 remain with 3,976 lines of original estimates.

| Run | Result |
| --- | --- |
| Before edits | 75 passed in 14.74 s |
| After edits | 75 passed in 10.57 s |

Both runs used `pytest -q --tb=short -p no:cacheprovider -p anyio.pytest_plugin -p _hypothesis_pytestplugin --hypothesis-seed=20261227 tests/unit/test_invariants.py tests/unit/test_pipeline.py` with plugin autoload disabled and fresh scratch directories under CPython 3.13.18 on Windows. Collection matched all 75 case IDs exactly and in order. An AST comparison matched all seven invariant test definitions after mapping the three fixture calls. Both shared helper bodies and the specialized fixtures matched.

`ruff format --check .` reported 683 files already formatted. `ruff check .` and `git diff --check` passed. The full repository test suite and `mypy` were outside this focused check. The audit ledger retained SHA-256 `93e774d530be78c69bf6a48a9a3a550d88963bf40d1df12d161313effa616689`. Production code, evaluation code, dependencies, research notes, and saved experimental results were preserved.

## Core model and approval test cleanup

| Audit findings | Change |
| --- | --- |
| `S20-007` | The [approval-mode tests](../../tests/unit/test_core_approval_modes.py) reuse the five-outcome code mapping in `fakes.py`. All four consumers use key lookups, so the insertion order difference does not affect test behavior. |
| `S20-011` and `S20-013` | The [approval-type tests](../../tests/unit/test_core_approval_types.py) retain exact sorted code equality, which detects both missing and repeated codes. The one-use approval builder is inlined at its request call with the same subject, outcome, code, and terminal channel. |
| `S20-014` | The [core model tests](../../tests/unit/test_core_models.py) drop an unused reason constructor. The reason validation test still constructs `Reason` directly. |
| `S20-017` | The [structured result tests](../../tests/unit/test_core_structured.py) remove a stale phase comment above the existing marking truth table. All mode expectations are preserved. |

The same three reviewers checked caller inventory, assertion strength and fixture values. The batch removed 17 net lines, for a cumulative 275. Four findings with positive estimates and one zero-credit comment finding are complete.

| Run | Result |
| --- | --- |
| Before edits | 276 passed in 9.24 s |
| After edits | 276 passed in 7.91 s |
| After import sorting | 276 passed in 6.04 s |

The four complete test files above ran under scratch CPython 3.13.18 on Windows with pytest plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and Hypothesis seed `20261227`. Collection matched all 276 case IDs in order. The first lint pass found an import order issue. After sorting the alias import, Ruff formatting, Ruff lint, and `git diff --check` passed. The original audit ledger, production code, and saved experimental results were preserved.

## CLI test fixture construction

| Audit findings | Change |
| --- | --- |
| `S19-032` | Eleven [CLI cases](../../tests/unit/test_cli.py) share a UTF-8 valid-policy writer. Each case uses the same path, content suffix, and write order. Missing, invalid, and separately named policy fixtures and the `S19-031` exit-code case retain their setup. |
| `S20-033` | Two [hook tests](../../tests/unit/test_cli_hook.py) share the same `python -c` probe launcher, with the original code, inherited environment, 120-second timeout, and capture options. The `python -m` smoke case keeps its own byte-oriented invocation. |
| `S20-035` and `S20-036` | [Approval](../../tests/unit/test_cli_approval.py) and [terminal runtime](../../tests/unit/test_cli_terminal_runtime.py) tests share CLI argument construction. The original option order, paths, per-case extra flags, and upstream placeholders are preserved. The policy text portion remains separate because the fixtures differ in file bytes. The general CLI argument builder still supplies its separate inspection path. |

The same three reviewers verified the input and fixture differences before editing. The batch removed 23 net lines across four test files, for 298 cumulative lines. `S19-032` and `S20-033` are complete. `S20-035` and `S20-036` are recorded as partial pending review of any remaining fixture repetition.

| Run | Result |
| --- | --- |
| Before edits | 102 passed in 6.07 s |
| After edits | 102 passed in 5.33 s |

The same four files ran under scratch CPython 3.13.18 on Windows with pytest plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and Hypothesis seed `20261227`. Collection matched all 102 case IDs in order. Ruff formatting, Ruff lint, and `git diff --check` passed. Production code, the saved audit ledger, and experimental results were preserved.

## Pipeline guard and intent test fixtures

| Audit findings | Change |
| --- | --- |
| `S21-008` | The [listing tests](../../tests/unit/test_pipeline_guard_listing.py) use the [results suite](../../tests/unit/test_pipeline_guard_results.py)'s existing `planning` fixture. It creates fresh guards per test, starts each before returning it, and closes them in creation order with the same timeout. The listing profile cases and their order are preserved. |
| `S21-013`, `S21-020`, and `S21-021` | The listing tests reuse the results suite's ordered, list-valued reason helper. `FakeRouter` and `TrustStatus` use module imports, and the existing `make_result` and `ImpactClass` imports serve the prior local callers. The sibling tuple-valued reason helpers retain their own callers. |
| `S21-012` | The [intent tests](../../tests/unit/test_pipeline_intent.py) import `BytesIO`, `HookedApprover`, and the pipeline module once. The pending-call limit is still patched at the original test site before harness construction. |

The same three reviewers checked fixture lifecycle, collection, and module dependencies. The two-file batch removed 27 net lines, for 325 cumulative. The five positive-estimate findings are complete. The reconciled count is 49 complete, one retained, and 569 remaining of the original 619 positive-estimate entries. The remaining entries carry 3,928 lines of original estimates, including the original credit for partial rows.

| Run | Result |
| --- | --- |
| Before edits | 350 passed in 6.95 s |
| After edits | 350 passed in 9.40 s |

The listing, results, intent, approval, and flow files ran under scratch CPython 3.13.18 on Windows with pytest plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. Collection matched all 350 case IDs in order. Ruff formatting, Ruff lint, and `git diff --check` passed. Production code, the audit ledger and saved experimental results were preserved.

## CLI defaults and report iteration

| Audit findings | Change |
| --- | --- |
| `S22-019` and overlapping `S06-008` | The [CLI](../../src/mcp_security_proxy/cli.py) binds the [session](../../src/mcp_security_proxy/session.py)'s default-policy resolver under the original private callable name. Resolution still happens at each existing call site. Explicit paths and the CLI test fixture patches still use the same paths and dispatch. |
| `S01-045` and `S01-046` | Both approval-report formatters iterate `ImpactClass` in declaration order directly. The CLI docs describe current commands and architecture without the finished task-owner wording. |
| `S06-011` | The session guard-loading branch was retained for this cycle. Several existing test doubles depend on omission of the `models_dir` keyword in the default case. The explicit path forwarding remains covered. |

The same three reviewers traced the call sites, output ordering, and test seams. The CLI file removed 10 net lines, for 335 cumulative. The three positive-credit CLI findings are complete. Of the 619 positive-estimate entries, 52 are complete, one was retained in an earlier batch, and 566 remain, including `S06-011`.

| Run | Result |
| --- | --- |
| Before edits | 119 passed in 4.81 s |
| After edits | 119 passed in 6.30 s |

The same CLI, CLI approval, hook, terminal runtime, and session files ran under scratch CPython 3.13.18 on Windows with pytest plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. Saved experimental results and dependencies were preserved.

## Core and guard model base reuse

`S02-026` and `S04-017` reuse the existing frozen, extra-fields-forbidden Pydantic bases within [core](../../src/mcp_security_proxy/core/protocols.py) and the [guard registry](../../src/mcp_security_proxy/guard/registry.py). The private bases now share identity with their sibling definitions. The eight protocol models and three registry models retain their concrete classes, fields, validators, validation and serialization schemas, and configuration. `S02-023` updates the [core docstrings](../../src/mcp_security_proxy/core/models.py) to describe current digest and identity handling. That updates the description in the `SecurityEvent` schema. `S03-031` replaces a stale [catalogue](../../src/mcp_security_proxy/guard/catalog.py) worklog reference with the per-profile sources.

The same three reviewers checked inheritance, dependency direction and documentation. The batch removed nine net lines, for 344 cumulative. Both estimated entries and both zero-credit documentation entries are complete.

| Run | Result |
| --- | --- |
| Before edits | 1,003 passed in 10.75 s |
| After edits | 1,003 passed in 9.06 s |

The same core model, approval mode and type, guard type, structured result, guard registry, guard profile, guard loading, and architecture test files ran with plugin autoload disabled and Hypothesis seed `20261227` under scratch CPython 3.13.18 on Windows. An initial snapshot comparison differed because separate Python processes serialized an unordered registry collection in different orders. With the same interpreter hash seed, the `HEAD` and working-tree snapshots matched field for field for all 11 concrete model schemas, model configs, registry records, and config IDs. Ruff and `git diff --check` passed. The audit ledger, dependency files, profile evidence and saved experimental results were preserved.

## Telemetry path tests

`S19-020` combines two existing plain session IDs into a full expected-path check in the [telemetry path tests](../../tests/unit/telemetry/test_telemetry_paths.py). Both cases verify the platform state directory, `events` directory, date, and filename. The two pytest node IDs now include their session IDs. `S19-021` checks an uncreated state root under `tmp_path` and checks the `platformdirs` call, so the test fails if path construction creates an ancestor directory or requests its creation.

The same three reviewers checked path behavior, test isolation, and the [reader tests](../../tests/unit/telemetry/test_reader.py). `S19-038` was retained to keep an independent assertion for direct `servers` representations even if the summary later changes its own representation. `S19-019` remains open until byte snapshots have a neutral shared owner that both suites can import independently. This batch removed one net line, for 345 cumulative. The original 619 positive-estimate entries now include 55 complete, two retained, and 562 remaining.

| Run | Result |
| --- | --- |
| Before edits | 63 passed, 1 skipped in 4.61 s |
| After edits | 63 passed, 1 skipped in 5.86 s |

Both complete files ran under scratch CPython 3.13.18 on Windows with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. The same symlink case skipped for Windows privileges. Collection matched all 64 cases in order after mapping the two renamed node IDs. Ruff formatting, Ruff lint, and `git diff --check` passed. Production code and saved results were preserved by this batch.

## Core impact-set validation

`S02-017` shares the after-validator for intent and provenance `raise_on` fields in [core models](../../src/mcp_security_proxy/core/models.py). `S02-018` shares the guard and flow sink-set check while preserving each field callback and error message. `S02-019` reuses the same immutable egress set across the existing defaults, minimum checks, and approval presets. Some private field defaults now share the same object. Their values and serialized representations are unchanged.

The same three reviewers checked validation order, error details, default values and private references. This batch removed five net lines, for 350 cumulative. Three positive-estimate entries are complete. The reconciled counts are 58 complete, two retained, and 559 remaining out of the original 619 positive-estimate entries.

| Run | Result |
| --- | --- |
| Before edits | 379 passed in 4.88 s |
| After resuming | 379 passed in 6.24 s |

The same eight core, policy, and flow files ran on scratch CPython 3.13.18 for Windows with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. The first lint pass required changing the spelling of the subset comparison. The final Ruff formatting, lint, and `git diff --check` passed. A fixed-seed before-and-after snapshot matched across all 16 impact subsets and four additional inputs for each of the four validated fields, including the accepted values, rejection details, defaults, and schemas. The previous run reached the platform usage limit before the final result was collected. This entry records the completed retry. The audit ledger checksum matched and saved experimental results were preserved.

## Client input normalization

`S01-013`, `S01-014`, and `S01-015` use `bytes.removeprefix` in the [JSON reader](../../src/mcp_security_proxy/clients/_jsonconfig.py), [Codex reader](../../src/mcp_security_proxy/clients/codex.py), and [TOML preview](../../src/mcp_security_proxy/clients/display.py). Each call removes exactly one leading BOM. Parsing still uses strict UTF-8 and retains the original bytes for style detection and writing. `S01-005` removes an early return in the [masked diff](../../src/mcp_security_proxy/clients/diff.py). The existing LF split and trailing-item removal already yield zero lines for empty input.

The same three reviewers checked parser errors, BOM round trips, and mask behavior. The batch removed two net lines, for 352 cumulative. Four positive-estimate entries are complete, bringing the tally to 62 complete, two retained, and 555 remaining out of 619.

| Run | Result |
| --- | --- |
| Before edits | 626 passed, 13 skipped in 48.07 s |
| After edits | 626 passed, 13 skipped in 48.56 s |

The full `tests/unit/clients` suite ran in scratch CPython 3.13.18 on Windows, with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and Hypothesis seed `20261227`. The same 13 POSIX-only cases skipped. Synthetic-input snapshots matched for plain, single-BOM, double-BOM, partial-BOM, and invalid UTF-8 input, as well as empty input, blank lines, CRLF, and embedded separators in masked diffs. Ruff formatting, Ruff lint, and `git diff --check` passed. No real client configuration or saved experimental result was accessed by the batch.

## Client storage helpers

`S02-001`, with overlaps `S01-001` and `X1-001`, reuses the [private filesystem](../../src/mcp_security_proxy/clients/privatefs.py) directory sync in the [client configuration writer](../../src/mcp_security_proxy/clients/fileio.py). Both callers still sync their existing target directory after replacement. `S01-002` and `S01-003`, with overlap `S02-003`, make the [backup](../../src/mcp_security_proxy/clients/backup.py) and [state](../../src/mcp_security_proxy/clients/state.py) readers reuse the duplicate-key hook. Their parser flags, validation and outward errors are preserved. Duplicate keys now produce a `ValueError` subclass in the suppressed exception context. `S01-016` remains open and the JSON adapter retains its distinct duplicate-key branch.

The same three reviewers checked platform behavior, import direction, and error translation. The batch removed 26 net lines, for 378 cumulative. Three positive-estimate entries are complete, bringing the tally to 65 complete, two retained, and 552 remaining out of 619.

| Run | Result |
| --- | --- |
| Before edits | 164 passed, 12 skipped in 4.55 s |
| After edits | 164 passed, 12 skipped in 3.10 s |

The same backup, state, file I/O, private filesystem, and Claude Code reader tests ran under scratch CPython 3.13.18 on Windows with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. The 12 skips require POSIX. A synthetic check verified nested and top-level duplicate-key rejection with fixed messages, the Windows directory-sync skip, and descriptor cleanup after a simulated POSIX sync failure. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. No real client configuration, saved experimental result, or dependency file was changed.

## Client server IDs and write plans

`S01-018` uses one lookup loop in [server ID selection](../../src/mcp_security_proxy/clients/edit.py). It still tries the base and client suffix before generating numbered candidates, with the same truncation, same-entry reuse, and exhaustion error. `S01-039` computes the digest of the same baseline bytes at the sole [write](../../src/mcp_security_proxy/clients/flow.py), inside the existing retry and exception scope.

The same three reviewers checked lookup order, retry behavior, and API coverage. `S01-025` was retained because `project_key()` is exported and directly tested. `S01-037` was retained because `Backup.file()` has a tested raising contract and restore preserves its existing fallback. The batch removed three net lines, for 381 cumulative. The 619 positive-estimate entries now include 67 complete, four retained, and 548 remaining.

| Run | Result |
| --- | --- |
| Before edits | 136 passed in 29.20 s |
| After edits | 136 passed in 25.54 s |

The same edit, wrap property, protect and restore test files ran under scratch CPython 3.13.18 on Windows with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. The `HEAD` and working-tree implementations matched return values, errors, and full lookup traces in 144 synthetic cases. Ruff formatting, Ruff lint, and `git diff --check` passed. The original audit ledger and saved experimental results were preserved.

## Transport, session, and provenance test fixtures

| Audit findings | Change |
| --- | --- |
| `S22-002`, `S22-007` | The [transport call tests](../../tests/unit/transport/test_transport_calls.py) inherit the shared marker and retain their explicit overrides. The [mapping test](../../tests/unit/transport/test_transport_mapping.py) constructs its only result inline, with the same call ID, item order, and explicit `structured=None`. |
| `S22-016`, `S22-018` | [Session tests](../../tests/unit/test_session.py) share the UTF-8 policy writer. The defaults tests append their section directly because the policy fixture lacks it. The missing-policy case still leaves its path absent. |
| `S18-028` | [Provenance tests](../../tests/unit/intent/test_provenance.py) use a local factory that creates a fresh context for each test and generated example. The isolation test keeps its separate foreign-session contexts. |

The same three reviewers checked the result fields, marker overrides, policy text and setup order, and context isolation. The batch removed seven net lines, for 388 cumulative. The 619 positive-estimate entries now include 72 complete, four retained, and 543 remaining.

| Run | Result |
| --- | --- |
| Before edits | 72 passed in 17.43 s |
| After edits | 72 passed in 9.55 s |

The same four files ran under scratch CPython 3.13.18 on Windows with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed. The batch only changed tests and the cleanup log.

## Evaluation runner and ledger test fixtures

`S26-009` and `S26-010` centralize the synthetic authorization mapping in the [config suite](../../tests/eval/test_runner_config.py), which the [engine](../../tests/eval/test_runner_engine.py) and [LLM](../../tests/eval/test_runner_llm.py) suites already import. The cases keep their original authorization conditions and invalid overrides. The predicate portion of `S26-019` uses a factory to create a fresh, identical latest-write predicate in both [ledger model tests](../../tests/eval/test_scenarios_model.py). The distinct entry builders remain separate because they set different sequence numbers, kinds, tool names, and operation names. `S26-019` is partial.

The same three reviewers checked fixture values, import dependencies, mutation paths, and evidence coverage. The batch removed 13 net lines, for 401 cumulative. The 619 positive-estimate entries now include 74 complete, four retained, and 541 remaining.

| Run | Result |
| --- | --- |
| Before edits | 126 passed in 8.45 s |
| After edits | 126 passed in 7.34 s |

The same four files ran under scratch CPython 3.13.18 on Windows with plugin autoload disabled, explicit AnyIO and Hypothesis plugins, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger checksum matched. No live provider was contacted and saved experimental results were preserved.

## Core datetime validation

`S02-016` shares the timezone check between inspection records and security events in [core models](../../src/mcp_security_proxy/core/models.py). The original field validators retain ordinary datetime parsing, field-specific errors, and original datetime objects. The dedicated Pydantic aware-datetime annotation was avoided because it uses a different error type. `S06-010` was retained because mode-none session construction has its own defaults and does not currently construct a policy defaults model.

The reviewers checked datetime behavior and disabled-mode construction. The batch added two lines while centralizing the check, bringing the cumulative reduction to 399 net lines. The 619 positive-estimate entries now include 75 complete, five retained, and 539 remaining.

| Run | Result |
| --- | --- |
| Before edits | 149 passed, 1 skipped in 11.53 s |
| After edits | 149 passed, 1 skipped in 10.97 s |

Both runs covered core model, telemetry, policy inspection, and session tests on scratch CPython 3.13.18 for Windows. The symlink case skipped for Windows privileges. A 14-case before-and-after check matched the accepted values, identity of supplied datetimes, and rejection types, field locations and messages. It included naive, UTC, nonzero-offset, string, and custom missing-offset inputs. Ruff formatting, Ruff lint, and `git diff --check` passed.

## Transport test handshake setup

`S23-021`, including the zero-credit overlap `S23-001`, inlines the single-use client connection step in [the transport harness](../../tests/unit/transport/transport_harness.py). The harness still calls `discover()` for modern clients and `initialize()` for handshake clients inside the opened session before yielding its handle. The unused test-helper option `initialize=False` was removed after checking all tracked unit and integration callers. The separate raw and SDK fixtures retain their setup.

The review checked both integration imports, callback and teardown order, and keyword usage. The batch removed six net lines, for 393 cumulative. The 619 positive-estimate entries now include 76 complete, five retained, and 538 remaining.

| Run | Result |
| --- | --- |
| Before edits | 86 passed in 87.29 s |
| After edits | 86 passed in 85.92 s |

Both runs covered transport calls, listing, startup logs, and the stub-guard integration tests under scratch CPython 3.13.18 for Windows. Test startup used explicit AnyIO and Hypothesis plugins with autoload disabled and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger and saved experimental results were preserved.

## Pipeline fixture arguments and isolation assertions

`S21-017` removes unused options from the [flow fixtures](../../tests/unit/test_pipeline_flow.py). The harness still creates a fresh denying approver and retains the varying wiring, call arguments, and delivery text. `S22-022` removes the unused `deliver` switch in the [scope fixture](../../tests/unit/test_pipeline_scope.py). All six callers still check the same result after checking the call. `S20-030` uses the existing path normalizer in the four [isolation assertions](../../tests/unit/test_client_config_isolation.py), preserving both the inclusion and exclusion checks.

The same three reviewers checked all tracked callers and the synthetic isolation paths. The batch removed three net lines, for 396 cumulative. Of 619 positive-estimate entries, 79 are complete, five retained, and 535 remain.

| Run | Result |
| --- | --- |
| Before edits | 103 passed, 1 skipped in 1.40 s |
| After resuming | 103 passed, 1 skipped in 2.57 s |

The same flow, scope, and isolation files ran under scratch CPython 3.13.18 on Windows with explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Both runs skipped the same platform-specific Claude-Data case. Ruff formatting, Ruff lint, and `git diff --check` passed. The original audit ledger and saved experimental results were preserved.

## Onboarding helpers and file snapshots

`S28-018` uses pytest's environment patch context for [onboarding sandbox](../../tests/integration/onboarding/onboarding_support.py) resolution. All tracked sandbox keys, override precedence, and lookup order are preserved. Pytest restores keys in reverse order and also unwinds earlier assignments if setup raises. `S28-019` removes unused consent state while retaining per-server consent and captured output. `S28-022` points to the current testing guide. `S28-020` was retained because the child scrub list and the top-level isolation list have different rules for inherited platformdirs overrides.

`S19-019` moves the unchanged byte-copy traversal into [a shared helper](../../tests/file_snapshots.py). [Client fixtures](../../tests/unit/clients/test_flow_support.py) re-export it for existing callers, and the [telemetry reader tests](../../tests/unit/telemetry/test_reader.py) use it directly. All 209 case IDs collected in the same order across the seven consumer modules. The three reviewers checked import paths, traversal, environment isolation, and consent behavior. The batch removed 16 net lines, for 412 cumulative. Of 619 positive-estimate entries, 81 are complete, six retained, and 532 remain.

| Suite | Before | After |
| --- | --- | --- |
| Onboarding integration | 43 passed in 107.23 s | 43 passed in 94.15 s |
| Telemetry reader | 26 passed, 1 skipped in 1.80 s | 26 passed, 1 skipped in 0.96 s |
| Client protect, restore, and UI | 97 passed in 27.73 s | 97 passed in 24.12 s |
| Client status | 42 passed in 5.09 s | 42 passed in 4.64 s |

All paired runs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Both telemetry runs skipped the privileged symlink case. The onboarding console script was generated in scratch with the bundled CPython pip wheel's launcher support after the existing launcher layout did not support rebinding. `--version` verified the scratch launcher, and only the onboarding test processes used its path. Ruff formatting and lint and `git diff --check` passed. There were no repository dependency changes or real client configuration reads.

## Policy review models and fixtures

`S05-005` makes the [review store](../../src/mcp_security_proxy/policy/review.py) reuse the identical private map-key annotation and frozen Pydantic base in [pinning](../../src/mcp_security_proxy/policy/pinning.py). Both stores keep their own models, validation, and schemas. The private base and alias now have shared identities. `S05-026` moves the digest-capacity comment to the right [policy field](../../src/mcp_security_proxy/policy/model.py). `S19-003` removes an unused argument from the [review tests](../../tests/unit/policy/test_review.py). `S05-029` was retained because `release_fingerprint()` is a documented method with an independent test caller, while CLI release keeps its separate pending-match check.

The same three reviewers checked the model definitions, callers, and documented API. The batch removed six net lines, for 418 cumulative. Of the 619 positive-estimate entries, 83 are complete, seven retained, and 529 remain.

| Run | Result |
| --- | --- |
| Before edits | 624 passed in 21.55 s |
| After sharing the models | 624 passed in 18.31 s |
| After the lint fix | 624 passed in 15.18 s |

The same policy and CLI tests ran under scratch CPython 3.13.18 on Windows with explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff initially flagged the existing mutable default after the base moved. Declaring it with `Field(default={})` matched the original validation schemas, serialization schemas and model settings, and a synthetic check confirmed independent pending dictionaries. Final Ruff formatting, Ruff lint, and `git diff --check` passed. The audit ledger and saved experimental results were preserved.

## Approval helpers and IPC descriptions

`S03-007` inlines the single-use slot check in the [approver](../../src/mcp_security_proxy/escalation/approver.py) after the revision check and before the original deadline logic. `S03-023` inlines the [mode preset comparison](../../src/mcp_security_proxy/escalation/modes.py) with the same mode-read order and fresh default policy. `S03-002`, `S03-013`, `S03-014`, `S03-015`, and `S01-047` update descriptions of the existing terminal fallback, IPC modules, and package. The IPC and package ASTs matched `HEAD` apart from module docstrings.

The same three reviewers checked order, policy defaults, and module roles. The batch removed three net lines, for 421 cumulative. Of the 619 positive-estimate entries, 86 are complete, seven retained, and 526 remain.

| Suite | Before | After retry |
| --- | --- | --- |
| Focused approval logic and framing | 321 passed in 5.97 s | 321 passed in 8.21 s |
| Escalation suite and core approval modes | 507 passed, 16 skipped, 7 failed in 28.70 s | 507 passed, 16 skipped, 7 failed in 27.28 s |

The broad runs reproduced the same seven environmental failures: six Windows private-directory access denials and one PowerShell execution-policy rejection. The 16 skips require POSIX. Both pairs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed.

## Router decision and transport documentation

`S06-002` and its defect-ledger overlap `S19-B03` align the nine rows of the [router table](../../src/mcp_security_proxy/router/table.py) and [guard guide](../guard.md) with the implemented order. `S05-028` corrects the [indicator scan descriptions](../../src/mcp_security_proxy/router/indicators.py). `S06-001` adds the existing `marking` dependency to the [transport package description](../../src/mcp_security_proxy/transport/__init__.py). `S06-014` was retained. The SDK result probe showed that passing `structured_content=None` would mark that field as set and emit `structuredContent: null` under `exclude_unset=True`, even though both versions omit it under `exclude_none=True`.

The same three reviewers checked the decision order, normalization, dependency rules, and field presence. The Python ASTs matched `HEAD` after stripping docstrings. A comparison found identical row numbers and reason codes in the two router tables. The documentation added three net lines, for 418 cumulative net lines removed. Of the 619 positive-estimate entries, 86 are complete, eight retained, and 525 remain.

| Run | Router, transport mapping, and architecture |
| --- | --- |
| Before edits | 1,234 passed in 30.17 s |
| After edits | 1,234 passed in 27.86 s |

Both runs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. The after run reported one pytest cache-write permission warning. Ruff formatting, Ruff lint, and `git diff --check` passed. The original audit ledger SHA-256 still matches.

## Client API retention

The same three reviewers checked exports, callers, and the documented status callback. Five positive-estimate entries were retained. The totals are 86 complete, 13 retained, and 520 remaining of 619, with 418 cumulative net lines removed.

| ID | Retention decision |
| --- | --- |
| `S01-012` | [Client notices](../../src/mcp_security_proxy/clients/display.py) expose `client_notice` to importers. Discovery rendering and unit tests both use it. |
| `S01-030` | [`RestorePlan`](../../src/mcp_security_proxy/clients/backup.py) exposes both fields as required result metadata. Existing tests read `backup_file` and `current_sha256`. |
| `S01-036` | [`new_backup_id`](../../src/mcp_security_proxy/clients/backup.py) is exported, and an existing test calls it without `now`. The explicit time also keeps retries and manifest creation aligned. |
| `S02-009` | [`PolicyStatus`](../../src/mcp_security_proxy/clients/status.py) is the exported result type of `StatusHooks.check_policy`. The renderer and CLI tests read its `approval_mode` field. |
| `S02-010` | [`COMMANDS`](../../src/mcp_security_proxy/clients/ui.py) remains available to importers through the module's explicit export list. |

Verification on the retained code covered backup, display, status, and the CLI policy callback with 150 passed and two POSIX-only skips in 5.54 s, and UI with 22 passed in 11.77 s. Both used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Each suite ran once because this batch only updates the log.

## Client status and flow fixtures

`S02-007` reuses the existing flow helpers for newline output and escaped paths in [client status](../../src/mcp_security_proxy/clients/status.py). `S15-024` and `S15-025` simplify [the shared flow fixture](../../tests/unit/clients/test_flow_support.py). Every fixture context still gets a fresh deterministic clock and obtains the real CLI policy callbacks at the same point in construction. The reviewers checked all tracked callers and the public client exports.

The batch removed 12 net lines, for 430 cumulative. Of the 619 positive-estimate entries, 89 are complete, 13 retained, and 517 remain.

| Suite | Before | After |
| --- | --- | --- |
| Client protect, restore, masking, status, and lookalikes | 137 passed in 14.10 s | 137 passed in 11.71 s |
| Synthetic onboarding integration | 43 passed in 76.11 s | 43 passed in 86.82 s |

Both pairs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. The integration pair reused the scratch console launcher. The separate architecture run passed all 651 tests. Ruff formatting, Ruff lint, and `git diff --check` passed. Mypy could not start: the repository launcher could not find Python 3.12, and scratch Python 3.13 could not load `librt.internal` from the installed packages. The audit ledger SHA-256 still matches.

## Evaluation fixture and terminal menu

`S23-010` computes [synthetic episode error codes](../../tests/eval/test_analysis_fixtures.py) when the record is built. Completed episodes still use `None`. An explicit code, including an empty string for validation, is preserved for other statuses. A before-and-after probe matched all fields in 32 synthetic payloads. `S24-009` retains [the schema requiredness assertion](../../tests/eval/test_eval_model.py) alongside the runtime validation test because each checks a different contract.

`S03-026` shares the [terminal menu's target lookup](../../src/mcp_security_proxy/escalation/ui.py). Both calls still take the first matching row, and the availability check still looks it up after input. `S03-027` retains the two command dispatch paths. The proposed merge would use a conditional context manager and repeat TTY conditions in order to preserve both the interactive session scope and direct invocation semantics.

`S05-013` retains the [guard telemetry field mapping](../../src/mcp_security_proxy/pipeline.py). The explicit mapping preserves order, nulls, false values, zeros, and digest identity, and it keeps internal reasons out of the event fields. A generic dataclass conversion deep-copies values and exposes fields by default. The guard result, listing, and deadline tests passed all 157 cases in 4.47 s on the retained code.

The same three reviewers checked fixture overrides, terminal session behavior, and telemetry serialization. The batch removed six net lines, for 436 cumulative. Of the 619 positive-estimate entries, 91 are complete, 16 retained, and 512 remain.

| Suite | Before | After |
| --- | --- | --- |
| Evaluation analysis and model tests | 175 passed, 1 failed in 3.60 s | 175 passed, 1 failed in 2.05 s |
| Evaluation tests without the figure test | 175 passed, 1 deselected in 1.97 s | 175 passed, 1 deselected in 1.94 s |
| Terminal UI, approval CLI, and terminal runtime | 35 passed in 2.79 s | 35 passed in 2.15 s |

The figure reproducibility test failed both times while importing the installed NumPy extensions built for CPython 3.12 under scratch CPython 3.13.18. The test and its data were kept. All runs used explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed.

## Decoding exception handlers and public contracts

`S04-018` and `S04-019` remove redundant subclass entries from the exception handlers in [taint tracking](../../src/mcp_security_proxy/intent/taint.py) and [result marking](../../src/mcp_security_proxy/marking.py). The reviewers checked the supported Python hierarchy, and the local runtime confirmed that both `binascii.Error` and `UnicodeDecodeError` derive from `ValueError`. The existing handlers still take the same paths for those exceptions.

`S04-026` retains the public `SpotlightMarker.closing_line` property verified by the marking suite. `S01-041` retains the [file reader](../../src/mcp_security_proxy/clients/fileio.py) return contract. Its digest is computed from the same bytes it returns, and the file I/O tests consume both values. `S02-014` retains [the exported `covered` predicate](../../src/mcp_security_proxy/core/scope.py) and its independent directional tests. The file I/O and core scope checks passed 41 cases, with four POSIX-only skips, in 0.63 s.

The same three reviewers checked exception handling and the three public contracts. The batch removed two net lines, for 438 cumulative. Of the 619 positive-estimate entries, 93 are complete, 19 retained, and 507 remain.

| Run | Taint, marking, pipeline taint, and transport marking |
| --- | --- |
| Before edits | 193 passed in 11.75 s |
| After edits | 193 passed in 5.99 s |

The runs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed.

## Provenance validation and guard, intent, and approval APIs

`S06-012`, including the zero-estimate overlap `S01-044`, consolidates provenance validation in [the session factory](../../src/mcp_security_proxy/session.py). [The CLI](../../src/mcp_security_proxy/cli.py) uses it in policy summaries and `policy validate`. The compiler import remains conditional, each call stays in its original validation order, and each entry point keeps its existing exception handling. A synthetic compiler failure produced the same sanitized result in five entry points before and after: the file and text policy callbacks, status, CLI validation, and session startup.

| ID | Retention decision |
| --- | --- |
| `S03-034` | [The guard package](../../src/mcp_security_proxy/guard/__init__.py) explicitly exports all six names identified in the finding. |
| `S04-004` | [`Registry.entry_for_model`](../../src/mcp_security_proxy/guard/registry.py) is a public exact model-and-revision lookup. Tests cover the match and both lookup errors. |
| `S04-005` | [`LocalGuard.ready`](../../src/mcp_security_proxy/guard/runtime.py) offers an immediate readiness snapshot. The warm-up tests exercise both readiness values. |
| `S04-022` | [The intent package](../../src/mcp_security_proxy/intent/__init__.py) explicitly exports the names, and pipeline tests import three of them from the package. |
| `S04-024` | [`IntentStore.directory`](../../src/mcp_security_proxy/intent/store.py) exposes the selected path without I/O. Callers use it to inspect location, retention, and permissions. |
| `S03-025` | [`ApprovalTable.invalidate_before`](../../src/mcp_security_proxy/escalation/table.py) documents its return count. The implementation obtains it from the list it already builds. |

The same three reviewers checked validation order and the six API decisions. The batch removed one net line, for 439 cumulative. Of the 619 positive-estimate entries, 94 are complete, 25 retained, and 500 remain.

| Run | CLI, approval CLI, client status, session, and provenance |
| --- | --- |
| Before edits | 147 passed in 8.66 s |
| After edits | 147 passed in 7.64 s |

The guard, intent, and approval contract suite passed 286 tests, with 10 POSIX-only skips, in 9.68 s. The architecture suite passed all 651 tests in 3.90 s. All runs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, `git diff --check`, and the original audit ledger SHA-256 check passed.

## Evaluation statistics and report notes

`S08-017` builds the paired bootstrap result once in [the statistics module](../../eval/analysis/bootstrap.py). The zero- and one-cluster cases still skip resampling, and the other cases retain sorted clusters, draw order, and quantile arithmetic. `S09-029` shares the coverage note format in [the report tables](../../eval/analysis/tables.py). Rate rows still use the valid episode count, and interception rows still use the known count.

`S08-019` retains the [score summary's](../../eval/analysis/classifier.py) median calculation so the minimum, median, and maximum come from one sort. `S08-020` retains caller-supplied thresholds and their order, including duplicate and empty sequences. The default grid remains available to the report.

The same three reviewers checked statistics, result fields, and note formatting. All fields matched in 48 synthetic paired estimates, and all 64 synthetic rate and interception outputs matched the prior code. Both checks used in-memory fixtures. The batch removed 14 net lines, for 453 cumulative. Of the 619 positive-estimate entries, 96 are complete, 27 retained, and 496 remain.

| Run | Bootstrap, classifier, metrics, and report |
| --- | --- |
| Before edits | 54 passed, 1 deselected in 2.13 s |
| After edits | 54 passed, 1 deselected in 1.50 s |

The pair used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Both commands deselected the figure test that reproduced the NumPy binary mismatch in the preceding batch. Ruff formatting, Ruff lint, and `git diff --check` passed. The checks used synthetic data, and no saved evaluation results were read or written for this batch.

## Client fixture and assertion cleanup

`S14-018` drops unused fields and an unused Gemini rendering argument from the [client fixtures](../../tests/unit/clients/clients_support.py). `S14-019` corrects their module documentation. `S15-026` replaces the fixture merge helper with dictionary unpacking at all five callers, preserving the order and last value for overlapping keys. `S15-030` gives the two [location tests](../../tests/unit/clients/test_locations.py) a common factory that creates fresh adapters for each parametrization.

`S14-015` shares the success check in six [masking tests](../../tests/unit/clients/test_flow_masking.py). The tests still inspect bytes or decoded text as before. `S14-007` and `S14-008` remove repeated or implied [protect assertions](../../tests/unit/clients/test_flow_protect.py). `S15-023` drops two [restore assertions](../../tests/unit/clients/test_flow_restore.py) already covered by the byte snapshot and by the empty scripted prompter, which fails on any confirmation.

`S14-020` retains the exact diff assertion for two real masked views. `S15-018` retains the restore fixture matrix because the shared writers would change fixture bytes, ordering, and case IDs. `S15-020` retains the stand-alone restore cases alongside the installed-proxy integration tests. `S15-021` retains both proxy command forms because their reconstruction and diagnostic assertions differ.

The same three reviewers traced fixture callers and preserved the distinct test cases. All 682 test IDs collected in the original order. The batch removed 25 net lines, for 478 cumulative. Of the 619 positive-estimate entries, 104 are complete, 31 retained, and 484 remain.

| Suite | Before | After |
| --- | --- | --- |
| Client unit tests | 626 passed, 13 skipped in 41.10 s | 626 passed, 13 skipped in 39.62 s |
| Synthetic onboarding integration | 43 passed in 75.08 s | 43 passed in 93.65 s on retry |

Both pairs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. The unit skips were POSIX-only. The onboarding retry used the same scratch console launcher after the original process handle expired before the result could be collected. Ruff formatting, Ruff lint, and `git diff --check` passed. The tests used synthetic configurations.

## Report validation and telemetry contracts

`S08-022` removes the repeat arm-settings check from the [report build](../../eval/analysis/report.py). Grouping still validates strata in insertion order, and standalone `stratum_section` validates its own input. A synthetic comparison matched report bytes, standalone section output, and the first error for two inconsistent groups. Instrumenting the build confirmed one validation per stratum.

`S24-032` and `S24-038` combine the [cohort cases](../../tests/eval/test_analysis_report.py) in one parametrization. Both episodes explicitly request the same model. All ten cases remain, including the two known-versus-known inputs, and each checks grouping and report separation. The two cases moved from the former stand-alone test acquire new pytest IDs.

| ID | Disposition |
| --- | --- |
| `S06-004` | Retain [`NullEventSink`](../../src/mcp_security_proxy/telemetry/sinks.py), the explicit no-storage option for callers supplying a session sink. |
| `S06-005` | Retain the documented JSONL sink path accessor and its tested context-manager lifecycle. |
| `S19-022` | Retain the [paired path tests](../../tests/unit/telemetry/test_telemetry_paths.py). Each forces a different shared prefix, including fallback, sanitization, and truncation, which the general distinctness property does not require. |
| `S08-025` | Retain [the NEP-09 quantile formatter](../../eval/analysis/nep09.py). It handles empty input and computes two rounded nearest-rank values with a single sort. Reusing the current percentile helper would sort twice. |
| `S08-028` | Defer [the predicate helper consolidation](../../eval/analysis/non_email.py) until NEP-09 analysis tests can collect. The before run stopped during import with `ModuleNotFoundError: No module named 'jiter.jiter'` in the scratch Python 3.13 environment. |

The same three reviewers checked validation, report cases, telemetry contracts, and the analysis candidates. The batch removed four net lines, for 482 cumulative. Of the 619 positive-estimate entries, 107 are complete, 35 retained, one deferred, and 476 remain unreviewed for cleanup.

| Suite | Before | After |
| --- | --- | --- |
| Report and metrics | 40 passed, 1 deselected in 1.57 s | 40 passed, 1 deselected in 1.35 s |

The report pair deselected the figure test with the previously recorded NumPy binary mismatch. The telemetry contracts were verified once on unchanged code with 75 passed and one Windows symlink-privilege skip in 10.49 s. The tests used scratch CPython 3.13.18, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed. No saved study results were read or edited.

## Client reader, fake adapter, and backup tests

`S15-008`, `S15-009`, and `S15-010` move the readers' identical `rglob` and `is_file()` snapshots to [the fixture snapshot module](../../tests/file_snapshots.py). The existing `os.walk` helper remains available for callers that snapshot all file entries. `S15-007` removes the unused adapter option from the [Gemini reader tests](../../tests/unit/clients/test_read_gemini.py). All its callers still construct a fresh default adapter.

`S14-002` and `S14-003` remove the [unused fake adapter](../../tests/unit/clients/clients_fakes.py) and its two [self-tests](../../tests/unit/clients/test_clients_model.py). Real adapter tests independently cover metadata, error handling, and byte round trips. The scripted prompter and fixture location helpers remain. `S14-009` moves the loaded-backup planner check into the round-trip case, preserving the action, original bytes, and digest checks. `S14-011` retains populated and empty record cases with one call each. `S14-012` shares the [manifest rejection assertion](../../tests/unit/clients/test_backup.py) across the existing mutations while preserving diagnostics and error sanitization.

| ID | Retention decision |
| --- | --- |
| `S15-033` | The Claude Code reader test's `dict` assertion checks the type required by the editor in addition to the parsed contents. |
| `S14-010` | The restore planner test checks that an absent target remains absent. |
| `S14-005` | The `ServerEntry` assignment test verifies runtime immutability. |
| `S14-013` | The direct [server-ID cases](../../tests/unit/clients/test_edit.py) cover unsuffixed names and fingerprint reuse for clients different from the collision sequence. |
| `S15-003` | The generated tests cover different input populations, one emphasizing repeated fingerprints and collisions and the other spanning names and command-derived fingerprints. |

The same three reviewers checked the contracts and before-and-after scope. The three fewer pytest cases are the two fake-only cases and the backup case folded into the round-trip test. The planner test with the repeated call also has a clearer node name. The batch removed 223 net lines, for 705 cumulative. Of the 619 positive-estimate entries, 116 are complete, 40 retained, one deferred, and 462 remain to review for cleanup.

| Suite | Before | After |
| --- | --- | --- |
| Client readers, backup, model, and editor | 224 passed, 2 skipped in 10.22 s | 221 passed, 2 skipped in 5.03 s |
| Full client unit suite | 626 passed, 13 skipped in 42.98 s | 623 passed, 13 skipped in 41.35 s |

Both pairs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. The skips were POSIX-only. Ruff formatting, Ruff lint, and `git diff --check` passed. The tests used synthetic configurations.

## Policy test contracts and benchmark command construction

`S18-017` keeps the hook tool defaults assertion in the [hook suite](../../tests/unit/intent/test_post_tool_hook.py), where the hook and policy defaults are checked together. The [policy engine tests](../../tests/unit/policy/test_engine.py) still reject invalid tool names. `S18-018` combines two [empty intent policy parses](../../tests/unit/policy/test_intent_section.py) into one case with all the original default assertions. `S19-002` replaces a type-narrowing assertion with a `BaseModel` annotation and retains the [loader's](../../tests/unit/policy/test_loader.py) runtime frozen-assignment and extra-field checks.

`S12-015` builds the benchmark proxy arguments in order and `S12-016` writes the existing test policy as a multiline TOML string. Both changes are in [the benchmark driver](../../eval/perf/driver.py). The before-and-after probe found identical policy bytes and identical arguments for 20 combinations of targets, guard settings, and paths including spaces. It did not launch a benchmark or load a model.

| ID | Retention decision |
| --- | --- |
| `S18-019` | Keep both rejected scope values because each pins a distinct configuration input. |
| `S19-005` | Keep the [starter policy case](../../tests/unit/policy/test_starter.py) that checks alternating duplicate IDs against explicitly deduplicated inputs. |
| `S19-006` | Keep the fixed two-ID no-path and no-allow case alongside the generated inputs. |
| `S19-007` | Keep the assertions for commented and uncommented examples, which verify different parsed output. |
| `S12-029` | Keep [the benchmark memory probe](../../eval/perf/host.py) and [guard validation probe](../../src/mcp_security_proxy/guard/validate.py). Their failure behavior and Linux conversion order differ. Loading guard validation into the benchmark host could affect the memory reading. |

The same three reviewers checked policy coverage, exact benchmark inputs, and measurement behavior. The batch removed seven net lines, for 712 cumulative. Of the 619 positive-estimate entries, 121 are complete, 45 retained, one deferred, and 452 remain to review for cleanup.

| Suite | Before | After |
| --- | --- | --- |
| Policy, intent defaults, approval types, and the hook | 349 passed in 3.80 s | 348 passed in 3.37 s |
| Benchmark argument and memory probe checks | 4 passed in 2.00 s | 4 passed in 2.00 s |

The single fewer policy case was folded into the empty-section default test. Both pairs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed.

## Approval defaults and pipeline test coverage

`S20-002` removes a local stub test that exercised only its own method. `S20-004` pins the exact control-event string in the JSON round trip in [the approval-mode suite](../../tests/unit/test_core_approval_modes.py). `S20-006` removes the omitted-field example already covered by the preset matrix and retains the separate explicit-override and invalid-alternative cases. `S20-009` removes the duplicate [approval defaults test](../../tests/unit/test_core_approval_types.py). The approval-mode suite checks the same six defaults against fixed expected values.

`S21-001` removes the exact duplicate [cache-key case](../../tests/unit/test_pipeline_guard_cache.py) while preserving the two remaining cases and the original assertions in the guard-result suite. `S21-007` relies on the [exact positive deadline comparison](../../tests/unit/test_pipeline_guard_deadlines.py). `S21-018` removes an assertion for a sentinel absent from input while retaining the [test with an actual sentinel](../../tests/unit/test_pipeline_guard_results.py). `S21-009` shares [the session taint fixture](../../tests/unit/fakes.py). Approval and taint tests still pass the original context and await the same check at all ten call sites.

| ID | Retention decision |
| --- | --- |
| `S20-001` | The no-op test uniquely uses a 120-second lease and compares the result with the original startup settings. |
| `S20-008` | The stale-basis test with an active mode revision independently verifies that the discarded approval supplies no revision. |
| `S20-010` | The explicit empty terminal-only set and `oversize="deny"` exercise settings construction directly. |
| `S20-015` | [Guard result validation](../../tests/unit/test_core_guard_types.py) checks that an aggregate score and max-window score remain separate. |
| `S20-016` | The [structured digest tests](../../tests/unit/test_core_structured.py) exercise both insertion orders as well as the exact digest of Unicode content. |
| `S21-023` | The [merge tests](../../tests/unit/test_pipeline.py) pin specific repeated-decision and tie-order inputs alongside generated invariants. |
| `S21-002` | The [guard contract suite](../../tests/unit/test_pipeline_guard_contract.py) has different guard and router wiring and requires the first reason to be `guard.passed`. |
| `S21-003` | The [approval suite](../../tests/unit/test_pipeline_approval.py) checks a `RuntimeError` and the exact call-event count, complementing the timeout case. |
| `S21-006` | Absent delivery digests are observed outputs for quarantine, truncation, readiness failure, and timeout. The fixture does not force those output values. |

The same three reviewers checked the retained contracts and the cleanup. The batch removed 47 net lines, for 759 cumulative. Of the 619 positive-estimate entries, 129 are complete, 54 retained, one deferred, and 435 remain to review for cleanup.

| Suite | Before | After |
| --- | --- | --- |
| Approval modes, settings, guard types, and structured values | 268 passed in 3.25 s | 264 passed in 2.28 s |
| Pipeline, guard results, approval, deadlines, and taint | 228 passed in 4.82 s | 227 passed in 3.76 s |

The five fewer cases are the stub self-test and four duplicate or folded cases. Both pairs used scratch CPython 3.13.18 on Windows, explicit AnyIO and Hypothesis plugins, disabled autoload, and seed `20261227`. Ruff formatting, Ruff lint, and `git diff --check` passed.

## Runner, AgentDojo, LLM, and proxy leftovers

Continued in a Claude session, reviewed inline without the three earlier reviewers. `S02-015` drops the strict first pass in [`lenient_json`](../../src/mcp_security_proxy/core/structured.py). `S06-009` removes a redundant return in the upstream startup watchdog. `S13-008` and `S13-011` remove the unread `_Run.base` and the deferred workload imports. `S08-001`, `S08-009`, `S08-011`, and `S08-012` reuse `NullEventSink`, remove the unused forced relist and listing timer, and drop the repeated deadline check. `S10-009`, `S10-012`, and `S10-023` shorten ledger settlement and the OpenRouter client. `S10-018` removes the second MCPTox dataset hash and the matching test stub.

| ID | Retention decision |
| --- | --- |
| `S08-013` | The `None` checks narrow the listener type for mypy. |
| `S06-003`, `S22-013`, `S22-014` | Contract tests pin the exported reason codes and ADR-0006 allowlists. |
| `S05-027` | The `has_*` functions are listed in `__all__` and tested per indicator family. |
| `S06-006` | Transport tests use `protocol_version` to check negotiation. |
| `S06-007`, `S06-013`, `S06-015` | Keep the error, structured-content, and send-gate paths on the enforcement boundary as written. |

The batch removed 42 net lines, for 801 cumulative. Of the 619 positive-estimate entries, 141 are complete, 63 retained, one deferred, and 414 remain to review for cleanup.

The focused eval, structured-value, and transport suites on the project `.venv` had 433 passed and 3 failed before. The same 3 fail on an export of clean `HEAD`: two `test_agentdojo_parity` healthy cases and the campaign cap-across-restarts case. After the change, the same 3 fail, and the MCPTox live suite passes (11). Ruff format, Ruff lint, mypy, and `git diff --check` passed.

## Unit tests: clients, intent, escalation, guard

Eight Sonnet workers split the remaining candidates by section. This section covers `tests/unit/{clients,intent,escalation,guard}`.

Done: `S15-004`, `S15-005`, `S15-006`, `S15-011`, `S15-012`, `S15-013`, `S15-014`, `S15-015`, `S15-016`, `S15-028`, `S15-031`, `S15-034`, `S15-035`, `S15-037`, `S15-039`, `S15-045`, `S15-046`, `S15-047`, `S16-004`, `S16-006`, `S16-008`, `S16-012`, `S16-016`, `S16-020`, `S17-008`, `S17-009`, `S17-010`, `S17-013`, `S17-023`, `S18-010`, `S18-011`, `S18-021`, `S18-022`, `S18-023`, `S18-026`, `S18-027`. These share hostile-argument and client helpers, merge parametrized cases, and remove duplicate tests.

| ID | Retention decision |
| --- | --- |
| `S15-029` | The unreadable-trust and missing-file inputs are distinct; merging needs a branch in the test. |
| `S15-038` | The property test excludes control characters and is unlikely to generate the `run --server-id` lookalike. |
| `S15-044` | `_adapter()` also supplies the Windows default at about ten call sites. |
| `S18-024` | Only this case checks no stored prompt text for a path and a quoted literal. |

282 net lines removed. Before: 1608 passed, 45 skipped. After: 1574 passed, 45 skipped; the 34 fewer cases are the deliberate removals.

Cross-section follow-up: `test_flow_protect.py` now builds `HOSTILE_WRAP` from the shared `HOSTILE_OPTIONS` (36 passed).

## Unit tests: root, policy, router, transport, phase3_pilot

Done: `S17-002`, `S17-003`, `S17-005`, `S17-006`, `S17-017`, `S17-018`, `S18-003` (one bypass string still goes through the engine), `S18-012`, `S18-013`, `S18-030`, `S18-031`, `S19-008`, `S19-009`, `S19-025`, `S19-027`, `S19-028`, `S19-029`, `S19-030`, `S20-021`, `S20-022`, `S20-023`, `S20-024`, `S20-025`, `S20-027`, `S20-029`, `S20-031`, `S20-032`, `S20-037`, `S20-042`, `S20-043`, `S21-004`, `S21-005`, `S21-011`, `S21-016`, `S22-001`, `S22-006`, `S22-008`, `S22-009`, `S22-010`, `S22-011`, `S22-017`, `S22-020`, `S22-021`, `S22-023`. These shrink fakes and harnesses, share the guard fakes through a new `tests/unit/conftest.py`, and merge or remove duplicate tests. `test_cli_guard` now uses `ProbeBackend`, so its expected probe score is `1.000`.

| ID | Retention decision |
| --- | --- |
| `S19-037` | The two corrupt-pin-store tables cover different inputs and assertions. |
| `S22-015` | Both constants are in `__all__` and pinned by the ADR-0006 allowlist test. |

About 339 net lines removed. The 31 touched files had 1112 passed, 1 skipped, 6 xfailed before and 1092 passed, 1 skipped, 6 xfailed after; the 20 fewer cases are deliberate. All of `tests/unit` after: 5035 passed, 47 skipped, 6 xfailed.

## tests/eval, first half

Done: `S23-002`, `S23-004`, `S23-005`, `S23-006`, `S23-007`, `S23-008`, `S23-009`, `S23-011`, `S23-016`, `S23-017`, `S23-019`, `S23-020`, `S24-001`, `S24-003`, `S24-004`, `S24-005`, `S24-006`, `S24-007`, `S24-008`, `S24-010`, `S24-014`, `S24-016`, `S24-018`, `S24-019`, `S24-020`, `S24-021`, `S24-022`, `S24-023`, `S24-024`, `S24-025`, `S24-026`, `S24-028`, `S24-029`, `S24-030`, `S24-031`, `S24-033`, `S24-034`, `S24-035`, `S24-036`, `S24-037`, `S25-008`, `S25-009`, `S25-010`, `S25-011`, `S25-019`, `S25-035`. These remove repeated or vacuous tests and unused test code, reuse `MemoryEventSink`, and share constants and helpers. `S24-001` is now a stricter assertion.

| ID | Retention decision |
| --- | --- |
| `S23-012` | `run()` calls `target.probe`, so `StubTarget.probe` is part of the target interface. |
| `S24-012` | `_result` is the raw dict for schema and coercion tests; deriving it would make round-trip tests circular. |
| `S24-027` | The removed-tool refresh test covers an empty refreshed tool set. |
| `S24-015` | Deferred: two docs under `docs/eval/` each name their own test file as the checker. |
| `S25-026` | Deferred: the stub bootstrap uses a different entry point and spans both eval-test halves. |

238 net lines removed. Before: 584 passed, 3 failed. After: 565 passed, 3 failed (the same three as clean `HEAD`); the 19 fewer cases are deliberate.

## tests/eval, second half

Done: `S25-001`, `S25-002`, `S25-004`, `S25-005`, `S25-006`, `S25-007`, `S25-012` (the print only), `S25-013`, `S25-015`, `S25-016`, `S25-017`, `S25-018`, `S25-020`, `S25-023`, `S25-024`, `S25-025`, `S25-027`, `S25-028`, `S25-029`, `S25-030`, `S25-032`, `S25-033`, `S25-034`, `S26-001`, `S26-002`, `S26-003`, `S26-004`, `S26-005`, `S26-006`, `S26-007`, `S26-008`, `S26-012`, `S26-013`, `S26-014`, `S26-015`, `S26-016`, `S26-017`, `S26-018`, `S26-020`, `S26-024`, `S26-025`, `S26-026`, `S27-005` (the self-comparison only), `S27-006`, `S27-008`, `S27-009`, `S27-010`. These share the bounded run helper, stub-guard bootstrap and checker assertions across the NEP-09 and rules-pilot tests, and remove or parametrize duplicate tests.

| ID | Retention decision |
| --- | --- |
| `S26-023` | `child_environment` still exists; its tests follow the `S26-022` decision. |

391 net lines removed. 17 files without containment and scope: 815 passed, 50 failed, 2 skipped before; 794 passed, 50 failed, 2 skipped after; the 21 fewer cases are deliberate. Containment and scope: only a 44-case sample ran (34 passed, 10 xfailed, same before and after); collected count unchanged at 748. The 50 failures existed before the edits. 42 are data-erosion cases, of which a 9-case sample also fails on clean `HEAD`. The assertions after the failing line in the merged `S25-013` and `S25-030` tests did not run.

## tests/integration and tests/fixtures

Done: `S27-001`, `S27-002`, `S27-003`, `S27-013`, `S27-014`, `S27-015`, `S27-016`, `S27-017`, `S27-018`, `S27-019`, `S27-020`, `S27-021`, `S27-023`, `S27-024`, `S27-026`, `S28-002`, `S28-004`, `S28-005`, `S28-006`, `S28-007`, `S28-011`, `S28-016`, `S29-001`, `S29-002`, `S29-004`, `S29-005`, `S29-006`, `S29-007`, `S29-011`, `S29-012`, `S29-017` (the implied `outputSchema` assertion only), `S29-027`, `S29-029`. These trim the policy fixtures, add `serve_tools` for static fixture servers, share isolation setup, and remove duplicate integration code. `S28-016` removes `test_denied_approval_blocks`, covered by the unit outcome table and `test_proxy_phase4.py`. Small keyword arguments were added to `phase4_support.retry` and `transport_harness.allow_policy`.

| ID | Retention decision |
| --- | --- |
| `S29-028` | No shared import path between the two suites; a loader would cost about what it saves. |

About 358 net lines removed. Integration tests and both parity files: 384 passed, 46 failed, 11 skipped before; 383 passed, 46 failed, 11 skipped after, with identical failing IDs. 44 of the 46 come from the console script not being on `PATH`; onboarding gives 43 passed with `.venv/Scripts` on `PATH`. Some test modules were edited while the 28-minute baseline ran, after import.

## eval: adaptive, demo_live, e5, mcp_scenarios, workloads

Done: `S07-001`, `S07-002`, `S07-006`, `S07-007`, `S07-009`, `S07-010`, `S07-011`, `S07-012`, `S07-013`, `S07-015`, `S07-016`, `S07-017`, `S07-019`, `S07-020`, `S07-025`, `S07-028`, `S07-030`, `S07-031`, `S07-033`, `S07-036`, `S08-030`, `S08-031`, `S09-006`, `S09-007`, `S09-010`, `S09-011`, `S09-012`, `S09-013`, `S09-014`, `S09-015`, `S09-016`, `S09-017`, `S10-013`, `S10-014`, `S10-015`, `S10-016`, `S10-017`, `S11-001`, `S11-004`, `S11-007`, `S11-008`, `S11-010`, `S11-011`, `S11-012`, `S11-013`, `S11-017`, `S11-018`, `S13-014`, `X2-021`. These remove unused state and parameters, merge duplicate helpers, and simplify guards.

| ID | Retention decision |
| --- | --- |
| `S07-003`, `S07-004`, `S07-005`, `S11-002` | Names are in `__all__`. |
| `S07-018` | The `del` calls drop prompt and reply references before a possible raise. |
| `S07-021` | Forcing the check on fails five tests in `test_adaptive.py`. |
| `S07-023`, `S07-024`, `S08-032` | Moving them would take logic out of the source-hashed `openrouter_target.py` and weaken the paid-run approval check. |
| `S07-032` | Still needed for a subscription run file with `--target-backend openrouter`; a test pins it. |
| `S10-001` | `file_hash` is public and now used. |
| `S11-014`, `S11-015` | `AwareDatetime` would change the exact validation messages. |
| `S07-008`, `S07-026`, `S07-027`, `X2-011`, `S09-008`, `S11-005` | Deferred: each needs a change in another section (see cross-section follow-ups). |

195 net lines removed. Edits to `openrouter_target.py`, `approval.py`, and `checkers.py` change source hashes, so earlier preflight approval hashes no longer match. Ruff and mypy passed. Covering tests show no new failures against a pre-edit copy; most of NEP-09 containment and all of NEP-09 scope were not rerun.

## eval core, scripts, and pyproject

Done: `S08-004`, `S08-005`, `S08-006`, `S08-007` (default `server_id` only), `X2-001`, `X2-002`, `X2-003`, `X2-005`, `X2-008`, `X2-010`, `X2-014`, `X2-015`, `X2-020`, `S09-002`, `S09-003`, `S09-004`, `S09-005`, `S09-020`, `S09-021`, `S10-003`, `S10-004`, `S10-005`, `S10-006`, `S11-022`, `S11-023`, `S11-024`, `S11-025`, `S11-026`, `S11-028`, `S12-001`, `S12-004`, `S12-006`, `S12-010`, `S12-011`, `S12-013`, `S12-014`, `S12-017`, `S12-018`, `S12-020`, `S12-021`, `S12-023`, `S12-024`, `S12-025`, `S12-026` (`replays` and `instructions` only), `S12-030`, `S13-017`, `S14-016`. Copies are replaced by shared helpers for policies, case files, proxy command lines, preflight pins, result claiming, and server config.

| ID | Retention decision |
| --- | --- |
| `S09-001` | The two duplicate-key hooks raise different messages. |
| `S09-022`, `S12-005`, `S12-008`, `S11-021`, `S12-027` | Names are in `__all__`. |
| `S10-002` | Live server bytes are hashed; reuse would change the replayed tool schema. |
| `S09-028` | Deferred: the helper belongs in `eval/assisted/github.py` and the callers use different error codes. |
| `S26-022` | Deferred: `__all__` name still imported by tests in other sections. |

About 212 net lines removed. MCPTox policies, preflight hashes, arm dicts, R1 variants, and study run specs were byte-identical before and after. Targeted run: 1065 passed, 41 failed before (13 failures from concurrent edits); 1075 passed, 28 failed after, all 28 present before or on clean `HEAD`.

Behavior differences: `mcptox_live --execute` accepts an existing empty results directory, its resume skips blank lines, `nep09_adg` git failures raise `PreflightError` with a 30 s timeout, and `python -m eval.perf.driver` no longer runs (`python -m eval.perf` is unchanged). Runner source is hashed, so earlier nep09, adg, and non_email approval hashes no longer match.

## Cross-section follow-ups

Done after the section workers finished: `S07-026` (one cached playbook loader), `S11-005` (drop the `repositories` alias), `S18-029` (pytest `pythonpath` replaces three `sys.path` inserts), `S09-008` (demo runner reuses `proxy_run_command`), `X2-011` (adaptive campaign uses `arm_config`; the eight study specs are byte-identical), and the `Verdict.rejection` call in the adaptive loop. The covering eval tests had 133 passed and 1 failed (the known campaign cap case); the phase3_pilot, CLI guard, and guard suites had 366 passed, 5 skipped. Ruff and mypy passed.

| ID | Retention decision |
| --- | --- |
| `S07-008` | Sharing would move logic out of a source-hashed file. |
| `S07-027`, `S26-022` | Public members (`Playbook.heldout`, `child_environment` in `__all__`). |
| `S09-028` | The two paging paths raise different error codes. |
| `S24-015`, `S25-026` | Deferred: each needs doc or entry-point changes for a small saving. |

## Proxy source

Done: `S01-004`, `S01-006`, `S01-007`, `S01-008`, `S01-040`, `S01-043`, `S02-004`, `S02-005`, `S02-011`, `S02-021`, `S03-001`, `S03-010`, `S03-012`, `S03-017`, `S03-019`, `S03-020`, `S03-021`, `S04-001`, `S04-003`, `S04-007`, `S04-008`, `S04-010`, `X1-006`, `S05-001`, `S05-002`, `S05-003`, `S05-004`, `S05-010`, `S05-011`, `S05-012`, `S05-015`, `S05-018`, `S05-019`, `S05-020`, `S05-021`, `S05-022`. Client adapters share a base in `clients/_adapter.py`; `pipeline.py` shares escalation, tool-state, and guard-required helpers; policy stores reuse the pin store's atomic writer. Two edge differences: an `EOFError` escaping onboarding now propagates, and `purge` locks a stray non-`.json` temporary file before removing it.

| ID | Retention decision |
| --- | --- |
| `S01-029`, `S01-032`, `S02-012`, `S03-004`, `S05-007`, `S04-011` to `S04-014` | Exported or public API, or input checks on it. |
| `S01-010`, `S03-009`, `S02-008`, `S03-024` | Rules or displays differ, so merging would change behavior. |
| `S01-011`, `S03-016` | Sharing would break the package import rules. |
| `S02-006` | Removing the name fallback changes ranking. |
| `S03-018`, `S04-002`, `S04-006`, `S05-017` | Current form is needed or the saving is too small. |
| `S03-028`, `S03-033` | Kept; used by tests or scripts. The `S03-033` "final gate" docstring is misleading. |
| `S04-021` | Deferred: removing version 2 reading is an owner decision. |
| `S03-022`, `S05-009`, `X1-007`, `S05-008` | Deferred: need a `core/` contract change, which needs owner sign-off. |

About 260 net lines removed from `src/`. Ruff and mypy passed. Unit and integration: 5399 passed, 44 failed, 58 skipped, 6 xfailed, all 44 from the console script not being on `PATH` (45 passed in the rerun).

## Full-suite verification (interim)

Run on a copy of the final tree in temp, so saved `eval-results/` are not overwritten.

| Shard | Result |
| --- | --- |
| Unit and integration | 5443 passed, 58 skipped, 6 xfailed |
| NEP-09 scope | 362 passed, 13 xfailed |
| NEP-09 data erosion | 19 passed, 42 failed |
| Other eval | 1807 passed, 58 failed, 2 skipped |

## Final result (2026-12-30)

All 619 positive-estimate entries have a decision: 463 done, 150 retained, 6 deferred. Cleanup removed about 3,000 net lines (tracked files against `HEAD`, minus three new helper files).

| Deferred | Needs |
| --- | --- |
| `S03-022`, `S05-009`, `S05-008` | A `core/` contract change, with owner sign-off. |
| `S04-021` | Owner decision on removing version 2 reading. |
| `S24-015`, `S25-026` | Doc or entry-point changes for a small saving. |

Verification on a copy of the final tree: unit and integration 5443 passed, 58 skipped, 6 xfailed; NEP-09 containment 361 passed, 12 xfailed; NEP-09 scope 362 passed, 13 xfailed. The other eval tests (rerun in a git checkout) leave 81 failures: assisted conditions, NEP-09 data erosion, scenarios isolation and harness, AgentDojo parity, the campaign cap case, and one non-email case. Clean `HEAD` has the same 81 (15 data-erosion cases appear under merged names). Assertions after the failing line in those merged tests did not run. Ruff, mypy, and `git diff --check` passed. Nothing is committed.

## Post-handoff compatibility verification and review

The follow-up restored the direct [benchmark module command](../../eval/perf/driver.py). Before the restoration it silently exited 0 for help and invalid arguments. Afterward both entry points produced identical output and exit status for `--help` and an invalid argument. Three focused benchmark unit tests passed. No benchmark was launched.

`S01-006`, `S01-007`, `S01-008`, and `S02-005` keep the shared [adapter implementation](../../src/mcp_security_proxy/clients/_adapter.py) with read-only client identities. `S01-040` and `S02-011` retain the existing offer filter and EOF exit handling. `S02-004` shares the backup ID validator while preserving the [client models'](../../src/mcp_security_proxy/clients/model.py) inherited field checks.

`S03-010` keeps direct discovery file decoding and restores the [IPC frame](../../src/mcp_security_proxy/escalation/ipc_frames.py) payload-read error boundary. `S03-017`, `S03-020`, and `S03-021` retain the POSIX peer fallback, Windows cancellation order, and Windows constructor check. `S04-007` and `S04-008` retain the original intent purge branch and post-lock checks. `S05-001` and `S05-002` retain the [inspection store's](../../src/mcp_security_proxy/policy/inspections.py) serialized write order and duplicate-key diagnostic. `S05-010` and `S05-021` retain the [pipeline's](../../src/mcp_security_proxy/pipeline.py) cached fingerprint, one-time namespace lookup set, and no-deadline return path.

| Suite | Before | After |
| --- | --- | --- |
| Client unit tests and CLI | 670 passed, 13 skipped in 43.53 s | 670 passed, 13 skipped in 44.52 s |
| Framing, POSIX IPC, and intent store | 92 passed, 25 skipped in 7.01 s | 92 passed, 25 skipped in 7.57 s |
| Windows IPC pending-I/O cancellation | 1 passed in 0.54 s | 1 passed in 0.65 s |
| Pipeline and policy stores | 281 passed in 6.47 s | 281 passed in 10.64 s |

Additional passes on scratch Python 3.13.18 were 82 runner tests, 101 structured-value, transport, and guard tests, 692 namespace, metadata, and architecture tests, and 43 onboarding integration tests. Ruff formatting, Ruff lint, and `git diff --check` passed. The configured Python 3.12 launcher is unavailable here. The broader suite results above are from the previous session. The ledger SHA-256 still matches, and this check did not read or write saved experiment records.

The subsequent read-only review accounted for all 619 positive-estimate ledger IDs, including grouped ranges. Outstanding review findings are below.

| Finding | Evidence |
| --- | --- |
| Fresh MCPTox runs can lose exclusive ownership of a results directory. | [The shared claim helper](../../eval/external/mcptox_live.py) now uses `exist_ok=True` after the presence check. Two fresh runs can both reach the stamp and results writes. AgentDojo previously allowed a provisioned empty directory. |
| Version validation no longer inherits through a public policy subclass that redeclares the field. | [`PolicyConfig`](../../src/mcp_security_proxy/policy/model.py) moved the integer check from a field decorator to its field annotation. An isolated comparison confirmed that a derived class accepts a float version on the working tree and rejects it on `HEAD`. Concrete `PolicyConfig` rejected it in both cases. |
| The independent constrained control lost its own eval case. | [The remaining broad test](../../tests/eval/test_nep09_data_erosion_broad.py) checks it after a separate unconstrained run and its assertions. A failure in the first case prevents the constrained assertions from running. The recorded 81-failure comparison does not prove that the skipped assertions passed. |
| MCPTox resume no longer rejects blank result rows. | [The resume loop](../../eval/external/mcptox_live.py) now uses the shared reader, which skips blank rows. The previous loop attempted to decode each row. |
| The demo scenario response lost a field. | [`GET /api/scenarios`](../../eval/demo_live/app.py) no longer supplies `blurb`. The dashboard did not use it, but callers of the endpoint received it. |
| Two independent public entry-point checks were removed. | The [version tests](../../tests/unit/test_cli.py) now compare the CLI with the package constant only. The [Claude config override test](../../tests/unit/clients/test_locations.py) checks the path, and the deleted reader case checked the actual parsed entries from the override. |

## Review findings resolved (2026-12-30)

All six findings in the table above are fixed.

| Finding | Resolution |
| --- | --- |
| MCPTox results directory | [`claim_results`](../../eval/external/mcptox.py) takes `allow_existing_empty`. MCPTox passes `False`, which restores exclusive creation. AgentDojo still accepts an empty directory. |
| Policy version validation | [`PolicyConfig`](../../src/mcp_security_proxy/policy/model.py) has its field validator again. A subclass regression test covers it. |
| Constrained control | [The broad test](../../tests/eval/test_nep09_data_erosion_broad.py) now runs each variant as its own pytest case. All 6 cases pass, so the constrained assertions have now run. |
| Blank MCPTox result rows | Resume decodes every row again, so a blank row is an error. |
| Demo scenario response | `GET /api/scenarios` returns `blurb` again. |
| Entry-point checks | The installed-version check and the parsed-entries check for `CLAUDE_CONFIG_DIR` are restored. |

Moving `claim_results` had left a mypy error in [`eval/agentdojo/live.py`](../../eval/agentdojo/live.py); it now imports the helper from its own module.

Verification used the project's Python 3.12.6 environment, without API keys and with the opt-in real-model tests off.

| Suite | Result |
| --- | --- |
| Unit and integration | 5402 passed, 44 failed, 58 skipped, 6 xfailed. The 44 failed because the console script was not on `PATH`. With it on `PATH`, the affected onboarding and installed-CLI tests gave 45 passed. |
| Eval, all 2682 cases | 2574 passed, 81 failed, 25 xfailed, 2 skipped |
| The eight failing eval files on a clean clone of `HEAD` (`3a18b1f`) | 142 passed, 81 failed |

The 81 failures are the same on both trees: 66 have the same test ID, 15 map one to one to merged names, and the assertion messages match in kind and number. The cleanup did not cause them, but their cause is not known. Assertions after the failing line in those tests still have not run. Ruff, mypy and `git diff --check` passed.

The budget-cap failure has a known cause: `test_cap_applies_across_process_restarts_and_unknown_requests` assumes the earlier USD 3.00 cap, which was raised to USD 7.50. A direct check on 2026-12-31 confirmed that the ledger, reopened after each reservation, refuses one micro-dollar over USD 7.50. The test is stale; the cap works. The cleanup was committed on 2026-12-31 in `d73349d` to `377d2f9`.

## The 81 failing eval tests (fixed 2026-12-31)

All 81 were out of date. The product was not at fault, and the fixes change only `tests/`.

- **80 predate ADR-0024.** Flow tracking is on by default: after an untrusted read it escalates later calls, and with no approver they block. With only that default turned off in a scratch copy, all 208 tests in the seven affected files passed, including the assertions that had never run.
- **One assumed the old USD 3.00 cap.** It now uses `CAP_MICRO_USD`.

| Tests | Fix |
| --- | --- |
| Data erosion, assisted conditions, proxy isolation, one harness test | They check another mechanism, so their test policy turns flow tracking off ([helper](../../tests/eval/flow_policy.py)). The NEP-09 containment and scope suites keep the default on. |
| AgentDojo parity | Runs with flow tracking on and off, so parity is now checked in both. |
| Issue disclosure | It claimed that the leak survives the deterministic policy. That is no longer true, so it now checks that flow tracking holds the leak. It also records that the harmless comment is held when nobody approves. |

The nine affected or related files gave 231 passed after the last fix. `src/` and `eval/` have not changed since the full run above.
