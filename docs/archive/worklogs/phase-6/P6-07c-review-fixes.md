# P6-07c review fixes: model-directory test tripwire

Date: 2026-11-30. Task `task_d2b6a59c42af`, dispatch `ctx_240453d134dc`.
Owner-authorized Phase 6 Codex worker; Astra orchestrator retains design/review authority.
Branch `syedukkashah/p6-guard-review-fixes`, isolated at
`0a13cbaa670ed3649c066fd251bce7c0f9376015`. The original
`syedukkashah/p6-07c-models-dir` branch/worktree was preserved.

Read the canonical brief, AGENTS, CONTRIBUTING, architecture overview, ADR-0009,
[Phase 6 Q16/P6-07c](../../../plans/phase-6.md), the
[original worklog](P6-07c.md), and the independent P6 review's R1/R2/R3/R9 findings and
synthetic proof script. This follow-up changes only test protection and its documentation;
product behavior, dependencies, accepted decisions, session/CLI contracts and the plan are
unchanged. No real client configuration/model contents were accessed, no model tests or
downloads were run, and no external inference was used.

## Findings closed

- **R1:** a lexical allowance match no longer grants a read on its own. The freshly resolved
  target must stay within the originally authorized resolved model root and avoid protected
  client/config/state paths. Root-link retargeting cannot authorize a different resolved root.
  Synthetic subprocess cases exercise child junctions/symlinks to client, config, state and
  unprotected outside directories, plus a permitted internal model-tree link.
- **R2:** removed the path-resolution cache. Every audited pathname is normalized against
  the current cwd and link layout. A read-then-chdir-write regression leaves the synthetic
  weights intact and fails the child session even when the exception is swallowed. Another
  case reads an ordinary link, retargets it to a planted client directory, and checks denial.
- **R3:** retain separate data/config/state roles and independent client roots instead of
  subtracting proxy paths from client protection. Distinct config/state descendants cannot
  become model roots. If config/state resolve to the data root, only its default `guard/models`
  subtree is eligible. Both standalone/default positive cases and config/state/client negative
  cases run with synthetic distinct and aliased roots on every OS, including exact client/data
  aliasing. A final boundary check also rejects a whole filesystem/drive root before any read;
  its containment prefix must not acquire a duplicate separator.
- **R9:** rename/replace, remove/rmdir and recursive removal check ancestors of the model root
  as well as descendants, in lexical and resolved forms. Both rename operands are checked.
  Ancestor attempts fail the subprocess session; ordinary absolute-path sibling create,
  write, rename and removal beside a standalone model root still work.

Violations continue to mark the whole pytest session failed when caught. The absent-opt-in
behavior and client-path protection remain covered by the existing isolation/guard cases.

## Descriptor-relative scope and residual limits

The `open` audit event omits `dir_fd`. Under model opt-in, a Python `os.open` wrapper rejects
relative descriptor-based opens, and audit events reject relative descriptor-based mutations.
This deliberately includes unrelated descriptor-relative operations: use absolute paths.
The wrapper is installed only with a model allowance; it does not change ordinary sessions.
Three real POSIX `dir_fd` subprocess cases cover open/remove/rename; they skip on Windows.
The guard's own isolated temporary root is cleaned after reporting with the tripwire briefly
inactive because POSIX `shutil.rmtree` uses descriptor-relative operations internally.

This is a **test tripwire, not an OS security sandbox**. Existing descriptors, previously
captured/native open functions, hard-link aliases, unaudited native I/O and filesystem races
can escape its checks. Child processes inherit redirected environment variables, not this
Python audit hook; explicit child-process paths are not guarded. No Linux execution, race
resistance or arbitrary native-call coverage is claimed by this Windows result.

## Files

- `tests/conftest.py`
- `tests/integration/test_models_allowance_guard.py`
- `docs/guard.md`
- `docs/development/testing.md`
- `docs/worklogs/phase-6/P6-07c-review-fixes.md`

## Validation

Used the existing original worktree's dependency environment through its Python interpreter,
with `PYTHONPATH` pointing at this worktree's `src` for pytest. There is no local `.venv` here
and `uv` was not callable in this session; no dependency installation or environment change
was made. The host permitted escalation was needed for the configured Orca executable and
the existing interpreter after sandbox access failures; neither had to be replaced.

Actual focused command, from this worktree (PowerShell):

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
& '../p6-07c-models-dir/.venv/Scripts/python.exe' -m pytest tests/integration/test_models_allowance_guard.py tests/integration/test_client_config_guard.py tests/unit/test_client_config_isolation.py tests/unit/test_cli.py tests/unit/test_session.py -q
```

The first iteration reported `1 failed, 147 passed, 4 skipped in 93.72s`: the new sibling
control had incorrectly put an ordinary write inside the still-protected proxy data tree.
Moving that control beside a standalone synthetic model root corrected the test without
weakening the guard. The next run reported `148 passed, 4 skipped in 99.62s`.
Final verification after the volume-root boundary correction reported
`149 passed, 4 skipped in 95.58s`. The skips were three POSIX descriptor-relative cases and
the existing POSIX-only Claude-Data isolation case on Windows.

Actual check commands used the same interpreter with `-m ruff format --check .`,
`-m ruff check .`, and `-m mypy`. Final outputs: `426 files already formatted`,
`All checks passed!`, and `Success: no issues found in 109 source files`.
`-m ruff format` was used on the two changed Python files to correct intermediate formatting
and long-line findings; those findings were resolved before completion. `git diff --check`
also passed.

A temporary probe ran one regression for each of R1/R2/R3/R9 against a temporary copy of
`git show 0a13cba:tests/conftest.py`, selected through a pytest collection plugin. The actual
pytest result was `4 failed in 10.04s` (exit 1, as expected); the probe exited 0 after checking
that failure status. Each old-guard subprocess had incorrectly passed its synthetic operation,
which made the new protection assertion fail. No tracked source was swapped for this probe.

**Not run:** full pytest, `scripts/ci_local.py`, build, Linux/POSIX execution, or real-model
tests. The orchestrator reserved the single full-matrix slot for the adapter; this worker did
not use it. PR 135 still needs review and CI, and this follow-up inherits no passed matrix.

## Deviations, remaining work and commits

No scope/architecture deviation or design decision was needed. Direct Python module
invocations replaced unavailable `uv run` commands using already-installed dependencies.
The only remaining work is orchestrator review and fresh matrix/PR validation after slot
allocation; no implementation blocker remains. Repository-recoverable changes were kept in
this worklog rather than duplicated into Notion.

Implementation commit: `b1704731dbf2d7fc57983c5c8f1f8b1fe907783c`
(`test: close model directory allowance guard bypasses`). Boundary commit:
`68b117b195944ac64acea347e2fbb3850ef85488`
(`test: reject filesystem roots as model allowances`). The documentation commit hash and
final branch log are included in the completion report. No push,
merge, rebase, force push, branch deletion or AI attribution was performed.

## 2026-12-01: completed candidate-stack matrix

Task `task_b01f8485a8ff`, dispatch `ctx_f8a9137aa96b`. This dated completion evidence
supersedes the earlier pending-CI status above; the earlier commands/results remain historical.

The completed stack was tested at exactly
`a5d2a908a3fc92fcc35b81f03c1b2dca07ff5d15`, on canonical foundation
`1fb27266874aac610d660827c1bb09df80944df3` and guard slice
`5b9fc4defc5cca34e4d9c553035336b303bce61e`. Its readiness regression is inherited from
canonical ancestor `a8d6c4bc0811a376248cebb31289737304031b15`, without another cherry-pick.
All ten P6-07c file blobs at that tested head equal reviewed source
`fea60753a5e022689cf8567d7b1eca43059538ec`; the only other nine changes from the shared
baseline are the exact approved foundation blobs.

The orchestrator observed `scripts/ci_local.py` finish with exit 0 at that tested commit.
This documentation task read the existing summary and all six job logs; it did not run CI,
tests, installs or models. `summary.txt` identifies the tested commit and the pinned image
`ghcr.io/astral-sh/uv@sha256:f6da342fe598dc462a7e6f61e7b3bf7fc84e381467efbdf29ccc1d32f2fc68a4`.
The recorded start is `2026-11-30T20:57:40+00:00` (UTC). Linux jobs use the runner's clean
Git-archive export of that commit; the Windows log explicitly records its detached checkout.

| Job | Actual result |
|---|---|
| lint | Passed: 433 files already formatted; Ruff passed; mypy found no issues in 112 source files |
| build | Passed: sdist and wheel built; installed wheel reported `mcp-security-proxy 0.1.0.dev0` |
| Linux Python 3.11.18 | 4843 passed, 56 skipped in 499.18s |
| Linux Python 3.12.16 | 4843 passed, 56 skipped in 455.74s |
| Linux Python 3.13.18 | 4843 passed, 56 skipped in 434.02s |
| Windows Python 3.12.6 | 4840 passed, 59 skipped in 795.65s |

The Windows count comes from the actual pytest result in `test-windows.log`; the summary's
last successful Windows line is temporary-worktree cleanup. Log filenames are `lint.log`,
`build.log`, `test-3.11.log`, `test-3.12.log`, `test-3.13.log` and `test-windows.log` in the
orchestrator's `p6-guard-ci-a5d2a90` evidence bundle. Full log digests and exact private artifact
locations are recorded in the private publication-evidence manifest and completion report.

The later publication-evidence commit changes only this worklog. It was not itself the matrix
target: source, tests, dependencies, runner and every other tracked file remain byte-identical
to tested `a5d2a90`. The private manifest records the later documentation head, exact ancestry,
updated two-dot/three-dot sizes and the one-file documentation-only difference. No fresh
execution is claimed for that documentation head.

Linux CI now exercises the portable synthetic guard tests, including POSIX descriptor cases;
the Windows descriptor cases remain skipped. This does not validate real guard models on
Linux, macOS or any new inference stack: real-model cases remain opt-in and skipped in CI,
and the optional eval dependency group is absent. The tripwire still is not an OS sandbox:
existing descriptors, captured/native calls, hard-link aliases, unaudited native I/O,
filesystem races and explicit child-process paths remain outside coverage. Under opt-in,
descriptor-relative operations remain conservatively restricted.

Root accepted the corrective review and source packaging proof before this matrix. Actual
current-main/base reconciliation, final draft review and publication remain with root. The
unchanged ADR-0009 draft note retains its separate review/delivery classification gate;
preparing evidence grants no owner-reserved decision approval or merge authority. Original
refs, the earlier guard candidate and PR135 remain untouched; no push or PR mutation was made.
