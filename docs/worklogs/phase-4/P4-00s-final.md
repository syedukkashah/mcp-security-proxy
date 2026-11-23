# P4-00s integrated client acceptance: partial, owner gates open

Date: 2026-11-21. Task `task_d71c63fca3cc`, dispatch `ctx_da87b2b84283`, run
`run_b8feabf0af82`. Branch `syedukkashah/galeocerdo-p4-live`; exact initial clean
HEAD/source `71be673cf60202ea2af36e2eaba1f3a46ccf27be`. No production source was changed.

## Acceptance completed and limits

Read AGENTS, brief, Phase 4 plan, CONTRIBUTING, architecture, ADR-0011/12/13, approval
and intent guides, existing spike/helper/tests and evidence. Enabled Notion skills and
the approved guide were fetched with `instructions_version=0.0.6`; no repository facts
were duplicated into Notion. The coordinator explicitly conveyed owner authorization
for this replacement Codex worker. No helpers, other worktree/session inspection,
whole-phase review, pushes, merges, account access or guard downloads were performed.

The configured Orca executable initially appeared missing under sandboxing. After
the owner supplied the Windows addendum, visible Test-Path errors confirmed access
denial; the same native executable worked with approved escalation. Runtime guide,
dispatch mailbox and diagnostic ACK succeeded. No PATH/install/runtime change occurred.

Measured native Claude Code 2.1.329 with temporary profiles and strict fixture configs:

- Observer-only default probe: helper exit 0, native tools/list protocol 2026-07-28,
  form capability true, exact synthetic startup ID match, then login rejection.
- Six combined observer/integrated-proxy attempts: default and legacy override for
  each of form/terminal/intent. Every isolated auth and startup exited 1, login required;
  every helper attempt exited 1 because the observer failed after temp relocation.
  Each scenario has two actual send_email listing checks, zero call_checked events and
  zero upstream tool calls. This proves listing requests reached the integrated proxy;
  it does not prove the paired protocol/session/capability observation or any form.
- The observer rejected the prepared root when its subprocess TEMP changed to root/tmp.
  Corrected that helper check and the integrated listing predicate (an escalated
  descriptor is visible). The corrected combined native probe is still unrun.
- Automatic approval review rejected an additional diagnostic `claude --print` launch
  because it could consume paid quota; it never executed and was not bypassed. A later
  help-only invocation succeeded. No authenticated/model turn or measured quota failure.

All human/native form cases remain open: correct, wrong, cancel, decline and 120-second
timeout in both eras; Claude modern retry/model visibility; single-use/new consent;
terminal-only approval and keyboard behavior; live hook equality, drift and named/unnamed
destinations. The closeout contains exact owner actions and separates SDK/process evidence.
This is not a successful live-acceptance closeout or a Phase 4 gate pass.

## Owned changes

- `scripts/phase4_spike/p4_00s.py`: confine TEMP/TMP/TMPDIR for approval discovery,
  accept that confined child root, optionally probe the integrated scenario alongside
  the observer, require fresh nonblocked listing evidence and no tool-call attempt,
  and print the legacy override in owner specs. No authenticated auto-launch added.
- `tests/integration/test_phase4_spike.py`: subprocess path-isolation/hook coverage,
  fresh/stale/missing/blocked/call-attempt listing predicates, legacy owner specs,
  both-era decline/timeout callbacks, and correlated SDK retry events. The latest
  exact-boolean/same-record protocol/session/method/capability regressions are preserved.
- `docs/research/phase-4/P4-00s-closeout.md`: current integrated evidence, honest
  native-versus-simulated matrix, and short owner action list; old snapshot retained.
- This worklog. No other files owned by another task were edited.

## Commands and observed results

Host Python 3.12.6 with permitted escalation ran `-m uv` for locked setup; checks used
that worktree's resulting Python. No global installation or optional guard extra.
Machine-specific executable/fixture paths are deliberately omitted from this record.

| Command/check | Actual result |
|---|---|
| `git status --short --branch`; `git rev-parse HEAD` | Clean task branch; exact base above |
| `uv sync --locked` | Resolved 73 packages; installed 45; MCP/mcp-types 2.3.0 |
| Integrated root and `approve` help | Exit 0; approve/mode/hook commands present |
| `hook user-prompt --help` | Silent hook exit path; not used as hook UI evidence |
| Three prepared `policy validate` invocations | Exit codes `[0, 0, 0]` |
| Native probes | Exact limited results above; no combined pass claimed |
| Local isolated `claude --bare --help` | Exit 0; inspected restricted/strict/config/session flags |
| First expanded helper run | `5 failed, 49 passed in 45.25s`; assertions incorrectly read nonexistent call_id; corrected to event_id, no production change |
| `.venv/Scripts/python.exe -m ruff format --check .` | `295 files already formatted` |
| `.venv/Scripts/python.exe -m ruff check .` | `All checks passed!` |
| `.venv/Scripts/python.exe -m mypy` | `Success: no issues found in 68 source files` |
| `.venv/Scripts/python.exe -m pytest tests/integration/test_phase4_spike.py` | `58 passed in 40.96s`; final helper state |
| Scoped approval/intent/process run | `366 passed, 10 skipped in 222.86s (0:03:42)`; POSIX permission skips; ran before the last root-validation/predicate regression additions, which the 58-case run covers |
| Six generated owner specs | All restricted/strict, temporary state and legacy/default environment selections checked; no client launched |
| Full suite via direct venv Python (interrupted) | Console-script smoke failed because venv Scripts was not on PATH; targeted reproduction `1 failed, 1 passed in 2.18s`; restarted with actual `uv run pytest`, without editing repository code |
| Final format/lint/type pass | `296 files already formatted`; `All checks passed!`; `Success: no issues found in 68 source files` |

Final full verification:

```text
host Python -m uv run pytest
3575 passed, 39 skipped in 563.54s (0:09:23)
```

The 3,614 collected cases include all 58 final helper cases. Skips are 16 POSIX
IPC/identity checks, 10 POSIX intent permission checks and 13 opt-in/real-model checks.
There were no warnings shown. The final full run used the documented uv environment,
including the installed console script, and followed the last helper/test edit.
`git diff --check` returned no output, exit 0. A diff of `src`, `pyproject.toml` and
`uv.lock` against the exact base returned no output. `uv build` was not rerun because
production/build inputs are unchanged; native/human acceptance remains the blocking work.

No native Linux run, publication CI, human terminal action, authenticated Claude turn or
second-account proof is claimed. Type analysis does not substitute for Linux execution.

## Deviations, blockers and handoff

No design/shared-contract change or production fix. TEMP confinement was necessary to
honor the task's prohibition on discovering other running instances. Existing native
startup attempts remain failed evidence rather than being retroactively relabeled passes.

The owner must supply physical terminal input for the existing manual terminal driver;
this needs no Claude quota. Real Claude forms/hooks/drift additionally require separately
approved isolated authentication, available quota and consent to model turns. The
coordinator must resolve the automatic-review rejection before further prompt launches.
Native Linux/Windows keyboard proof and the reserved one-time whole-phase review remain
separate gates. Codex live/link and second-account proof retain their prior explicit
deferrals. No other acceptance case is silently deferred or passed.

Commits are atomic on this child branch; no pushes or PR operations. The completion
message supplies the actual final hash and `git log --oneline`; a document cannot include
its own eventual commit hash.
