# P4-01c / P4-06: Windows control-pipe accept timeout fix

Date: 2026-11-22. Focused implementation/fix task `task_384bc716495c`.
Base: `3ac7ff3d9761b12d98fd66315af9ff4e2478cce0`, tree
`34b85094a80faecca5f863b66628b3383cd67ff2` (both verified locally).
This is not the independent whole-phase review or a Phase 4 gate closure.

## Failure and causal evidence

Fetched the exact failed hosted job through the existing authenticated `gh` CLI:
[run 45018276614 / job 137195254395](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/45018276614/job/137195254395).
The log records Windows Python 3.12.10, **3 failed, 3607 passed, 39 skipped in
440.26s**. The failing process cases were:

- `test_mode_change_during_form_revokes_consent_and_never_resets_budget[modern]`
- `test_terminal_grants_do_not_cross_instances_or_survive_restart[modern]`
- `test_oversized_subject_is_complete_or_unapprovable[terminal-handshake]`

Each failed while reading the four-byte control-response header with WinError 233
through `ControlClient.request`, `ipc_frames.receive`, and `WindowsPipe._io`.
The coordinator supplied exact-tree provenance for checkout `e48e09c`; this worker
verified the local base/tree and retrieved the failure log, without rerunning CI.

The endpoint disconnected its Windows listener in `finally` on **every** accept
attempt, including a cancelled idle accept. Cancellation drains the outstanding
native operation, but does not reserve the pipe against a newly arriving client.
A client can successfully connect and queue its complete request after cancellation
and before the Python timeout handler runs. The unconditional cleanup then calls
`DisconnectNamedPipe` on that new connection, before any request dispatch.

The regression synchronizes that exact interval with thread events around the real
native `WindowsPipe.accept` and official client's complete frame send. It does not
fake API errors, retry requests, or add timing sleeps. Against unchanged production
code, its request variant failed with **WinError 233 at `ipc_windows.py:455` while
reading the response header**, matching the hosted stack; its closed-peer variant
passed (**1 failed, 1 passed, 18 deselected in 4.20s**). This establishes a concrete
transport teardown defect without requiring server saturation, exhausted exchange
deadlines, or the process test harness to reproduce it. Hosted logs do not contain
server-side timing instrumentation, so attribution of each hosted occurrence to this
particular interleaving remains an inference supported by that causal reproducer.

Primary Windows API references, consulted 2026-11-22:

- [ConnectNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-connectnamedpipe):
  a client may connect before the next accept; `ERROR_PIPE_CONNECTED` represents
  a usable connection. A previously closed peer instead requires disconnection.
- [DisconnectNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-disconnectnamedpipe):
  forces the client off the pipe and discards unread data.

## Change and acceptance

Only idle **accept** timeouts suppress Windows disconnection. The next native
accept serves an already connected client through the existing
`ERROR_PIPE_CONNECTED` handling. Other accept errors still reset closed peers,
and timeouts/errors after a connection was accepted still disconnect that exchange.
There is no client retry or protocol, ACL, identity, public/core contract, or ADR
change. Authentication, instance binding, frame limits, the two-second exchange
deadline, overlapped cancellation completion, bounded resources, and serialized
approval/mode state remain on their existing paths.

The final native regression has three variants: a complete official request, a peer
that closes before the next accept, and a peer that stays connected without sending
a frame. Each also verifies a subsequent official request succeeds without retry.
The silent-peer variant observes deadline-driven disconnection before proceeding.
Only these new native Windows cases are platform-marked; no existing test or
assertion was weakened or skipped. The existing Phase 4 process suite supplies
mode/budget, single-use, stale/restart, full-display, and both-protocol-era coverage.

Actual edited subset of the assigned ownership:

- `src/mcp_security_proxy/escalation/endpoint.py`
- `tests/unit/escalation/test_terminal_endpoint.py`
- `docs/worklogs/phase-4/P4-windows-control-fix.md`

## Commands and observed results

Local platform: Windows, CPython **3.12.6**, locked base dependencies; no guard extra
or model loaded. The installed `uv` was invoked by its existing absolute executable
path because this shell did not resolve bare `uv`. Commands below use its portable
name. The sandbox hid existing executables and blocked GitHub network access;
permitted tool escalation was used for the same configured native Orca executable,
`gh`, and repository verification. No tools were globally installed.

| Command | Observed result |
|---|---|
| `git status --short --branch`; `git rev-parse HEAD 'HEAD^{tree}'` | Clean assigned child branch at the base/tree above before edits. |
| `gh run view 45018276614 --job 137195254395 --log-failed` | Retrieved exact failed-job log; hosted result above. Initial sandbox network attempt failed; same command succeeded with permitted access. |
| `uv sync --locked` | Resolved 73 packages; installed 45; project environment created successfully. |
| `uv run pytest tests/unit/escalation/test_terminal_endpoint.py -k arriving -vv` (before production fix, initial two variants) | **1 failed, 1 passed, 18 deselected in 4.20s**; request variant reproduced WinError 233. |
| `uv run pytest tests/unit/escalation/test_terminal_endpoint.py tests/unit/escalation/test_ipc_windows.py tests/unit/escalation/test_ipc_frames.py -q` (initial fix) | **67 passed in 5.25s**. |
| Same focused command after adding silent-peer coverage and freezing code/tests | **68 passed in 7.52s**. |
| `uv run pytest tests/unit/escalation/test_terminal_endpoint.py -k arriving -q` (three separate repetition runs after freeze) | **3 passed, 18 deselected** each, in **3.78s**, **3.75s**, **3.74s**. |
| `uv run pytest tests/integration/transport/test_proxy_phase4.py -q` | **42 passed in 182.88s**, including all three hosted failing cases and both protocol eras. |
| `uv run ruff format --check .` (after code/tests freeze) | **305 files already formatted**. |
| `uv run ruff check .` (after code/tests freeze) | **All checks passed!** |
| `uv run mypy` (after code/tests freeze) | **Success: no issues found in 69 source files**. |
| `uv build` (after code/tests freeze) | Successfully built source distribution and `mcp_security_proxy-0.1.0.dev0-py3-none-any.whl`. |
| `uv run pytest` (after code/tests freeze, one full run) | **3613 passed, 39 skipped in 636.74s (0:10:36)**; exit 0; the existing 39 platform/model skips remain. |
| `git diff --check` | Passed, no output. |

All required local checks passed on the frozen source and tests. The final change
is delivered as one atomic commit with subject
`fix: preserve Windows clients after idle accept timeout` on the assigned child
branch; its exact commit/tree IDs and `git log --oneline` output are included in the
dispatched completion report. The tree is left clean without pushing. No redundant
full-suite rerun was needed after the final inputs passed.

## Limitations, deviations, and remaining gates

No ownership deviation or architectural escalation was needed. No push, PR change,
merge, CI rerun/configuration change, model download, external inference, real client
configuration access, or Phase 5 work was performed. No other worker was started.

Linux execution and local Python 3.12.10 execution were **not run**. Local 3.12.6
results do not certify hosted 3.12.10 or Linux behavior. Publishing and exact-candidate
hosted verification remain the coordinator's work. Human/native-client manual
acceptance and the one final independent Astra whole-phase review remain separate
gates; this worker performed no human UI acceptance and makes no hosted-success or
phase-closure claim. All source-code/test changes are frozen before final checks;
subsequent changes to this worklog record observed evidence only.
