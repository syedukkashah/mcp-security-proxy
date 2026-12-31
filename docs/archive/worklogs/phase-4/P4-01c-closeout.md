# P4-01c terminal channel and runtime control closeout

Date: 2026-11-21. Task `task_5cbec89639f5`, dispatch `ctx_a2d653fb7c86`.
Branch: `syedukkashah/P4-finish-terminal`.
Exact starting base: `8af0da55037bf37922e6003a5c24e0fae8bf3d39`
(`phase-4/pr-22-ipc-proof`); starting HEAD matched and the working tree was clean.
Reviewed source `d3793d575c492aff4ffb72d48b860ad5e32ab9c9` is an ancestor;
no other implementation snapshot or sibling lane was imported.

## Scope and acceptance

The remaining P4-01c feature implementation is present. It is optional: neither an absent
`[approval]` section, `terminal = false`, nor evaluation mode `none` starts an endpoint.
The previous UI hold was lifted for this assignment. The owner-authorized Codex exception
applied; this worker used no helper workers, model switches, global installation, guard
extra, model download, external inference, real client configuration or second-account probe.

**This does not close the IPC proof or Phase 4 merge gate.** The existing
[draft IPC proof](../../research/phase-4/P4-01c-ipc-proof.md) still lacks the explicitly
deferred actual second-local-account denial. Native Linux/POSIX execution, the publication CI
matrix, real Windows/Linux human keyboard/autorepeat checks and the owner/live-client phase
checks are not claimed. Mocked input and real same-user Windows IPC tests do not establish
human presence, another principal's denial, or a Linux runtime result.

| Acceptance area | Implementation and evidence |
|---|---|
| Complete immutable subject | Complete basis-bound escaped display stored as an immutable string, including nested argument keys/values, fixed reason texts and descriptor fingerprint; oversized inspect envelopes are denied before recording a question |
| Shared table and budget | The form and terminal approvers share one table and the existing `reserve_question`; duplicate pending calls and exact grants reuse consent without spending new budget, including retries that newly advertise form capability |
| Single use and idempotency | Terminal grants bind session, basis, revision and expiry; changed subjects cannot consume them; repeated grant replies do not renew deadlines; exactly one matching retry consumes consent before existing pipeline rechecks |
| Authenticated strict v2 | Exact schemas for list/inspect/grant/mode_status/mode_prepare/mode_commit, exact instance binding, constant-time token comparison before data, bounded metadata pagination and unchanged 1 MiB strict framing |
| Protected discovery and OS identity | Fresh random identifiers/token, exclusive atomic protected publication, strict discovery schema and endpoint type/name matching; reviewed Windows/POSIX primitives are reused; client verifies OS owner identity before sending credentials |
| No weak platform fallback | The POSIX primitive now refuses when no peer-identity API exists; Windows explicit DACL/first-instance/local-only/server-SID checks are retained |
| Serialized runtime state | Only the proxy event loop dispatches mode/table operations; the I/O thread owns no state mutations; the existing final pipeline/transport gate remains unchanged |
| Lifecycle | Endpoint starts inside redirected stdio lifetime before proxy serving; timer enforces expiry; shutdown invalidates consent and removes only the matching own discovery record/listener/empty own directory; cancellation and changed/identical-byte replacement-record preservation are tested using object identity |
| Real commands and menus | Public installed console and `python -m` paths dispatch approve/mode without SDK/guard/full CLI imports; both TTYs are required for approve and weakening, with exact instance selection and no implicit retarget |
| Deliberate display and input | Persistent approve menu with m/q, separate mode menu, complete internal paging, default-no ASCII y/yes, drained queued keys, no hidden commands during paging/confirmation, no external pager or batch flag |
| Viewport and refresh | Pager queries actual stdout geometry rather than environment overrides; reserves prompt/echo/margin, acknowledges every page, refuses unusable sizes and repeats/reflows the current page on resize; presentation-only timer redraw preserves partial confirmation input, prepared nonce and list cursor, while actual revision/expiry/state changes refuse stale consent |
| Modes and leases | Existing mode controller resolves effective overrides server-side; direct strengthening, default-denied weakening, opted-in confirmation, prepared nonce single use, revision binding and existing non-renewing lease/fallback rules are preserved |
| Privacy | No new sensitive logging; prompt text is absent from discovery/protocol/events; subjects are released when entries end; completed request/future/inspect responses do not remain in the idle endpoint; terminal scrollback still contains deliberately displayed arguments |

The operational coordinator granted a narrow ownership extension for `__main__.py` early
approve/mode dispatch, preserving the existing early hook path. The stdio lifecycle accepts a
standard-library `AbstractAsyncContextManager`, preserving the architecture's prohibition on
transport importing escalation. The requested intent reason text now exactly matches the
settled fixed pipeline template; intent/pipeline/router and their future CLI handoff were
otherwise untouched. CLI/transport ownership is released only with the final worker report.

## Independent review corrections

- R-T1: `d38516b` reuses exact terminal pending/granted consent before new-question channel
  selection, after carried-answer handling. Tests cover a newly capable form retry with both
  exhausted and available budgets. The operational coordinator reported independent closure.
- R-T2: `f792616` scopes each IPC exchange's packet/future/result to a helper, clears ended
  entry displays, and protects startup cancellation. A native weak-reference regression
  proves the inspect response is collectible after expiry while the endpoint remains idle,
  with no subsequent request to overwrite it. Independent closure was reported.
- R-C1: `7f2e570` corrects viewport accounting and resize handling; narrow, short, resize,
  output-descriptor/environment and final-page acknowledgement regressions were run.
  Independent closure remains subject to the coordinator's review.
- R-U1: `b1f06ba` first separates countdown changes from consent freshness; `c1e6453` completes
  presentation-only redraw without restarting an approval or weakening input, changing the
  prepared nonce, draining fresh input a second time or resetting a later list page. Tests
  hold a partial `y` across a two-second tick, then finish `es`, for both call and mode consent;
  true expiry refuses consent and the original lease deadline is preserved. This was found
  locally during closeout and independently reported by the reviewer at the preceding head.
- `4c73f86` strengthens own-file cleanup: both the file identity and its protected contents
  must match before removal. A native test preserves an identical-byte replacement while
  keeping the original inode alive to rule out accidental inode reuse.

## Ordered implementation boundaries

Each row is based on the preceding row, starting from the exact base above. No push, PR,
merge, shared rebase, branch deletion or AI attribution was performed.

```text
2d57ca8 feat: add shared terminal grants and authenticated approval control
debd455 feat: serve terminal control through protected local discovery
ceaa6f1 feat: add bounded interactive terminal input and full paging
d38516b fix: reuse exact terminal consent before selecting a new channel
f792616 fix: release terminal inspect responses before waiting for clients
7f2e570 fix: page complete subjects within the actual terminal viewport
bc939cd feat: wire persistent terminal approval and runtime mode menus
dd60053 style: keep terminal control error text within the lint limit
b1f06ba fix: keep lease countdown refresh separate from consent freshness
4c73f86 fix: preserve replacement discovery files by object identity
c1e6453 fix: preserve consent input and list position across timer redraws
```

Changed-line sizes are respectively 620, 611, 251, 95, 118, 164, 819, 3, 41, 30 and 221.
Publish `bc939cd` plus `dd60053` as one tested review unit: the final fixed error literal
introduced a 103-character line after the previous lint check; the correction is an explicit
follow-up, preserving the commit history. Every proposed appended review unit is below 1,000
changed lines. The report's documentation-only commit follows these boundaries; its exact
hash is provided by the final branch log/completion message.

## Files created or modified

```text
src/mcp_security_proxy/__main__.py
src/mcp_security_proxy/cli.py
src/mcp_security_proxy/escalation/__init__.py
src/mcp_security_proxy/escalation/approver.py
src/mcp_security_proxy/escalation/client.py
src/mcp_security_proxy/escalation/console.py
src/mcp_security_proxy/escalation/discovery.py
src/mcp_security_proxy/escalation/endpoint.py
src/mcp_security_proxy/escalation/ipc_posix.py
src/mcp_security_proxy/escalation/modes.py
src/mcp_security_proxy/escalation/prompt.py
src/mcp_security_proxy/escalation/protocol.py
src/mcp_security_proxy/escalation/table.py
src/mcp_security_proxy/escalation/terminal.py
src/mcp_security_proxy/escalation/ui.py
src/mcp_security_proxy/transport/stdio.py
tests/unit/escalation/test_terminal_console.py
tests/unit/escalation/test_terminal_control.py
tests/unit/escalation/test_terminal_endpoint.py
tests/unit/escalation/test_terminal_posix_identity.py
tests/unit/escalation/test_terminal_ui.py
tests/unit/test_cli.py
tests/unit/test_cli_approval.py
tests/unit/test_cli_terminal_entry.py
tests/unit/test_cli_terminal_runtime.py
docs/worklogs/phase-4/P4-01c-closeout.md
```

## Commands and observed results

All uv commands used the authorized host Python 3.12 `python -m uv` launcher under elevated
execution. The first invocation created only this worktree's `.venv` and installed 45 locked
base/development packages; no dependency/lockfile changed. Orca calls used the selected
absolute binary with elevation; no approval-review rejection occurred. Required Notion
enabled skills and guide were fetched with instruction version `0.0.6`; no Notion write or
private link was added to the repository.

Observed targeted runs during implementation:

```text
uv run pytest tests/unit/escalation -q
262 passed, 15 skipped in 22.27s (initial state/protocol boundary)
277 passed, 16 skipped in 21.88s (discovery/lifecycle boundary)

uv run pytest tests/unit/escalation/test_terminal_control.py
  tests/unit/escalation/test_escalation_approver.py
  tests/unit/escalation/test_escalation_mode_approver.py -q --tb=short
118 passed in 1.82s (R-T1)

uv run pytest tests/unit/escalation/test_terminal_endpoint.py -q --tb=short
16 passed in 2.26s (R-T2, real native temporary IPC)

uv run pytest tests/unit/escalation tests/unit/test_cli.py tests/unit/test_cli_approval.py
  tests/unit/test_cli_terminal_entry.py tests/unit/test_cli_terminal_runtime.py
  tests/unit/transport/test_transport_approval.py tests/unit/test_architecture.py -q --tb=short
659 passed, 16 skipped in 41.46s (before the final viewport correction)

uv run pytest tests/unit/escalation/test_terminal_console.py -q --tb=short
28 passed in 0.76s (R-C1)

uv run pytest tests/unit/escalation/test_terminal_console.py
  tests/unit/escalation/test_terminal_ui.py tests/unit/test_cli_terminal_entry.py
  tests/unit/test_cli_terminal_runtime.py tests/unit/test_architecture.py -q --tb=short
275 passed in 12.14s (pager/menu/entry/lifecycle boundary after R-C1)

uv run pytest tests/unit/escalation/test_terminal_endpoint.py -q --tb=short
18 passed in 2.96s (including same-byte replacement discovery preservation)

uv run pytest tests/unit/escalation/test_terminal_ui.py
  tests/unit/escalation/test_terminal_console.py -q --tb=short
52 passed in 1.10s (complete R-U1 input/cursor/redraw correction)
```

The first full run passed `3323 passed, 39 skipped in 446.17s`; the run after viewport
correction passed `3330 passed, 39 skipped in 374.40s`. Both are intermediate evidence, not
the final source counts: source corrections found during their execution required a fresh run.
The final complete suite ran on frozen implementation head
`c1e6453685535f7e7a1f40d2cc06e2906140cb09`. Only this documentation file changed during
that run; the source/test diff against the frozen head remained empty. Final results are:

```text
uv run pytest
3338 passed, 39 skipped in 364.02s (0:06:04)

uv run ruff format --check .
282 files already formatted

uv run ruff check .
All checks passed!

uv run mypy
Success: no issues found in 68 source files

uv run mypy --platform linux
Success: no issues found in 68 source files

uv build
Building source distribution...
Building wheel from source distribution...
Successfully built dist\mcp_security_proxy-0.1.0.dev0.tar.gz
Successfully built dist\mcp_security_proxy-0.1.0.dev0-py3-none-any.whl

git diff --quiet c1e6453685535f7e7a1f40d2cc06e2906140cb09 -- src tests
(exit 0; frozen source/test tree unchanged)

git diff --check
(exit 0; no output)
```

The 39 skips are 16 POSIX IPC/peer-identity cases, 10 POSIX intent-permission cases and 13
opt-in/unavailable real-model cases. None is a claimed second-account proof. No warnings or
test failures were reported in this final run. The final report commit and post-commit clean
status are supplied by the completion message; this report cannot contain its own hash.

During iteration, tests exposed the Windows unread-reply/disconnect behavior (now bounded
until client close), a test-helper argument mismatch, the initially concrete transport import
(replaced with the standard context-manager type), and pager prompt-character accounting in a
test assertion. These were corrected and the affected tests rerun. Transient Ruff/format
failures were corrected; the final results, rather than earlier failures, govern the release
boundary. No native POSIX skip is claimed as a passed OS test.

## Remaining gates and handoff

The coordinator owns independent closure/publication, appended PR boundaries, CI matrix,
combined intent-lane integration and the precise later run-only intent CLI hookup.
General operator documentation, traceability and phase-plan updates remain their assigned
owners' work; this task did not edit them. The actual second-account proof is deferred by the
owner, and the IPC demonstration/merge gate is explicitly unfulfilled. No implementation
permission was inferred for desktop/tray/popup/configuration apps, websites, installers or
Phase 5. No additional shared-core or accepted-ADR change was made.
No remaining implementation blocker was identified on the tested branch; these outstanding
review/publication/manual gates are not represented as completed feature or phase evidence.
