# P4-02 follow-up: Windows intent-store lock contention

Date: 2026-11-20. Task: `task_88d2fad6126b` (P4-02 lock fix).
Branch: `syedukkashah/P4-02-lock-fix`, based on `d3e6746` from P4-01b.
Implementation and local verification complete; coordinator review/integration and
owner merge remain. No other Phase 4 work is included.

## Acceptance and implementation

- Retry only Windows `EACCES` from the exclusive lock-file acquisition. Every retry
  still uses `O_CREAT | O_EXCL | O_WRONLY`, mode `0600`; only a successful create
  enters the critical section. There is no alternate unlocked write path.
- Use the existing monotonic acquisition deadline and poll interval for both existing
  locks and Windows access-denied contention. Sustained access denial re-raises the
  permission exception at that deadline. Other platforms and other permission errors
  propagate immediately. An access-denied result never triggers stale-lock deletion.
- Preserve the existing stale-lock handling, record format and bounds, digests-only
  storage, whole-snapshot eviction, temporary-file fsync/atomic replacement and cleanup.
- Deterministic regressions cover two transient failures followed by exclusive-create
  success, sustained denial with a simulated deadline, immediate non-Windows/EPERM
  failure, alternating exists/denied errors sharing one deadline, and publication
  permission denial retaining the old record and cleaning up the temporary file.
- A real-filesystem regression places a directory at the lock path. Native Windows
  `os.open` returns `EACCES`; the test verifies bounded failure with no publication,
  no deletion, and the original record intact. Only elapsed time is simulated.
- The real concurrency regression now runs a fixed 20 batches of eight synchronized
  writers, each publishing two digests. Futures capture every writer exception; the
  test checks both the complete union and the exact list of whole snapshots.

## Investigation and primary evidence

The coordinator reported a full-suite failure (1 failed, 3109 passed, 23 skipped,
1 warning in 349.45s), followed by another isolated failure. Both involved errno 13
from the lock's exclusive `os.open`; these are supplied observations, not runs here.
The original isolated test first passed locally. The fixed-size stronger regression,
run against the unchanged production store, then failed in batches 7 and 8, with
three captured `PermissionError(13, 'Permission denied')` writer exceptions. This
failure was reproduced before the fix, not discarded as an unproven flaky test.

Primary references consulted on 2026-11-20:

- [Microsoft DeleteFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew)
  documents deferred deletion until handles close, and access-denied creation while
  deletion is pending.
- [Microsoft CRT _open/_wopen](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/open-wopen?view=msvc-170)
  documents `EACCES` for sharing restrictions as well as actual access failures,
  and exclusive-create behavior for `_O_CREAT | _O_EXCL`.
- [CPython 3.12.6 os_open_impl](https://github.com/python/cpython/blob/v3.12.6/Modules/posixmodule.c#L9528-L9583)
  calls `_wopen` on Windows and builds the exception from CRT `errno`, without a
  distinguishing native `winerror` value on this path.

Pending deletion/sharing contention is consistent with the reproduced race; no
kernel trace establishes its exact native status. Because CRT access denial cannot
reliably distinguish contention from an ACL denial, recovery is bounded and always
requires another successful exclusive create. Persistent denial is still failure.

A disposable native API probe (`python -`, using `ctypes` and a temporary directory)
opened a file with delete sharing, called `DeleteFileW`, then attempted exclusive
creation while retaining the original handle. Creation succeeded on this host;
the probe exited 1 with `AssertionError: expected pending-deletion failure`.
Thus a retained delete-sharing handle did **not** reproduce a lasting pending-delete
state here. This probe does not establish that pending deletion caused the thread
race. A separate native directory-path probe exited 0 and printed
`directory lock path: PermissionError, errno=13, winerror=None`; that fixture is now
retained as the deterministic real-filesystem denial regression.

## Owned files

- `src/mcp_security_proxy/intent/store.py`
- `tests/unit/intent/test_intent_store.py`
- `docs/worklogs/phase-4/P4-02-lock-fix.md`

## Commands and observed output

Windows, CPython 3.12.6, pytest 9.2.0. Commands below used the configured host
interpreter's `python -m uv` with approved elevated execution because the sandbox
hides the host executables. No guard extra was installed.

```text
uv sync --locked
Resolved 73 packages in 2ms
Checked 45 packages in 7ms

# Original isolated test, before any edits:
uv run pytest tests/unit/intent/test_intent_store.py::test_concurrent_writers_keep_whole_snapshots
1 passed in 2.78s

# Same test after stronger, fixed-size stress coverage, before the store fix:
uv run pytest tests/unit/intent/test_intent_store.py::test_concurrent_writers_keep_whole_snapshots
2 failed, 18 passed in 3.42s
batch 7: two PermissionError(13, 'Permission denied') writer failures
batch 8: one PermissionError(13, 'Permission denied') writer failure

# Deterministic regressions before the store fix:
uv run pytest tests/unit/intent/test_intent_store.py -k 'acquisition or share_one_deadline or publication_permission'
3 failed, 3 passed, 66 deselected in 0.98s

# After the store fix:
uv run pytest tests/unit/intent/test_intent_store.py
62 passed, 10 skipped in 5.30s

# After the equivalent Ruff test-style correction:
uv run pytest tests/unit/intent/test_intent_store.py -k 'concurrent or lock or acquisition or publication_permission'
28 passed, 1 skipped, 43 deselected in 4.88s

# After adding the native sustained-denial regression:
uv run pytest tests/unit/intent/test_intent_store.py
63 passed, 10 skipped in 5.45s

uv run ruff format --check .
257 files already formatted

uv run ruff check .
All checks passed!

uv run mypy
Success: no issues found in 58 source files

# First complete run, collected before the final additional native denial test:
uv run pytest
3135 passed, 23 skipped in 384.28s (0:06:24)

# Final complete run with all final source and tests unchanged throughout:
uv run pytest
3136 passed, 23 skipped in 381.43s (0:06:21)

git diff --check
(no output)
```

An initial Ruff check reported one SIM117 test-style finding; combining the two
context managers resolved it. Formatting and Ruff were rerun successfully. Production
source stayed unchanged throughout the first full-suite run; the equivalent test-style
correction, full writer traceback grouping, and the additional native denial test
were added after its collection. The final complete run collected 3,159 tests and
passed after these changes; source and tests stayed unchanged during that run.
Neither complete run reported warnings.

The final source/test formatting check reported 257 files already formatted
(the earlier check reported 256). Ruff passed after the final test edits; mypy
checked the unchanged production source.

## Deviations, limits and blockers

No design, architecture, contract, plan, dependency, client configuration or P4-01b
approval changes. Only this task's three files are owned and changed. No model
downloads, real models, live clients, global installs, pushes or merges.

Native execution here is Windows only; Linux and the Python 3.11/3.13 CI matrix
were not run. The ten targeted skips are the existing POSIX-only filesystem tests.
Non-Windows denial behavior is covered deterministically without pretending to have
tested native POSIX permissions. The existing Windows per-user ACL assumption remains
as documented in ADR-0013. The stress reproduction is bounded evidence, not a proof
over every filesystem or scheduler.

All 23 full-suite skips are existing opt-in/platform cases:

- Eight real-guard transport cases: benign listings in two protocol eras and
  descriptor/result coverage, for `horizon-small` and `wolf-small`; transport model
  opt-in is unset.
- Two production guard model cases: doctor self-test and scoring probes; no
  validated local model plus optional guard dependencies.
- Three pilot model cases: `pg2-22m`, `horizon-small`, `wolf-small`; pilot model
  opt-in is unset.
- Ten POSIX intent-store cases: file/directory modes, tightening directory
  permissions, four readable-by-others modes, open directory rejection, foreign
  ownership, symlink rejection and nonblocking FIFO handling.

`uv build` was not run: packaging is unchanged. No architectural blocker or open
design question was found. Coordinator review/integration and owner merge remain.

## Commits

Observed before committing this worklog:

```text
git log --oneline -3
8ad5364 fix(intent): retry Windows lock acquisition contention
d3e6746 fix(pipeline): withhold pending approvals from stale mode revisions
2392c99 docs(worklog): record the recovered P4-01b verification
```

The atomic fix commit owns only the source and regression tests. This worklog is
committed separately so it can record the actual fix hash and results. Final log
and clean-tree verification accompany the coordinator completion report.


## Coordinator acceptance and integration (2026-11-20)

The coordinator reviewed 8ad5364 and accepted the bounded exclusive-acquisition retry,
denial handling and deterministic/concurrent regression coverage. The repair and this
report were imported into the P4-01b feature branch as c1f296d and 3ffbc1d. A zero-output,
exit-0 diff confirmed that src, tests, scripts, pyproject.toml and uv.lock there exactly
matched this worker's final green full-suite tree. The remaining integration into the
active P4-01c branch is routed to that worker. Owner publication/merge and platform/manual
phase gates remain pending; no main-branch merge or push was performed.


## New owner review and UI scope gate (2026-11-20)

After the local integration above, the owner directly requested an Astra review,
then Sol integration of the lock fix. The coordinator verified that direct request
in the retained lock-fix conversation. The lock-fix agent has dispatched a separate
read-only Astra review of 8ad5364/f289196 as ctx_2d01e58c634f under run_df4c8c145746;
its receipt initially reported turn_start_unobserved/outcome_unknown. That agent
retains review coordination; no duplicate review was started by the root coordinator.

The prior root wiring integration predates this newer gate and is preserved. Further
lock-fix integration by the P4-01c Sol writer waits for the Astra outcome/findings.
Already applied work must not be reset or reverted merely to recreate the sequence.
Nothing has been pushed or merged to main.

The owner also requested a manual UI/UX review and explicitly said not to start an
unbuilt aspect for that request. The active P4-01c worker was instructed to preserve
existing work, report implemented versus pending interfaces, and not begin currently
unbuilt UI/UX surfaces. Unaffected authorized IPC/security-proof work may continue.
Existing CLI and client-rendered forms are the current review surfaces; terminal
approval is unfinished Phase 4 work, onboarding belongs to Phase 5, and a graphical
dashboard is excluded by the project brief. No UI work was added for this request.

## Astra review outcome and Sol gate release (2026-11-20)

The retained coordinator reported Astra's PASS with no blocking or nonblocking
findings for d3e6746..f289196 (source 8ad5364 and report f289196).
Root independently verified dispatch ctx_2d01e58c634f is completed/succeeded,
with effective model gpt-6-astra at high effort. Astra independently reported
63 Windows store tests passed, 10 existing POSIX skips, no warnings in 6.51s.
It accepted the recorded full-suite/static evidence without repeating it.
The native kernel cause remains unproven; Linux and other Python-version CI
remain unrun here.

Root released the lock-fix integration hold to the existing Sol P4-01c dispatch
ctx_412e54b74383, requesting exact integration hashes and verification evidence.
Already-applied equivalents must be preserved without duplicate application.
That downstream outcome is pending; root's c1f296d/3ffbc1d remain unchanged.

## Owner desktop preferences and existing scope (2026-11-20)

The owner prefers a desktop popup when using Claude Code or Codex that feels
integrated with those applications, easy installation/onboarding (preferably
Microsoft Store or a future website download), and a small installed desktop
configuration interface.
Exact popup cadence and native embedding versus a companion window remain
unresolved. Per-session startup is an interpretation, not an agreed requirement.

These preferences and the continuing no-new-UI hold are saved in the existing
private shared memory. Its private coordination URL is omitted from publication.
No new screens, architecture change, installation channel or publication is
authorized by that record.

Reconciliation: PX-01 sections 3.2 and 4 and approved decision 8 defer an OS
dialog/tray approval interface and identify the required E2/brief amendment;
Phase 4 section 9 explicitly excludes OS dialogs and tray apps. A startup
notification is distinct from an approval interface. Native embedding remains
unverified. The new preferences do not themselves amend the brief or authorize
Phase 5/7 work. Root relayed these constraints to the existing Sol worker and
retained coordinator.

This update changes only this worklog. Runtime tests were not rerun for prose.


## Verified downstream Sol integration (2026-11-20)

The existing Sol P4-01c worker reported the reviewed imports and verification:
d3e6746 became 303021a, 8ad5364 became 7ee4c68, and f289196 became 025ed40.
Root independently observed those hashes and a clean downstream branch.
The worker's targeted intent-store, pipeline-approval and transport-approval run
passed 140 tests, with 10 existing POSIX permission skips, in 16.96s.
Its initial invocation named nonexistent test_store.py and ran no tests;
the successful corrected run used test_intent_store.py.

This completes the owner's Astra-review-then-Sol-integration sequence for the
lock repair. Root relayed the exact outcome to the retained review coordinator.
No push or main-branch merge was performed. Overall P4-01c remains in progress:
the worker reports no P4-01c implementation or UI yet and continues only
authorized non-UI IPC/security proof under the existing UI hold.
No duplicate test run was needed to assess this documentation update.


## Owner publication decision (2026-11-20)

The owner deferred setting up the same-machine second Windows account until
later. Actual second-principal denial remains unperformed, not passed. The owner
authorized PR publication of completed checked work; the incomplete IPC proof
remains draft and unactivated. The UI hold, incomplete Phase 4 acceptance and
next-phase gates remain. Original worker branches are preserved. The publication
stack starts at https://github.com/syedukkashah/mcp-security-proxy/pull/50 ;
each PR records its own local checks and exact-head CI evidence. Private
coordination links and verbatim owner-chat wording are omitted from this
published report; decisions and their reasons are retained.
