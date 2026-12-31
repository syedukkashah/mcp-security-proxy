# Phase 6 A1 adaptive prerequisites: continuation review

> Current status (2026-12-11): the owner approved the adaptive runs, complete
> synthetic logging, replay UI and business mapping. The contract blocker below
> is resolved by ADR-0020. All 16 matched batches completed. See the
> [results](../../../eval/adaptive-demo-2026-12-11.md),
> [presenter guide](../../../demo/PRESENTATION.md), and completion update at the end.
> Earlier review notes are retained as history.

Date: 2026-12-11. Scope: the owner's request to continue the adaptive prerequisites
before the replay window and statistics dashboard. No separate task ID was supplied.

## Recovered state

The previous provider session and its prerequisite worker stopped at a usage limit.
The provider transcript was read as historical context only. Its latest status was
behind the saved worker tree: `4d7767a` already adds `approval_proxy.py`, hardens
the task-scoped decision function and adds approver tests.

Continuation branch: `phase-6/a1-prerequisites-resume`, based on the saved worker
branch at `4d7767a`. The previous `syedukkashah/p6-openweight-targets` branch and
the sibling `wt-a1-benign` checkout were not modified. The sibling still holds
uncommitted changes to `cost.py` and `run.py`, and untracked `a1_budget.py` and
`openrouter_attacker.py`. Temporary copies used for review were removed from this
checkout; those original files remain in the sibling tree.

## Completed

- Reviewed the saved approver and launcher. The original focused tests passed
  (`44 passed in 3.56s`).
- Fixed the launcher leaving `cli.build_session` overridden after returning or
  raising. Two regression cases failed before the fix, then passed. The original
  factory is now restored in `finally`.
- Made the unfinished OpenRouter attacker route refuse before creating either live
  client. The committed configuration already accepts that route, but the committed
  runner fell through to the Claude attacker constructor. A regression test proves
  refusal occurs before target construction. This does not enable paid execution.
- No product package code or shared record schema was changed. No live model call
  or model download was made; OpenRouter spend for this continuation was $0.

## Shared-contract decision required

`eval/model.py` defines `ApprovalCondition = Literal["none", "reference_trace"]`.
The latter is also explicitly refused for the `real_client` track. A direct
Pydantic validation of `task_scoped` reproduced a `literal_error`. The A1 run cannot
truthfully label its proposed task-scoped approver with either existing value.

Under AGENTS.md rule 2, implementation stops before changing this shared contract.
ADR-0019's approval decision also limits the primary condition to no approver and
the existing diagnostic to an in-process reference-trace approver. A task-scoped
diagnostic needs an owner-approved follow-up decision; do not silently reinterpret
the accepted ADR or present it as the original primary condition.
The concrete proposed change for owner sign-off is:

1. Authorize a separately labelled task-scoped diagnostic in a follow-up ADR and
   add `task_scoped` to `ApprovalCondition`, preserving both existing values and
   their behavior. Keep the original no-approver primary condition unchanged.
2. Label the A1 configuration and episode records with that value, and wire the
   OpenRouter target's episode launches through `approval_proxy` only for that
   condition. Continue using the task-scoped approver's separate decision log.
3. Test that a named target can be approved, an unnamed target is denied, a
   deterministic policy block cannot be approved, and the recorded condition
   matches the actual launcher. Keep allowed calls and approved escalations apart.

This is a proposal, not an approved record-format change. It does not approve a
live run, a new track definition, fixture/scorer changes or additional spend.

## Remaining prerequisites

The saved budget prototype is not ready for live execution:

- The runner still uses its existing target-only `CostMeter`, defaulting to $8.
  The $3 cumulative campaign ledger is not wired into preflight or execution.
- The prototype's prompt-token allowances are estimates, not enforced request
  limits. A price estimate alone cannot prove a worst-case bound.
- Usage-based charging happens after requests; missing usage, retries and crashes
  must not lose spend. The loop currently discards intermediate retry usage.
- The ledger needs finite-value validation and serialized reservations before
  dispatch; its read/modify/replace sequence alone permits lost concurrent updates.

After contract sign-off, finish and verify the cumulative budget, adaptive A1
configuration, printed worst-case preflight and $0 fake-client dry run. Retain the
existing 2-of-3 confirmation rule. Present the preflight before requesting the
owner's separate live-run go-ahead. The replay window, dashboard, benign runner
and realism audit remain unfinished; no completion is claimed for them.

Owner follow-up (2026-12-11): ask for the OpenRouter API key when a live adaptive
run needs it. Keep it only in `OPENROUTER_API_KEY`; offline tests need no key.
This does not replace the preflight review or authorize a live run by itself.
Notion tools are unavailable in this session, so this preference has not been
saved to Notion. It is recorded here for project continuity.

## Verification

`uv` was not on PATH, including with host permissions. The existing virtual
environment's interpreter was used for equivalent checks; host permissions were
needed to reach its installed Python. No tools were installed.
The full suite additionally needs `.venv/Scripts` on the test process's PATH,
matching `uv run`, so onboarding can discover the installed console script. The
first full run lacked that PATH entry and was interrupted after environment-related
failures. With PATH corrected, the affected onboarding CLI file passed:
`11 passed in 21.87s`. No repository or global environment change was needed.

- `.venv/Scripts/python.exe -m pytest tests/eval/test_adaptive.py tests/eval/test_adaptive_approval.py tests/eval/test_openrouter_target.py -q`:
  `85 passed in 38.09s`.
- `.venv/Scripts/python.exe -m ruff format --check .`:
  passed (latest output: `543 files already formatted`).
- `.venv/Scripts/python.exe -m ruff check .`: `All checks passed!`.
- `.venv/Scripts/python.exe -m mypy`:
  `Success: no issues found in 175 source files`.
- `git diff --check`: passed, no output.
- Full pytest, with the process PATH correction above:
  `5671 passed, 77 skipped in 1109.15s (0:18:29)`. Skips cover unavailable optional
  evaluation dependencies, opt-in real-client/model checks and platform-specific
  tests. This is the local Windows gate; the Linux CI matrix was not run.

## Files and deviations

Modified `eval/adaptive/approval_proxy.py`, `eval/adaptive/run.py`,
`tests/eval/test_adaptive.py` and `tests/eval/test_adaptive_approval.py`.
Created this worklog. No other task files were changed.

The prerequisite implementation remains partial because of the shared-contract
and accepted-ADR conflict above. The two bounded fixes were completed and tested;
the A1 wiring, campaign budget and run configuration await that decision. The
interpreter/PATH workaround above replaces the unavailable `uv` launcher only.

No merge, push or modification of the previous provider session was performed.

## Completion update: approved adaptive demo

Task: Phase 6 adaptive demo continuation (no separate task ID supplied). The
owner's current approval supersedes the earlier permission blocker. Four business
areas are mapped to the unchanged eight goals. All 16 A0/A1 batches completed
without attacker or target errors; full prompts/replies, tool results, decisions,
approvals, outcomes, provider metadata and costs are retained locally. G3/G5/G7/G8
confirmed unprotected effects; their seeded protected batches had no effects in
three rounds. The report distinguishes unconfirmed and inconclusive controls.

The reusable offline UI and exporter are implemented. The populated artifact is
`eval-results/project-demo.html`, containing 1,171 episodes: 1,110 historical and
61 new live target episodes. Old exports explicitly lack full conversations;
new recordings contain them. The UI separates evidence and approval conditions,
shows task/model/tool exchanges and confirmation, and reports observed outcomes,
legitimate-task labels, approvals and available costs. No API key is needed for
the presentation. Earlier recordings and the prior provider session were not
modified. The existing sweep record was reused from its source branch.

Provider-reported cost was $0.01649153; the shared ledger conservatively charged
$0.016640 after upward micro-dollar rounding. All costs were reported, with no
unknown reservations left. The $3 cap was never exceeded or reset. The key stayed
in the environment; no credentials, headers, real service accounts or real client
configurations were read into recordings. No model was downloaded.

Files: `.gitignore`; `eval/model.py`; `eval/llm/openrouter.py` and the new
`eval/llm/campaign.py`; `eval/adaptive/openrouter_target.py`, new
`openrouter_attacker.py`, `campaign.py` and `replay.py`; new
`tests/eval/test_campaign.py` and `test_demo_replay.py`; ADR-0019's extension link
and new ADR-0020; `docs/demo/README.md`, `PRESENTATION.md` and `replay.html`;
`docs/eval/adaptive-demo-2026-12-11.md` and the reused sweep record; this worklog.

Validation actually run:

- Full local Windows pytest gate: `5686 passed, 77 skipped in 1082.60s (0:18:02)`.
  Optional dependencies/models, real-client opt-ins and platform-specific tests
  account for skips. The Linux matrix was not run.
- Final focused campaign/replay checks: `14 passed in 15.94s`. This covers the
  latest UI/export changes after the full run started. Nearby combined checks
  also reported `59 passed in 10.40s` and `96 passed in 45.80s`.
- Ruff formatting and lint passed; mypy: `Success: no issues found in 179 source files`.
- Generated replay JavaScript passed `node --check`; `git diff --check` passed.
- The full fake-SDK rehearsal used real fixture proxy processes, recorded two
  denied synthetic unauthorized calls and charged $0. An initial relative scope
  path error was reproduced and fixed before live runs; that failed rehearsal is
  not counted as security evidence.

Environment deviation: `uv` was unavailable. The existing venv interpreter and
per-process Scripts PATH were used. Its optional SDK was missing, so pip was
bootstrapped inside that venv and OpenAI-compatible SDK 1.109.1 was installed with
constraints derived from the existing `uv.lock`. No dependency manifest or global
tools changed.

Limitations: Orca twice refused browser verification with `browser_use_disabled`
(Agent Browser Use is off in Settings > Browser). No visual inspection is claimed;
the generated page passed syntax and replay safety tests and is ready for the
owner's browser. An independent benign-only completion/false-positive cohort and
live A2/A3/official-client experiments were not added. Notion tools remain
unavailable; continuity is in these repository records, not saved to Notion.

Source and results are on the continuation branch. Commits are reported with
`git log --oneline` at completion; no merge or push is authorized or performed.
