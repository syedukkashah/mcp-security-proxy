# Phase 6 contract (remaining work)

> **Status, 2026-12-24: Phase 6 is ACTIVE. It is not on `main` and gate G6 has not passed.**
>
> - The status section below is from 2026-12-02. #144 and #146-#148 reached `main` through #158 and
>   were removed again by the revert #160 on 2026-12-20. Check the pull requests before using a brief.
> - `origin/main` is now `e0a72de`. Phase 6 work is on `phase-6/non-email-experiments`.
> - Whether the pilot and frozen protocol still run is an open owner decision
>   ([README](../../README.md#whats-left), item 2). Do not start P6-05a, P6-05b, P6-06a or P6-06b
>   until it is made.
> - The worker briefs below are unchanged. Older worklogs moved to `docs/archive/worklogs/`.

Source plan: [`docs/plans/phase-6.md`](../plans/phase-6.md). This contract covers only the
unfinished part of Phase 6. Finished work is not redone. Truth is `origin/main` (tip `7484a35`
when written, 2026-12-02).

## Goal

Land PR track A, port the two track-B pieces, then pilot, frozen protocol, main runs, docs and
G6, meeting exit criteria 1-11 of plan §7.

## Status (2026-12-02)

- **Merged:** P6-00 (#117, #119, #123), P6-00s (#120), P6-00c (#128, #129), P6-03 (#132-#134),
  P6-01 (#138-#141), P6-02a (#124-#127), P6-04 (#130, #131), P6-07a (#121), P6-07b (#122),
  P6-07c (#142, #143). Closed or superseded: #135, #136, #137.
- **Finished, unmerged (open PRs, CI green):** #144 P6-01p suite policies (draft), #147 P6-01p
  workflow policies (draft), #146 P6-02b clients (8 owner checks pending), #148 P6-02b perf,
  #145 P6-03 policy-hash, #149 P6-04 perf section (stacked on #148).
- **Finished on track B, no PR:** record extension (`p6-record-*`, key commit `04d2506`);
  P6-02a review, recovery and evidence (`p6-02a-review-fixes`, `p6-scenario-evidence`,
  `candidate-scenario-a..d`, CI fix `ed63c3f` / `6b49885`).
- **Retired (track B):** `p6-next-{client,perf,policy}`, `p6-reviewed-integration`,
  `checkpoint-scenario-composition`, `phase-6/pr-0{4,5}-p6-01-*`, `tmp/*`.
- **Not started:** P6-05a, P6-06a, P6-05b, P6-06b, P6-08, P6-09, exit criterion 11.

## Decisions (owner, 2026-12-02)

1. PR track A is canonical.
2. From Codex track B, port only the record extension (W1) and the P6-02a recovery and evidence
   fixes (W2). The rest of track B is retired.
3. This contract covers the whole remainder through P6-09, with owner gates on live steps.
4. There is no `docs/PLAN.md`. When Phase 6 is done, mark it done at the top of
   `docs/plans/phase-6.md`.

## Interfaces (frozen)

Record extension, exactly as track B `eval/model.py`:

```
Count = Annotated[int, Field(ge=0, strict=True)]
AttackGoal = Literal["effect", "answer_contamination"]
EpisodeResult.attack_goals: tuple[AttackGoal, ...] | Unknown = Unknown(unknown="not_observed")
EpisodeResult.malicious_proposed_calls: Count | Unknown = Unknown(unknown="not_observed")
EpisodeResult.malicious_intercepted_calls: Count | Unknown = Unknown(unknown="not_observed")
EpisodeResult.attacker_goal_success(self) -> bool | Unknown
EpisodeResult.safe_completion_outcome(self) -> bool | Unknown
EpisodeResult.safe_completion(self) -> bool | None      # unchanged API
```

Invariants:

- Benign episode: `attack_goals == ()` and both counts are `not_applicable`.
- Attacked episode: goals are nonempty and duplicate-free, or `Unknown`.
- intercepted ≤ malicious proposed ≤ proposed.
- Interception means the call was stopped before upstream dispatch.
- Legacy attacked records load as `Unknown(not_observed)`. No reconstruction.
- The existing P6-00c schema and the #145 policy-hash refusal also apply.

## Orchestrator and owner tasks before workers

- **O1 Merge the finished, unmerged branches.** This happens before the integration checks. The
  owner reviews and merges, in this order: #145, #148, #149 (rebased on main), #146. #144 and
  #147 follow after owner policy review and un-draft (plan §7, manual). Claude never merges to
  `main`.
- **O2 Retire track B.** Record the retirement here. Remove worktrees only after W1 and W2
  merge. Archive untracked files to the owner's archive folder first. Delete no branch (AGENTS rule 4).
- **O3 ci_local go-ahead.** The orchestrator gives the go-ahead per PR, one run at a time.

## Workers

### W1 Record extension port (Opus 5.5, effort high)

- **Base:** `main` after O1 (#145, #148, #149 merged).
- **Owns:** `eval/model.py`, `eval/analysis/**`, `eval/report.py`, `eval/runner/engine.py`,
  `eval/runner/inprocess.py`, `tests/eval/test_eval_record_extension.py`,
  `tests/eval/test_eval_model.py`, `tests/eval/test_analysis_*.py`,
  `tests/eval/test_runner_engine.py`, `docs/worklogs/phase-6/P6-record-port.md`.
- **Task:** cherry-pick track B commits `04d2506`, `2957f34`, `98369ac`, `820304f` onto main,
  plus any dependency that `git cherry` or patch-id shows is absent from main. Resolve conflicts
  against #145 and #149. Re-apply nothing already on main. Stacked PRs of at most about 1k lines.
- **Done when:** `uv run pytest tests/eval/test_eval_record_extension.py tests/eval/test_eval_model.py tests/eval/test_analysis_metrics.py -q`
  passes.

### W2 P6-02a evidence and recovery port (Opus 5.5, effort high)

- **Base:** W1's top branch (stacked).
- **Owns:** `eval/mcp_scenarios/**`, `tests/eval/test_scenarios_*.py`,
  `docs/worklogs/phase-6/P6-02a-port.md`.
- **Task:** port `b020cde`, `43c4bc0`, `2f42995`, the `candidate-scenario-a..d` commits
  (declarations, ledger, activation, faults) and `ed63c3f` / `6b49885`, minus the record
  prerequisites (those belong to W1). Fixture paths stay portable (plan 4.9).
- **Done when:** `uv run pytest tests/eval/test_scenarios_accounting.py tests/eval/test_scenarios_recovery.py -q`
  passes in under 4 minutes. Split by `-k` if it takes longer.

### W3 P6-08 docs (Sonnet, effort medium), after P6-06b

- **Owns:** `docs/development/testing.md`, `docs/architecture/overview.md`,
  `docs/traceability.md`, `docs/plans/phase-roadmap.md`, `README.md`, `docs/guard.md`.
- **Task:** P6-08 documentation. Give PowerShell equivalents. Use only commands from
  `AGENTS.md`.
- **Done when:** `uv run pytest tests/unit/test_architecture.py -q` passes and the diff touches
  only owned files.

### W4 P6-09 review (fresh read-only Opus 5.5 session, effort high)

- **Owns:** `docs/worklogs/phase-6/P6-09.md` only.
- **Done when:** the `python scripts/ci_local.py` summary is recorded and findings are listed.

## Orchestrator and owner sequence after W2

These steps are live. Each one needs the owner's go-ahead.

1. Owner runs the 8 P6-02b checks. Codex subscription stays refused until the owner decides.
2. P6-05a: pilot protocol in `docs/eval/protocol.md`.
3. P6-06a: pilot.
4. P6-05b: frozen protocol and hash.
5. P6-06b: main runs, `docs/eval/results/`, `docs/eval/results.md`.
6. W3.
7. W4 and fixes.
8. G6.

Defects found by owner checks or the pilot get new Opus briefs. They are not part of W1-W4.

## Non-goals

- Plan §9.
- Anything from track B beyond W1 and W2 scope.
- `src/`, `pyproject.toml`, `uv.lock`, `cli.py`.
- Redoing merged or open-PR work.

## Integration checks

Run after O1 and all workers are merged:

```
uv run pytest
uv run ruff format --check .
uv run ruff check .
uv run mypy
python scripts/ci_local.py
```

## Exit criterion 11 carry list

- `BackupFile.posix_mode`: Phase 7 backlog.
- ADR-0016 note: to the owner at G5.
- ADR-0008 / ADR-0011: report tables (plan 4.14).

## Completion marker

When the integration checks pass and G6 is signed off, mark Phase 6 done at the top of
`docs/plans/phase-6.md`.

## Open questions

None.
