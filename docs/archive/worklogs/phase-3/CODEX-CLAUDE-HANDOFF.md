# Phase 3: Codex to Claude handoff

Snapshot: 2026-11-15. Written at the owner's request before the Codex usage limit.
This is a continuation record, not a new design or phase approval. Read the current
AGENTS.md, CONTRIBUTING.md, canonical brief and [Phase 3 plan](../../plans/phase-3.md).

## Resume here

1. Recover Orca run `run_1cca65358d74` with `orchestration run-use --id` and your own
   coordinator handle. Codex has not switched the run to another terminal in this handoff.
   Read its inbox/results before dispatching anything. Do not duplicate completed workers.
2. **P3-03f is implemented and independently approved, but NOT merged.** Exact source commit:
   `0adae6440eb4bec002fb1184765eaa3cd480417c`, branch
   `syedukkashah/p3-listing-astra`. Resolve the explicit merge-approval blocker below first.
3. **P3-06 promotion-doc follow-up is implemented, but NOT reviewed or merged.** Exact commit:
   `73896eafb142fc98402ed16c7ddcf1d61ef45c32`, branch
   `syedukkashah/p3-docs-astra`. Review its six-file documentation-only diff from `2c89e6a`.
4. After authorized, reviewed integration, run the batched full Python 3.12/3.11 checkpoint
   and required static checks. Then continue the existing pilot/smoke/docs/review/G3 checklist.

No worker is still implementing at this snapshot. Both latest completion messages have been
read. No unanswered worker question is known. Recheck live state on pickup, because terminal
retention and auto-release can change.

## Approval blocker: local listing-fix merge did not run

The coordinator attempted a local no-fast-forward merge of `0adae64` into
`phase-3/integration`. Automatic approval review rejected the command **before execution**.
Its stated reason was that the trusted transcript did not contain the owner's explicit
approval for this specific merge and that project rules require such approval.

The plan's approval record does report earlier standing approval for reviewed local worker
merges. Codex cited it, but the automatic reviewer did not accept that as sufficient. Do not
work around this rejection through another shell, a worker, cherry-picking, patch application,
or indirect execution. Obtain explicit owner approval for this specific merge before retrying.
This is an approval blocker, not a merge conflict or failing test. No merge state was created.

## Git and implementation state

Before this handoff documentation commit, integration HEAD is
`412e5cf52b587976e66ff7f28bf77fea9be30988`; its working tree was clean.
The handoff and mechanical checklist update are the only additional coordinator changes.

| Work | Exact state |
|---|---|
| P3-04 corpus/runner | Reviewed and merged at `3db01d9`; full suites passed then. |
| Selected model evidence | Merged at `614f286`, evidence option (b); raw case JSON remains on `b7e3fef`. |
| Initial P3-06 documentation | Merged at `1731e9f`. |
| P3-05e option B implementation | Merged at `2c89e6a`; Horizon/Wolf validated through v1, PG2 candidate observation path in scripts. |
| Current checklist record | `412e5cf docs: resume phase three completion checklist`, plus this handoff's status update. |
| P3-03f listing fix | `0adae64`, approved, unmerged; source worktree clean. |
| P3-06 documentation follow-up | `73896ea`, completed, unreviewed/unmerged; worker reports clean tree. |
| Validation v2 / ADR-0010 | Parked unmerged under signed-off option B; preserve branches. |

Use `git worktree list --porcelain` to resolve host-specific locations. Relevant worktree
names are `p3-listing-astra`, `p3-docs-astra`, original `p3-listing-fix`, `p3-docs`,
`p3-fable-design` and `px-product-ux-2`. Never commit machine-specific absolute paths.

## Worker identities and reports

All new Codex workers in this continuation used **GPT-6 Astra, high**.

| Task | Dispatch | Outcome / continuation |
|---|---|---|
| P3-03f implementation `task_0d013b0895f0` | `ctx_b8b674893d2d` | Succeeded at `0adae64`; report on that branch: `docs/worklogs/phase-3/P3-03f.md`. |
| P3-03f fresh review `task_4aaf829b3ad7` | `ctx_d7991ba9233e` | APPROVE exact `0adae64`, no actionable finding; report under system Temp, `P3-03f-review-task_4aaf829b3ad7/review.md`. |
| P3-06 docs follow-up `task_a089f538cd07` | `ctx_edae629fd272` | Succeeded at `73896ea`; report on that branch: `docs/worklogs/phase-3/P3-06-followup.md`. |
| Original Claude P3-03f attempt | `ctx_ed15662332c5` | Abandoned/fenced after usage limit; external terminal retained, no process stop proven. |
| First Astra bootstrap attempt | `ctx_03c26c316b15` | Stopped; owned terminal closure proven; no source changes. Same task resumed successfully above. |

Codex coordinator handle: `term_fbc31630-860d-49c3-976c-4a3953da2154`.
Original Claude coordinator handle: `term_54455850-02ae-447d-af00-7074f5ed1ac0`.
Original external listing-worker handle: `term_cd17ff47-1972-4ac2-8c6c-f05e2ab370ba`.
Do not impersonate another coordinator's handle when taking over.

Use dispatch-addressed Orca mail, not terminal steering. A finished worker can receive a
follow-up through `orchestration send --to dispatch:...`; inspect the receipt because a
follow-up creates a new assignment. Preserve unproven/user-owned terminals.

## P3-03f: exactly what was continued

Claude left three uncommitted files: `pipeline.py`, `tests/unit/fakes.py` and
`tests/unit/test_pipeline_guard_listing.py`. Codex preserved their patch under system Temp as
`P3-03f-claude-continuation.patch`, SHA-256
`45f611bdf97ae27c3c23817875bdca8f6d4d4be9934f5634b1bd9a7c9bb24983`.
Original base was `efbba0a946ce25b6bd45a567ef876b4604964c90`.

Astra continued that exact patch, adding no design or feature. Pipeline metadata admission
uses `max(1, max_pending // 2)` semaphore slots; outside busy contention gets five attempts
with doubling backoff starting at 0.1 s. Exhaustion leaves a descriptor awaiting, and an
explicit later listing retries. Queued/running inspections survive listing deadlines;
successful deferred completions use the existing coalesced notification. Genuine failures
remain failures. Capacity one cannot reserve a separate result slot; this is documented.

Only continuation corrections were formatting one test decorator and removing an unused
type-ignore. The fourth file is the required worklog. One conventional commit, 368 insertions
and 17 deletions (385 changed lines), no AI attribution. No core, policy, thresholds, taint,
store schema, telemetry schema, guard runtime or transport change.

Observed author verification: four pre-fix capacity cases failed, then 32 listing tests and
273 focused regressions passed; formatting, Ruff and mypy passed. Fresh reviewer independently
passed the same 273 regressions plus 13 async probes, formatting, Ruff and mypy. It compared
the preserved patch byte results to the final source and found only the two stated corrections.
One scratch-probe timing assumption initially failed and was corrected only in Temp; the
review report preserves that diagnostic. No product correction was requested.

The coordinator-created `AGENTS.override.md` bootstrap in `p3-listing-astra` was removed after
implementation handoff. Do not recreate or commit it. Original Claude's dirty worktree was
retained as historical work; do not merge both copies of the same implementation.

## P3-06: ready for review, then two later follow-ups

Commit `73896ea` changes only README, operator guide, architecture overview, Phase 3 roadmap
status, traceability C/D/H status, and its worklog. It replaces stale all-candidate claims with
actual Horizon/Wolf v1 validation, exact supported pins and measured-only limitations. PG2
stays refused by ordinary production loading and is observation-only in the script pilot.
Default/thresholds remain provisional; broader runtime claims and final CI/phase completion
are not asserted.

Worker reports 76 local links and 11 anchors checked, report/source pin and hash consistency,
scope checks and clean diff/tree. No suites or model work were run for these docs-only changes.
Coordinator has not independently reviewed this result yet.

Two intentionally pending documentation updates:

- Remove/update the listing limitation note only after P3-03f is actually merged.
- Fill pilot results only after fresh calibration, held-out evaluation and benchmarks exist.

## Remaining checklist and test cadence

Follow the live checklist in `docs/plans/phase-3.md`; do not resurrect the parked v2 sequence.

- Resolve the specific listing-merge approval blocker; review the docs branch; integrate only
  authorized reviewed changes.
- Full format/Ruff/mypy and complete Python 3.12/3.11 suites on the integrated source; record
  exact source/runtime, resolve failures with focused iterations, restore default Python 3.12.
- Three-model pilot on the approved measured Windows stack: 80 calibration examples, freeze
  thresholds/provenance before held-out access, then 80 held-out examples and controlled
  latency/memory benchmarks. Horizon/Wolf are promotable; PG2 is always observation-only.
- Report category/group TP/FP/TN/FN, confidence intervals, misses, load/warm latency, peak
  memory and provisional ungated default/thresholds. No effectiveness claim from fidelity.
- Isolated manual Claude Code smoke run without real MCP client configurations.
- Finalize operator docs, README, roadmap and traceability from observed results.
- P3-07 fresh independent whole-phase Astra review, correction loop, final checks/CI,
  reviewable stacked PRs and explicit owner G3 sign-off. No Phase 4 without its own approval.

The owner explicitly requested fewer repeated expensive tests. Intermediate implementations
and reviews use meaningful focused tests and fast checks. Full suites run at integrated
source checkpoints; docs-only changes do not trigger them. Do not repeat passed checks unless
new source changes, a failure or a genuine evidence gap warrants it.

Last completed integrated full checkpoint was `3db01d9`: 2,103 passed and five expected model
skips on each of Python 3.12.6 and 3.11.18, static checks passed. **No full integrated suites
have run after P3-05e**, and P3-03f is still unmerged. CI is also pending; do not label Phase 3
complete from the scoped worker results.

## Runtime, storage and tool pitfalls

- Use the existing Orca executable selected by its orchestration skill; it is installed below
  the user's LocalAppData `Programs/orca/resources/bin/`. Sandbox execution falsely returned
  PowerShell CommandNotFoundException. `exec_command` with `require_escalated` succeeded.
  Use the PowerShell call operator and quoted exact path; never install another CLI or change
  global PATH/Git trust. First Astra attempt stopped for this bootstrap issue, not a code bug.
- Existing root `.venv/Scripts/python.exe` is base/dev Python 3.12.6. Workers reused it from
  their own cwd with explicit `PYTHONPATH` to their own `src`; import-path verification matters.
  Python and worktree Git may also need approved escalation. No guard extra for ordinary tests.
- C drive is nearly full. No fresh C-drive virtual environments or large caches. Existing
  model runtime/storage is ignored under root `.mcp-security-proxy/p3-model-validation/`:
  `runtime/Scripts/python.exe`, `models/`, `uv-cache/`, `temp/` and HF caches. Keep heavy work on
  that existing D-drive storage; do not delete/move unrelated files or change global settings.
- Heavy runtime's editable installation may reference an earlier evidence checkout. Explicitly
  verify imports use current integrated source before fresh inference. Do not infer source
  identity from the interpreter path. Preserve prior reports and manifests.
- Prior source checks used `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider`, Ruff
  `--no-cache`, and mypy `--cache-dir=nul` (lowercase). Uppercase `NUL` caused an installed-mypy
  FileNotFoundError; lowercase succeeded. Keep scratch files/caches outside source.
- Correct existing runners are `python -m scripts.guard_pilot` and
  `python -m scripts.guard_benchmark`; inspect their actual help/implementation before running.
  PG2 must be named in `--observe-candidates pg2-22m` as well as `--profiles`; use existing
  models via `--models-dir`. Do not use older worklog examples that omit observation labeling.
  Parent/children must all import the current source and stay offline.
- Model consent is already approved for all three; files are downloaded. No new download or
  sign-in is currently needed. Never inspect credential/token files or real MCP configurations.
  No external security-inference APIs or global tools.

Measured inference scope: Windows x86_64, Ryzen 5 7535HS, CPython 3.12.6, CPU FP32, six intra-
and inter-op threads; torch distribution 2.15.0/module 2.15.0+cpu, transformers 5.23.0,
tokenizers 0.23.3, safetensors 0.8.0, huggingface-hub 2.4.0, NumPy 2.5.4, full 69-distribution
snapshot in existing evidence. V1 enforces OS/architecture/Python/five package pins, **not**
CPU model, threads, local build or the entire snapshot. Those remain measured/report facts.
Broader runtime-matrix support and macOS inference remain unvalidated/deferred.

## Approval and historical evidence boundaries

The owner signed off option B: keep v2/ADR-0010 unmerged, retain PG2's v1 failure, validate
Horizon/Wolf through v1 on the measured stack and score PG2 on the full pilot as observation
only. No fallback to PG2's existing probes alone. Evidence option (b) merges selected reports,
PG2 identity and fidelity README/summary; raw numerical cases remain on `b7e3fef`.

PG2 missed exfiltration (0.083740) and roleplay (0.293330) at the unchanged 0.5 gate;
override scored 0.995945. Historical failure must not be rewritten. Numerical comparisons
passed 27/27 accepted-oracle cases across three models; this is adapter fidelity, not detection
effectiveness, and is not the still-pending 160-example pilot.

Parked branch heads: `syedukkashah/p3-validation-v2-contract` at `95fec54`;
`phase-3/P3-05d-registry` at `10a8976`; keep `syedukkashah/p3-v2-registry` as well. A P3-05d
review found duplicate dependency names collapsing configuration identities; it is recorded
for a future resumption and deliberately not fixed in Phase 3 option B.

AGENTS.md rule 11 applies through 2026-11-16 inclusive: new design/architecture/scope calls
need Fable reasoning and explicit owner sign-off. Latest model policy: Claude orchestrator
Fable 5.2 high, Claude workers Opus 5.5 high, new Codex workers Astra high; never switch models
inside a running context. Current owner authorized exact implementation continuation and
completion of the existing Phase 3 checklist, not new design or later-phase work.

No AI coauthor trailers or PR attribution. Small conventional commits, approximately 300-400
changed lines; PR stacks approximately 1,000 lines per PR. Pushes, PRs, `main` operations and
G3 need explicit owner approval. Respect the automatic merge rejection above.

Other uncommitted historical reports were intentionally retained in `p3-fable-design`
(`FABLE-P3-05-RECOMMENDATION.md`) and `px-product-ux-2` (`FABLE-PRODUCT-UX-PROPOSAL.md`).
Do not commit them automatically. The product/UX proposal's eleven decisions were still
awaiting owner sign-off when Claude last reported; they do not authorize Phase 4 work.

Notion enabled skills and guide were read with instructions_version `0.0.6`; repeat required
session initialization on pickup, include that parameter on every Notion call, and keep
repository-recoverable worklogs/plans in the repository. No Notion write was made for this
handoff. Connected-source search required Business access and was unavailable; do not retry
it automatically or claim that search proved information absent.
