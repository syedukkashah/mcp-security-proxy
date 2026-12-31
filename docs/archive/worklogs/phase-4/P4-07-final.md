# P4-07 final proposal and implementation gate

## Implementation continuation, 2026-11-22

The owner approved the source-attribution design on 2026-11-21 ("let's go with astra's
recommendation for the implementation") and reaffirmed implementation authorization on
2026-11-22. The coordinator released the proposal's exact paths and the specified approval
channel files. The implementation adds an opt-in, bounded per-proxy ledger, exact exemptions,
first local observation evidence bound into all approval channels, failure latching and
raise-only pipeline/router handling. No matching intent record suppresses it. The source
references are not a claim of authorship or causal influence; cross-proxy and unproxied
activity remains outside coverage. [ADR-0014](../../../decisions/0014-destination-provenance.md)
records the approved replacement for the flat-digest proposal below.

Verification and implementation commit results are recorded in the task completion report;
the whole-phase review, human acceptance and combined verification remain pending. No model
download, real client configuration, external inference, push or merge is part of this task.
The historical proposal-stage log below describes the state at that time, not the current gate.

On Windows/Python 3.12.6, the installed `uv` was located outside PATH. Required checks on the
final executable produced: `uv run ruff format --check .` — `303 files already formatted`;
`uv run ruff check .` — `All checks passed!`; `uv run mypy` — `Success: no issues found in
69 source files`; `uv build` — source distribution and wheel built successfully. The CLI
version smoke test passed (`1 passed in 1.76s`). Focused provenance and approval tests passed
(`80 passed in 19.52s`), including both process protocol eras, modern evidence-change replay,
terminal evidence binding, session isolation, incomplete capacity, exact matching and privacy.
The earlier non-integration run reported `3273 passed, 16 skipped, 341 deselected in 74.04s`;
it preceded the final two test additions. Windows skipped POSIX-specific permission checks and
optional model tests because models were not present; no Linux execution is claimed.
After the final executable and test changes, `uv run pytest` completed with
`3594 passed, 39 skipped in 687.00s (0:11:27)`. The skips were POSIX-only ownership,
socket and permission cases and optional model cases. Two earlier full runs were interrupted
because the executable changed during verification; they are not counted as passing runs.

The implementation changed these owned files:

- `src/mcp_security_proxy/cli.py`, `core/__init__.py`, `core/models.py`, `core/protocols.py`,
  `intent/provenance.py` (new), `pipeline.py`, `policy/loader.py`, `policy/model.py`,
  `router/table.py`, `escalation/prompt.py`, and `escalation/terminal.py` (paths after the
  first are relative to `src/mcp_security_proxy/`).
- `tests/integration/transport/test_proxy_provenance.py`, `tests/unit/intent/test_provenance.py`,
  `tests/unit/policy/test_provenance_section.py`, `tests/unit/test_pipeline_provenance.py`
  (all new); `tests/unit/escalation/test_escalation_prompt.py`,
  `tests/unit/escalation/test_terminal_control.py`, and `tests/unit/router/test_router_table.py`.
- `docs/approval.md`, `docs/architecture/overview.md`,
  `docs/decisions/0014-destination-provenance.md`, `docs/intent.md`,
  `docs/plans/phase-4-provenance-final-proposal.md`, `docs/plans/phase-4.md`,
  `docs/traceability.md`, this worklog, and `examples/policy.example.toml`.

The earlier design commit `8cebc99` created ADR-0014 and added the two narrowly superseded
ADR pointers; the original proposal commit was `e4b6bce`. There was no scope deviation.
The implementation's unified commit is larger than the usual few-hundred-line target because
the approved security contract, its consumers, and regression coverage must land together.
The independent Astra whole-phase review, human acceptance, combined verification and owner
merge decision are not part of this task's completion.

Date: 2026-11-21. Dispatch task: `task_0b3ed19f0ddd`.
Baseline: `71be673cf60202ea2af36e2eaba1f3a46ccf27be`.
Branch: `syedukkashah/galeocerdo-p4-provenance`.

## Completed versus pending

Completed the first, documentation-only deliverable: a concrete
[proposal](../../plans/phase-4-provenance-final-proposal.md) with independent provenance
state, exact configuration/defaults, TTL/session/bounds/failure/privacy rules, core
contracts, exact proposed ownership, ADR requirements and adversarial acceptance matrix.
The proposal preserves policy authority, single-use approval, monotonic intent/guard
protection and the prohibition on intent-based provenance suppression.

P4-07 implementation is **pending** explicit owner design sign-off and coordinator
release of shared files. No runtime feature, accepted ADR, policy interface or test
was changed. Phase completion, G4, publication, merging and the final whole-phase
GPT-6 Astra review are not claimed by this task.

## Evidence and boundaries

- Read AGENTS, brief, architecture, CONTRIBUTING/testing guidance, Phase 4 plan
  including section 10 and owner approval record, PX-02, accepted ADR-0011/12/13,
  router ADR, and current extractor/intent/pipeline/router/core/CLI/policy/transport/
  telemetry source at the baseline.
- Found earlier proposed ADR-0014 in Git object
  `c5cfd8652e17d4516b948fec3762f029c1a71a70`, reachable from
  `syedukkashah/P4-closeout`; read that object, not another worktree or live session.
  It was not treated as authorization. The final proposal specifies a batched observer
  API and missing-admitted-state block rather than silently adopting the earlier text.
- Fetched enabled Notion skills and Agent Operating Guide version 0.0.6 once before
  project-dependent work, supplying `instructions_version` on every call. Project
  connector search returned `entitlement_required` (Business plan access required).
  No claim that project memory is absent, no Notion write, and no duplication of
  repository-recoverable context. The guide itself was available.
- Loaded the Windows coordination addendum and runtime-matched orchestration guide.
  Sandboxed CLI attempts returned CommandNotFoundException; the exact configured
  executable succeeded with permitted escalation. Read the coordinator's pending
  message confirming owner authorization for Codex workers and the single final
  Astra review. No helpers, other-worktree contacts or extra reviews were started.

## Validation and commands

Initial `git status --short --branch` showed only this branch header (clean tree).
`git rev-parse HEAD` returned the exact assigned baseline above. `git log -5 --oneline`
began `71be673 docs: clarify Phase 4 intent manual sequence`.
Git object/history reads identified the historical proposal; one initial guessed
proposal path did not exist, after which `git show --stat` identified its actual ADR path.
One `rg` shell-glob path was rejected on Windows; subsequent reads used real paths.

Validation actually run:

- `git diff --cached --check`: exit 0, no output, after staging both new documents.
- `git diff --cached --stat`: exactly two files, initially 382 insertions before
  this evidence entry; no source, accepted ADR or other document staged.
- A PowerShell relative-Markdown-link check printed:
  `All relative Markdown links resolve in both proposal documents.`
- `rg` path/attribution scan printed:
  `No machine-specific path or AI-attribution marker found.`
- The first sandboxed `git add` failed because the child index is outside the writable
  root. Permitted escalation staged only these two documents successfully (exit 0).

The atomic proposal commit is identified by `git log` in the coordinator sign-off
request and chat report; it is not an implementation completion commit.
Ruff/mypy/pytest/build are not implementation evidence at this stage: no executable
change is authorized, and this child initially has no `.venv` or resolvable sandboxed
`uv`. The full CONTRIBUTING checks remain required after approved implementation.
No model, real client, live client configuration, global install or external inference
was used. No push, merge, rebase or branch deletion was performed.

## Deviations, blockers and next action

No scope deviation: only the two explicitly permitted pre-approval documents were
created. Existing accepted contracts remain untouched. Proposed refinements from
the historical design are explicit in the proposal and require owner acceptance.

Blocker to implementation: detailed provenance design and shared-file ownership are
not approved. After committing the proposal, ask the coordinator for explicit owner
sign-off and end the turn; do not send a successful whole-deliverable completion.
The coordinator must convey any approved changes before implementation begins.
