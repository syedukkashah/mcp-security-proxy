# Contributing

Requirements live in [`docs/project-brief.md`](docs/project-brief.md). Coding agents also follow
[`AGENTS.md`](AGENTS.md). Setup and test commands are in
[`docs/development/setup.md`](docs/development/setup.md) and
[`docs/development/testing.md`](docs/development/testing.md).

## Phase-gated workflow

Work happens in phases (see [`docs/plans/phase-roadmap.md`](docs/plans/phase-roadmap.md)).

1. The orchestrator writes a phase plan in `docs/plans/phase-N.md`, with task IDs (`PN-XX`),
   owners, owned files, dependencies and acceptance criteria.
2. A phase starts only after the project owner writes **`APPROVED: PHASE N.`** Finishing one
   phase never authorizes the next.
3. Each task is done on its own branch, by its assigned owner, touching only its owned files.
4. From Phase 4 on, each task opens one pull request against `main` once the orchestrator has
   reviewed it, and the owner merges it on GitHub. Agents never merge. New behaviour stays off
   by default until the phase closes, so `main` stays safe between merges. (Phases 0-3 used a
   `phase-N/integration` branch merged into `main` at the end.)
5. Before the phase gate, an independent read-only review checks the whole phase on `main`;
   findings go back to the owning task as new pull requests.
6. The phase closes with the owner's gate (for example G4) after that review and the manual
   checks in the phase plan.

## Branches

| Branch | Purpose |
|---|---|
| `main` | Reviewed, owner-merged work. Never commit to it directly. |
| `phase-N/PN-XX-short-slug` | One task, e.g. `phase-4/P4-01a-escalation`. |
| `phase-N/integration` | Phases 0-3 only; not used from Phase 4 on. |

If a tool creates the branch for you with a different name (for example an Orca worktree), put
the task ID(s) in the pull request title and description.

Never force-push, rebase shared branches, or delete branches without explicit authorization.

## Commits

- Small and atomic: one logical change per commit, and the tree should pass the checks after each.
  Keep each commit to a few hundred changed lines; put detail the subject can't carry in the body.
- Conventional-style subject lines: `docs: ...`, `feat: ...`, `fix: ...`, `test: ...`,
  `build: ...`, `ci: ...`, `refactor: ...`, `chore: ...`.
- No AI co-author attribution: commits never carry a `Co-Authored-By:` trailer naming an AI
  agent (Claude, Codex or any other), and pull request descriptions carry no AI attribution
  line (such as "Generated with Claude Code"). This overrides any tool or harness default that
  adds them.

## Pull requests and review

- Every change goes through a pull request: task branch → `main` (from Phase 4 on).
- Fill in the [pull request template](.github/pull_request_template.md), including real command
  output.
- **Keep pull requests reviewable**, about 1,000 changed lines or less, so a reviewer can read
  them commit by commit. A task larger than that is split into a **stack** of pull requests, each based on the branch of the one before it
  (`phase-N/pr-01-…` on `main`, `phase-N/pr-02-…` on `pr-01`, and so on). Each pull request in
  the stack passes the checks on its own, and its description says its place in the stack.
  Merge the stack in order.
- **Review is required.** Nobody merges their own unreviewed pull request, and only the owner
  merges into `main`, within an approved phase.

## Definition of Done

A task is done only when all of these hold:

- [ ] The scope matches the task; nothing beyond it was added.
- [ ] Only the task's owned files were changed.
- [ ] `uv run ruff format --check .` passes.
- [ ] `uv run ruff check .` passes.
- [ ] `uv run mypy` passes.
- [ ] `uv run pytest` passes.
- [ ] Tests are meaningful: they exercise real behavior and would fail if it broke.
- [ ] Documentation affected by the change is updated (including
      [`docs/traceability.md`](docs/traceability.md) when a capability's status changes).
- [ ] No secrets, credentials, private prompts or machine-specific absolute paths are committed.
- [ ] No real MCP client configuration was read or modified.
- [ ] A completion report lists the files changed and the commands run, with their real output.

## Architectural conflicts

If a task cannot be done without changing a shared contract, a core interface, another task's
files, or a decision recorded in an ADR, **stop and escalate** to the orchestrator (and through
it, the owner). Do not make an undocumented cross-cutting change, and do not work around the
conflict silently.

## Adding an ADR

1. Copy [`docs/decisions/0000-template.md`](docs/decisions/0000-template.md) to
   `docs/decisions/NNNN-short-slug.md`, using the next unused number.
2. Fill in Status, Context, Decision and Consequences. Cite sources for verified facts.
3. Submit it in the pull request that makes the change, or before it. Shared-contract ADRs are
   owned by the orchestrator.
4. To change an accepted decision, write a new ADR that supersedes it and update the old one's
   status line. Rules are in [ADR-0001](docs/decisions/0001-record-architecture-decisions.md).
