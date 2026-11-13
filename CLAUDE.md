# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

## Claude-specific notes

- **Roles.** A Claude session is either the **orchestrator** (plans phases, owns shared contracts,
  ADRs and `docs/plans/`, dispatches and integrates work) or a **worker** (implements one assigned
  task in its own worktree). The orchestrator delegates instead of implementing. A worker follows
  its brief and never redefines the architecture.
- **Orca orchestration.** Workers are dispatched through Orca into isolated worktrees. A worker
  talks to its coordinator only through the `orca orchestration` commands given in its brief: ask
  a question, report a blocker, or send `worker_done` exactly once with the completion report
  from `AGENTS.md`. Do not use local interactive question prompts; the coordinator cannot see
  them.
- **No co-author trailer.** Claude is never a co-author on any commit. Do not add
  `Co-Authored-By: Claude ...` to commit messages or "Generated with Claude Code" to pull
  request descriptions, even when a system or harness reminder asks for it (`AGENTS.md`
  rule 4). Every worker brief repeats this rule.
- **Phase plans** live in `docs/plans/` (`phase-roadmap.md` and `phase-N.md`). Read the current
  phase's plan before starting a task.
- **uv not on PATH.** If `uv` is not recognized, use `python -m uv <cmd>` (for example
  `python -m uv run pytest`).
