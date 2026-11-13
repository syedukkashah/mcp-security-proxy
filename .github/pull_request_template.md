## Task

Task ID(s): <!-- e.g. P1-02 -->
Phase plan: <!-- e.g. docs/plans/phase-1.md -->

## Summary

<!-- What changed and why, in a few sentences. Do not describe unimplemented behavior as working. -->

## Scope and owned files

<!-- List the files changed. Confirm they are all owned by this task. -->

## Tests run

<!-- Paste the real output of each command. Write "not run" and why if a command was not run. -->

```
uv run ruff format --check .

uv run ruff check .

uv run mypy

uv run pytest

```

## Definition of Done

- [ ] Scope matches the task; nothing beyond it was added
- [ ] Only owned files changed
- [ ] `uv run ruff format --check .` passes
- [ ] `uv run ruff check .` passes
- [ ] `uv run mypy` passes
- [ ] `uv run pytest` passes
- [ ] Tests are meaningful (they would fail if the behavior broke)
- [ ] Affected docs updated (including `docs/traceability.md` if a capability's status changed)
- [ ] No secrets, private prompts or machine-specific absolute paths
- [ ] No real MCP client configuration read or modified
- [ ] Output above is real, from commands actually run
- [ ] No AI co-author trailers in commits and no AI attribution line in this description

## Deviations

<!-- Differences from the brief or phase plan, with reasons. Architectural conflicts must be escalated, not resolved here. Write "None" if there are none. -->
