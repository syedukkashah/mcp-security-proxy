# Worklogs

Each task in a phase keeps a running worklog at `docs/worklogs/phase-N/<task-id>.md`. The worklog explains every code change in detail, as it happens, so a reader can follow how the implementation was built and why.

Each entry covers:

- **What changed**: files and symbols.
- **Why**: the requirement or decision it serves, and alternatives rejected.
- **How it works**: the logic, including edge cases and failure behavior.
- **Verification**: the tests that cover it, and the commands run with their real output.

Worklogs record history. Requirements live in [`../project-brief.md`](../../project-brief.md), and decisions in [`../decisions/`](../../decisions/).
