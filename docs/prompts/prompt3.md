# PHASE 0: Approved Implementation and Agent Delegation

APPROVED: PHASE 0.

Proceed with implementation of the Phase 0 plan we previously reviewed, incorporating any modifications I specified during approval.

You are acting as the orchestrator, not the primary implementation worker.

## Before dispatch

1. Reconcile the approved plan with the current Git state.
2. Check for uncommitted changes and preserve existing work.
3. Verify the currently available Orca orchestration commands and agent capabilities.
4. Establish the implementation tasks, dependencies, and exclusive file ownership.
5. Confirm that all workers understand the canonical project brief and implementation boundaries.

If Orca's native orchestration tools are supported, use them to create tracked tasks, manage worker execution, and enforce review gates.

Do not assume an unavailable orchestration feature works. If automatic dispatch is unsupported, generate exact agent prompts and manual worktree setup instructions instead.

## Execution strategy

Delegate independent tasks to workers in isolated Git worktrees.

Worker A owns the Python skeleton, packaging, development tooling, and tests.

Worker B owns architecture and developer documentation, plus collaboration templates.

Use the approved task plan as the authoritative task boundary.

Do not allow separate workers to edit the same shared files independently.

Each worker must:

- Implement only its assigned scope.
- Validate its own changes.
- Report files modified.
- Report commands executed and their outcomes.
- Describe any deviations from the approved plan.
- Identify unresolved blockers.
- Produce reviewable commits on its task branch.

## Orchestrator responsibilities

Monitor workers without micromanaging implementation details.

When a worker reports a blocker, assess whether it can be resolved locally or requires an architectural decision.

Review completed diffs against the approved plan.

Integrate changes in dependency order.

Check for:

- Compatibility issues
- Inconsistent project configuration
- Unnecessary abstractions
- Conflicting documentation
- Package installation failures
- Windows-specific problems
- Incorrect CI assumptions
- Missing tests
- Unsafe defaults

Request corrections from the owning worker where appropriate.

Do not silently rewrite major architectural decisions.

## Verification

Once changes are integrated into the candidate branch, run all approved Phase 0 checks, including package installation, CLI smoke tests, tests, linting, formatting, and build verification.

Verify that the new developer setup instructions work from a clean checkout where feasible.

Do not report success for commands you did not run.

## Security and permissions

Do not modify real MCP client settings.

Do not download guard models.

Do not introduce external inference APIs.

Do not expose credentials.

Do not create a GitHub remote, push commits, merge pull requests, or delete branches without authorization beyond the approved execution scope.

## Completion report

Provide:

1. Completed work, mapped to the approved tasks
2. Agent contribution summary
3. Final repository tree
4. Git branches and commits produced
5. Verification commands and actual outcomes
6. Known issues or omissions
7. Changes made from the original plan, with justification
8. Outstanding human approval actions
9. Readiness assessment for Phase 1

Do not begin Phase 1 without separate approval.