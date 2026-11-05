# PHASE 0: Repository Scaffolding — PLANNING ONLY

We are starting Phase 0 of the MCP Security Proxy project.

Your task is to produce a detailed, reviewable implementation plan for scaffolding the GitHub repository.

THIS IS A PLANNING TASK ONLY.

Do not create or modify project files, install dependencies, create GitHub issues, launch implementation workers, or change Git configuration yet.

You may inspect the current repository, local development environment, and relevant official documentation using read-only operations.

## 1. Objectives

Design a minimal but production-conscious repository foundation that supports the entire future project without prematurely implementing its features.

The repository should be suitable for:

- A Python MCP proxy
- Modular security policies
- Pluggable local guard models
- Adaptive defense routing
- MCP configuration discovery and client adapters
- Optional user-intent integrations
- CLI-driven onboarding and approvals
- Controlled security evaluation
- Multi-agent development in Orca ADE

The objective is a maintainable foundation, not a large collection of empty abstractions.

## 2. Environment assessment

First, determine:

- Whether the current directory is an existing Git repository
- Whether a remote repository is configured
- Whether any project files already exist
- Operating system, shell, Python, Git, and uv availability
- Available Orca orchestration functionality
- Whether the official MCP Python SDK is appropriate for the proxy

Do not assume the repository is empty.

Do not access unrelated projects, external accounts, or Notion.

If the remote is not configured, propose setup instructions without creating or changing it.

## 3. Technical stack recommendation

Evaluate and recommend a lightweight initial stack.

My preliminary preferences:

Language: Python 3.11 or newer, subject to SDK compatibility.

Dependency management: uv.

Packaging: pyproject.toml and a src-layout Python package.

Testing: pytest.

Linting and formatting: Ruff.

Static typing: choose mypy or Pyright if justified.

CI: GitHub Actions.

MCP implementation: evaluate the official Python MCP SDK and FastMCP as possible foundations.

CLI: choose a minimal approach suitable for setup, discovery, and future operational commands.

Do not introduce a database, web frontend, container orchestration, distributed queue, or other infrastructure without a concrete requirement.

For each important choice, explain:

- Why it fits this project
- What alternatives were considered
- Its maintenance and compatibility implications
- Whether it is necessary in Phase 0 or can be deferred

Verify important API and version assumptions using authoritative documentation.

## 4. Repository architecture

Propose a complete repository tree.

Organize the eventual Python code around explicit responsibilities:

- MCP proxy transport and forwarding
- Security authorization and policies
- Guard inference interfaces
- Adaptive routing
- Client integration and discovery
- Local configuration and state
- Structured event and evaluation logging
- CLI entrypoints

Explain how these components will interact.

Identify the interfaces that should eventually connect:

1. Outgoing MCP calls to policy evaluation
2. Returned MCP content to defense routing
3. Routing decisions to optional guard inference
4. Security decisions to client responses or approval mechanisms
5. Runtime events to evaluation instrumentation

Do not fully implement these interfaces in Phase 0 unless a tiny contract is needed for an executable package skeleton.

Avoid circular imports and unnecessary layers.

Design the layout so evaluation code and experimental fixtures do not become tightly coupled to production runtime code.

## 5. Scaffolding deliverables

The proposed Phase 0 implementation should include:

### A. Python package foundation

- Package metadata
- Reproducible dependency configuration
- Source package structure
- Minimal CLI entrypoint
- Package build configuration
- Version and Python compatibility decisions

### B. Development tooling

- Ruff configuration
- Type checking, if selected
- pytest configuration
- Development dependency groups
- .gitignore
- Editor-independent commands

### C. Testing foundation

- Test directories
- A meaningful package/CLI smoke test
- Fixtures structure for future MCP tests
- Clear separation of unit and integration tests

Do not create meaningless tests that pass without exercising functionality.

### D. CI

- Automated installation
- Formatting verification
- Linting
- Tests
- Package build validation

Consider whether a minimal Windows CI job is appropriate because development occurs on Windows.

### E. Documentation

- [README.md](http://README.md)
- [CONTRIBUTING.md](http://CONTRIBUTING.md)
- [SECURITY.md](http://SECURITY.md)
- docs/[project-brief.md](http://project-brief.md)
- docs/architecture/[overview.md](http://overview.md)
- docs/decisions/
- docs/development/
- Phase plan location

Create guidance for safe development and future test execution.

### F. Agent coordination files

- [CLAUDE.md](http://CLAUDE.md)
- [AGENTS.md](http://AGENTS.md)
- Optional specialized agent instruction files
- Clear branching and review conventions

Keep shared project requirements in one authoritative location instead of duplicating inconsistent instructions across files.

### G. GitHub workflow

- Branch naming conventions
- Pull request template
- Issue templates if useful
- Review requirements
- Definition of Done

Do not require paid GitHub features.

## 6. Phase 0 exclusions

Do not include implementations of:

- Real MCP forwarding
- Guard model downloads or inference
- Prompt injection classifiers
- Policy evaluation behavior
- Adaptive routing algorithms
- User-intent hooks
- Actual config rewriting
- Real approval workflows
- AgentDojo benchmark integration

These belong to later phases.

The scaffold may include minimal placeholders only where needed to establish package structure.

Never pretend that unimplemented features are operational.

## 7. Multi-agent task decomposition

Design the implementation plan for Orca.

The preferred approach is two concurrent writing agents plus a reviewer.

Suggested ownership:

Worker A — Python/package infrastructure:

- Python project layout
- pyproject.toml
- Package installation
- CLI skeleton
- Tests
- Developer tooling
- CI

Worker B — Documentation and collaboration:

- Project brief
- Architecture documentation
- Developer setup guidance
- Agent instruction files
- Contribution policy
- ADR structure
- GitHub templates

Reviewer — Architectural and security review:

- Read-only review of combined changes
- Dependency and packaging correctness
- Scope compliance
- Secret-handling risks
- Windows compatibility
- CI and test completeness
- Future extensibility

You may recommend a different allocation if there is a concrete reason.

Provide non-overlapping file ownership.

Show task dependencies and which work can safely execute in parallel.

Explain whether worker branches should originate from the same base revision and the recommended integration order.

Avoid unnecessary agents.

## 8. GitHub issue planning

Translate the work into small, actionable GitHub issue proposals.

Every issue should have:

- Title
- Goal
- Scope
- Files likely affected
- Dependencies
- Acceptance criteria
- Test requirements
- Proposed agent
- Completion evidence

Assign stable local task IDs such as P0-01, P0-02, and P0-03.

Do not create issues on GitHub until approved.

## 9. Verification criteria

Phase 0 should finish with a repository that:

1. Installs cleanly from a fresh checkout.
2. Provides a working CLI help command.
3. Passes the defined lint and format checks.
4. Passes meaningful initial smoke tests.
5. Builds a Python package successfully.
6. Passes GitHub CI.
7. Has documentation sufficient for a new developer to get started.
8. Contains no secrets or machine-specific absolute paths.
9. Does not modify any real MCP client configuration.
10. Clearly communicates which features remain unimplemented.

Propose the exact commands used to verify each relevant criterion.

## 10. Required planning output

Return your response using the following structure:

A. Current repository and environment findings

B. Proposed technology stack and rationale

C. Recommended directory tree

D. High-level architecture and component responsibilities

E. Detailed Phase 0 implementation tasks

F. Agent assignment table showing:  
Task ID, assigned agent, files owned, prerequisites, estimated complexity, and acceptance criteria

G. Dependency graph and proposed execution order

H. Proposed GitHub issues

I. Testing and CI strategy

J. Key risks and architecture decisions

K. Explicit exclusions and deferred work

L. Exact execution plan for after I approve

M. Questions or decisions that genuinely require my input

Conclude with a concise Phase 0 approval checklist.

Do not begin implementation.

Wait until I explicitly say: APPROVED: PHASE 0.