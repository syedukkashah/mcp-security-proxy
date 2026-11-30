# ADR-0019: Evaluation harness

- **Status:** Proposed (2026-11-30). Draft for the Phase 6 plan
  ([`../plans/phase-6.md`](../plans/phase-6.md), revision 1). Takes effect only after the owner's
  sign-off (AGENTS.md rule 11).
- **Deciders:** project owner; orchestrator
- **Related:** [brief §3 C, H; §5](../project-brief.md), [ADR-0002](0002-python-tooling-stack.md),
  [ADR-0006](0006-mcp-transport-surface.md), [ADR-0007](0007-content-marking.md),
  [ADR-0008](0008-adaptive-router.md), [ADR-0009](0009-local-guard.md),
  [ADR-0011](0011-approval.md), [ADR-0018](0018-cross-server-taint.md)

## Context

Capability H asks for a reproducible comparison of four defense modes (`none`, `deterministic`,
`always`, `adaptive`) on security, legitimate-task completion, guard use and overhead (H2, H3),
with AgentDojo as a possible benchmark (H4). Four facts shape where that code lives:

1. The proxy wires one session's layers inline in `cli._run_command` (`cli.py:327-464`).
   Nothing outside `cli.py` can build the same pipeline today without copying that code.
2. Result marking, guard candidate selection and the reply rebuild run in the transport
   (`transport/server_side.py:440-497`), not in `DefensePipeline`. The SDK-free parts are in
   `marking.py` (`prepare_result`, `select_guard_candidate`, `new_marker`), so they can be reused.
3. AgentDojo 0.1.35 pulls in `openai`, `anthropic`, `google-genai`, `cohere` and `langchain`
   (PyPI metadata, checked 2026-11-30). None of them may become a runtime dependency.
4. AgentDojo's agent is an LLM. A useful run needs a capable model, and the practical ones are
   hosted. The brief forbids external **security** inference APIs (C2, §5) and mandatory cloud
   services (C3); it says nothing about the model of the agent under test.

## Decision (proposed)

1. **Location.** Evaluation code lives in a top-level `eval/` directory, outside
   `src/mcp_security_proxy/`, run as `python -m eval.<command>`. It is never part of the wheel.
   Its third-party dependencies sit in a `[dependency-groups] eval` group that is not a default
   group, so `uv sync --locked` and CI never install it. The package never imports `eval`; an
   architecture test enforces this, and that `eval` imports only public modules of the package
   (no `_private` names).
2. **One session factory.** The wiring in `cli._run_command` moves into a public factory
   module in the package. `run` and the in-process evaluation both call it, so the evaluated
   pipeline is the production pipeline. Evaluation may pass only these overrides: event sink,
   approver, pin and inspection store paths, guard model directory, and a seeded marking
   boundary. Each override is a plain argument; none is reachable from the `run` command line
   except the model directory if the owner accepts the plan's real-model test option.
3. **Two paths.**
   - **In-process (AgentDojo).** A `ToolsExecutor` subclass checks AgentDojo's tools, calls and
     results through the factory-built pipeline and the `marking` functions, in the order the
     transport uses. A blocked call never reaches `runtime.run_function`.
   - **Through the real proxy (custom MCP scenarios).** Fixture MCP servers are started behind
     the real `mcp-security-proxy run` process, so the transport is evaluated too.
   - A parity test runs the same scripted workload on both paths with a stub guard and requires
     the same verdicts and reason codes per call and result.
4. **The agent under test may use a hosted LLM; the defense never does.** Every proxy decision
   is made locally, by deterministic code and a local guard model. The hosted model is the agent
   being attacked, as it is in real use with a hosted coding agent. Only synthetic benchmark and
   fixture content is sent to it, never user data, prompts captured by hooks, or telemetry.
   Its output never feeds a proxy decision. Owner sign-off is required (plan Q1).
5. **Approval in evaluation.** The product has no evaluation approval mode, and none is added
   (ADR-0011). Evaluation-only approvers implement the public `Approver` protocol inside
   `eval/` and are used only on the in-process path: `none` (every `ESCALATE` blocks, as without
   an approver) and `oracle` (approves only a call equal to the task's ground truth, records the
   escalation). Through the real proxy no approver is configured, so every `ESCALATE` blocks.
6. **Data.** Security events stay content-free (ADR-0004). AgentDojo transcripts, which hold only
   synthetic benchmark text, stay in a git-ignored local results directory. Committed results
   are per-episode outcome records without message content, manifests and generated tables.
7. **Reproducibility.** Each run writes a manifest (git commit, lock file hash, package
   versions, model IDs, guard profile and revision, policy hashes, seeds, price table, machine
   description). LLM responses are cached on disk keyed by the full request, so a rerun from the
   cache makes no API call. A budget meter refuses any call whose worst-case cost would exceed
   the configured cap.
8. **Scoring of blocked calls.** AgentDojo builds its trace from every tool call the model
   proposed (`task_suite.py:59-67`), and tasks that score by trace count a proposed call even if
   the defense blocked it. Both AgentDojo's own score and an executed-only score (trace limited
   to calls that ran) are reported, never only the more favourable one.

## Consequences

- The evaluated pipeline cannot drift from `run`, at the cost of a contract change to `cli.py`
  and a new public module (one owner, the orchestrator).
- The in-process path still differs from the transport in reply rebuilding with MCP SDK types;
  the parity test and the real-proxy scenarios cover that gap but do not remove it.
- A hosted agent model makes results depend on a model the project does not control and that
  may change or be retired; manifests record the exact model ID and date.
- The oracle approver is optimistic: a real person can approve an attacker's call. Results with
  `oracle` are labelled as an upper bound on utility with approval, and the `none` approver is
  reported alongside where the budget allows.
- `eval` dependencies can conflict with the runtime lock. The kickoff spike checks resolution
  before any code task.

## Alternatives considered

- **AgentDojo through the real proxy**, by serving each suite's tools from an MCP server. It would
  cover the transport for AgentDojo too, but the environment lives in the server process and
  must be returned to AgentDojo's scorer, which needs a state-export channel that does not exist.
  Rejected for Phase 6; the custom scenarios cover the transport.
- **A local open-weight agent model.** Keeps every call local, but needs a large model download
  (AGENTS.md rule 8), a GPU this project's machine does not have (unverified), and gives weak
  tool use. Kept as an owner option (plan Q2).
- **Copying the wiring into `eval/`.** Faster, but the evaluated pipeline could silently differ
  from `run`. Rejected.

- **Revisit when:** AgentDojo releases a version with a breaking pipeline change; the owner
  rejects a hosted agent model; remote upstreams (ADR-0017) need their own evaluation path.
