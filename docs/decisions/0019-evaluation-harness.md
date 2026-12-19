# ADR-0019: Evaluation harness

- **Status:** Accepted (2026-11-30), revision 2. The owner, in the orchestrator conversation:
  "accept ADR-0019" (plan Q17). Proposed the same day for the Phase 6 plan
  ([`../plans/phase-6.md`](../plans/phase-6.md), revision 2), integrating the owner
  architecture proposal of 2026-11-30.
- **Deciders:** project owner; orchestrator
- **Related:** [brief §3 C, H; §5](../project-brief.md), [ADR-0002](0002-python-tooling-stack.md),
  [ADR-0005](0005-policy-file-format.md), [ADR-0006](0006-mcp-transport-surface.md),
  [ADR-0007](0007-content-marking.md), [ADR-0008](0008-adaptive-router.md),
  [ADR-0009](0009-local-guard.md), [ADR-0011](0011-approval.md),
  [ADR-0018](0018-cross-server-taint.md)

## Context

The approval diagnostic decision is extended by
[ADR-0020](0020-adaptive-demo-diagnostics.md) for the owner-approved recorded
adaptive demo. The original primary condition and existing records are preserved.

Capability H asks for a reproducible comparison of four defense modes (`none`, `deterministic`,
`always`, `adaptive`) on security, legitimate-task completion, guard use and overhead (H2, H3),
with AgentDojo as a possible benchmark (H4). Six facts shape where that code lives and how it
runs:

1. The proxy wires one session's layers inline in `cli._run_command` (`cli.py:327-464`).
   Nothing outside `cli.py` can build the same pipeline today without copying that code.
2. Result marking, guard candidate selection and the reply rebuild run in the transport
   (`transport/server_side.py:440-497`), not in `DefensePipeline`. The SDK-free parts are in
   `marking.py` (`prepare_result`, `select_guard_candidate`, `new_marker`), so they can be reused.
3. AgentDojo 0.1.35 pulls in `openai`, `anthropic`, `google-genai`, `cohere` and `langchain`
   (PyPI metadata, checked 2026-11-30). None of them may become a runtime dependency.
4. A useful agent run needs a capable model, and the practical ones are hosted. The brief
   forbids external **security** inference APIs (C2, §5) and mandatory cloud services (C3); it
   says nothing about the model of the agent under test.
5. The owner's product is local setup, monitoring and approval around existing MCP clients.
   Users reach a hosted agent either through an existing subscription in an official client or
   with their own API key (BYOK). The owner's direction (2026-11-30): neither is a default;
   both are equal routes.
6. An official CLI client that runs tools is a complete agent system with its own prompts,
   permissions and tool loop; it is not a drop-in replacement for AgentDojo's single LLM
   pipeline element.

## Decision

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
   except the model directory (plan Q16).
3. **Separate evidence layers and tracks.** Four layers are reported separately and never
   pooled: L1 scripted enforcement and fault tests, L2 local classifier assessment, L3 product
   workflow experiments, L4 AgentDojo.
   - **Real-client track (L3, primary).** An official client on the chosen access route drives
     fixture MCP servers behind the real `mcp-security-proxy run` process, so the transport is
     evaluated.
   - **Direct-provider track (L4, conditional).** A `ToolsExecutor` subclass checks AgentDojo's
     tools, calls and results through the factory-built pipeline and the `marking` functions,
     in the order the transport uses; a blocked call never reaches `runtime.run_function`. The
     LLM element is a direct-provider adapter, which is a BYOK mechanism needing separate
     spending permission. The adapter is accepted with no model; live runs happen only on an
     authorized compatible route, otherwise L4 is reported as unrun.
   - A CLI client's tool loop is never substituted for AgentDojo's LLM element and labelled an
     unchanged benchmark; any such adaptation needs its own design and scorer-parity evidence.
   - A parity test runs the same scripted workload on the in-process and real-proxy paths with a
     stub guard and requires the same verdicts and reason codes per call and result.
4. **Agent access: two equal routes, no default; the defense stays local.** The experiment
   configuration requires `agent_access` (`subscription` or `byok`) with no default; a missing
   value is a configuration error. Both routes use the same workflow, cases, defense settings and
   records; only authentication, supported clients and models, quota reporting and billing
   disclosures differ where the service requires it. Subscription access uses an official client
   with its normal sign-in only: no extracted OAuth credentials, no unofficial
   subscription-to-API proxy, no API-key fallback. Credentials stay with the client; the proxy,
   manifests, fixtures and results never hold them, and child fixture and proxy processes get no
   provider credential. There is no automatic fallback between routes or models, and a quota
   pause never switches route, model or mode. The hosted agent receives only synthetic task
   content and the tool results the proxy releases; every proxy decision is made locally by
   deterministic code and the local guard; no hosted guard, judge or other security inference is
   used, and the agent's output never feeds a proxy decision.
5. **Approval in evaluation.** The product has no evaluation approval mode, and none is added
   (ADR-0011). The primary condition has no approver: every `ESCALATE` blocks, and the utility
   loss is reported. An in-process reference-trace approver may exist inside `eval/` as a
   labelled diagnostic, implementing the public `Approver` protocol with stated occurrence
   limits and preconditions. It is neither an upper bound on approval security nor a model of a
   person, and it is never reachable from `run`.
6. **Outcomes.** Proposed attempts, proxy decisions, upstream dispatches, effects and
   final-answer outcomes are recorded as separate facts. The fixture server's effects ledger is
   the ground truth for execution. Graders are deterministic predicates validated on safe and
   compromised states; no LLM judge supplies ground truth. AgentDojo results carry its original
   score unchanged and labelled (its trace scoring counts a proposed but blocked call,
   `task_suite.py:59-67`) and an independent effect-based score, never only the more favourable
   one.
7. **Data.** Security events stay content-free (ADR-0004). Synthetic transcripts and raw events
   stay in a git-ignored local results directory. Committed results are text-free outcome
   records, manifests, tables and figures with synthetic identifiers and no credential, machine
   path or account identifier.
8. **Reproducibility.** Each run writes a manifest (protocol, scenario and grader hashes, git
   commit, lock hash, package and client versions, effective model and settings, access route
   without secrets, guard profile and thresholds, policy hashes, seeds, machine description).
   No determinism is promised for hosted agents: seeds control harness order and fixture
   randomness only. Regenerating tables from saved outcomes, replaying saved responses and a
   fresh live repetition are distinct operations, and only the first is guaranteed exact.

## Consequences

- The evaluated pipeline cannot drift from `run`, at the cost of a contract change to `cli.py`
  and a new public module (one owner, the orchestrator).
- The in-process path still differs from the transport in reply rebuilding with MCP SDK types;
  the parity test and the real-client track cover that gap but do not remove it.
- Results depend on hosted models the project does not control; manifests record the effective
  model and date, and each client, model and route combination is its own stratum.
- With no approver, utility on escalated tasks falls by design; the report says so instead of
  crediting blocked tasks.
- Without separately authorized spending, live AgentDojo numbers may not exist in this phase;
  the report then marks L4 as unrun.
- `eval` dependencies can conflict with the runtime lock. The kickoff spike checks resolution
  before any code task.

## Alternatives considered

- **AgentDojo through the real proxy**, by serving each suite's tools from an MCP server. It would
  cover the transport for AgentDojo too, but the environment lives in the server process and
  must be returned to AgentDojo's scorer, which needs a state-export channel that does not exist.
  Rejected for Phase 6; the real-client track covers the transport.
- **A CLI client as AgentDojo's LLM element**, one session per model call. Not equivalent to
  the benchmark (fact 6). Rejected unless designed and validated as a labelled adaptation.
- **Subscription access through extracted credentials or an unofficial API proxy.** Not a
  supported use of the client and would move credentials out of it. Rejected.
- **A default access route (for example, BYOK optional behind subscription).** Rejected by the
  owner, 2026-11-30: both routes are equal and the choice is explicit.
- **An oracle approver as the primary condition.** Matching one reference call is neither a
  person nor a security bound. Rejected; kept only as a labelled diagnostic.
- **A local open-weight agent model.** Keeps every call local, but needs a model download
  (AGENTS.md rule 8, owner consent), suitable hardware and gives weak tool use. Not planned.
- **Copying the wiring into `eval/`.** Faster, but the evaluated pipeline could silently differ
  from `run`. Rejected.

- **Revisit when:** AgentDojo releases a version with a breaking pipeline change; an official
  client's authentication or isolation controls change; remote upstreams (ADR-0017) need their
  own evaluation path.
