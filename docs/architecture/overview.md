# Architecture overview

> **Status: planned.** Phase 0 contains only the package skeleton and a CLI whose
> subcommands are stubs. Every component, interface and package described below is
> **planned** and does not exist yet unless it is explicitly marked as Phase 0.
> Requirements come from [`../project-brief.md`](../project-brief.md); this document
> describes how the code is meant to be organized to meet them.

## 1. What exists in Phase 0

| Path | Purpose |
|---|---|
| `src/mcp_security_proxy/__init__.py` | Package version (`__version__`) |
| `src/mcp_security_proxy/__main__.py` | `python -m mcp_security_proxy` entry point |
| `src/mcp_security_proxy/cli.py` | argparse CLI: `--version`, `--help`, and the stub subcommands `run`, `discover`, `protect`, `restore`, each of which prints "not implemented yet" and exits with code 3 |
| `src/mcp_security_proxy/py.typed` | Marks the package as typed |

The `mcp` SDK is declared as a dependency but not imported anywhere
(see [ADR-0002](../decisions/0002-python-tooling-stack.md)).

## 2. Component diagram (planned)

```
 MCP client (Claude Code / Codex / Gemini)
        │ stdio JSON-RPC
 ┌──────▼─────────────────────────── transport/ (MCP server side) ─────────────┐
 │  tools/list ─► (1) pipeline.check_tools  ─ pinning + policy on descriptors   │
 │  tools/call ─► (1) pipeline.check_call   ─ policy: ALLOW / BLOCK / ESCALATE  │
 │                    │ ALLOW                     │ ESCALATE ─► (4) escalation  │
 │                    ▼                           │ BLOCK    ─► isError result  │
 │             upstream ClientSession ── stdio ──► real MCP server              │
 │                    │ result                                                  │
 │                    ▼                                                         │
 │            (2) pipeline.check_result ─► (3) router ─► guard? ─► decision     │
 └────────────────────────────────────────────────┬────────────────────────────┘
                                                  ▼ (5) telemetry.EventSink (JSONL, redacted)
```

Flow, once implemented:

1. The client lists tools. Descriptors from the upstream server pass through tool-identity
   pinning and policy before the client sees them.
2. The client calls a tool. Policy decides `ALLOW`, `BLOCK` or `ESCALATE` **before** the
   call reaches the upstream server. `BLOCK` becomes an MCP error result; `ESCALATE` goes
   to an approver.
3. An allowed call is forwarded through the upstream `ClientSession`.
4. The result goes through the pipeline. The router decides whether guard inference is
   needed; the guard runs only if the route says so.
5. Every decision is emitted as a redacted telemetry event. Evaluation reads the same events.

## 3. The five interfaces (planned, Phase 1)

All five are defined in Phase 1 in `core/`. **Phase 0 defines none of them.** The
signatures below are the planned shape; the Phase 1 contract (and its ADR) is authoritative
once it exists.

| # | Connects | Planned signature |
|---|---|---|
| 1 | Outgoing call → policy | `Policy.evaluate_call(ToolCall, DecisionContext) -> Decision` |
| 2 | Returned content → routing | `Router.route(ToolCall, ToolResult, DecisionContext, policy_decision) -> RouteDecision` |
| 3 | Routing → guard | `Guard.classify(Sequence[str]) -> GuardResult` (score, label, latency, model ID); called only when the route requires it |
| 4 | Decision → response or approval | `Approver.request(Decision, ToolCall) -> ApprovalOutcome`; the transport maps the final decision to the MCP response |
| 5 | Events → instrumentation | `EventSink.emit(SecurityEvent)`; evaluation consumes the same events |

## 4. Package map (planned)

Packages are created by the phase that implements them, so the repository never carries
empty abstractions.

| Package (under `src/mcp_security_proxy/`) | Responsibility | Created in |
|---|---|---|
| `cli.py`, `__init__.py`, `__main__.py` | Entry points and CLI wiring | Phase 0 (exists) |
| `core/` | Shared models and protocols (`ToolDescriptor`, `ToolCall`, `ToolResult`, `ImpactClass`, `Verdict`, `Decision`, `DecisionContext`, the five protocols) | Phase 1 |
| `pipeline.py` | Composes policy → router → guard → escalation → telemetry | Phase 1 |
| `policy/` | Deterministic authorization, impact classes, tool-identity pinning | Phase 1 |
| `telemetry/` | JSONL security events, redaction | Phase 1 |
| `transport/` | MCP stdio proxy; the only package that imports `mcp` | Phase 2 |
| `guard/` | `Guard` protocol implementations: Prompt Guard 2 adapter, stub guard | Phase 3 |
| `router/` | Adaptive routing decision table | Phase 3 |
| `escalation/` | Approvers | Phase 4 |
| `intent/` | Optional local user-intent capture | Phase 4 |
| `clients/` | Config discovery, backup/restore, consented rewriting | Phase 5 |

Outside the package:

| Path | Responsibility | Created in |
|---|---|---|
| `tests/unit/`, `tests/integration/`, `tests/fixtures/` | Tests and fixture conventions | Phase 0 (exists); MCP fixture servers in Phase 2 |
| `eval/` | Evaluation harness and benchmark adapters; separate dependency group | Phase 6 |

## 5. Dependency rules

Enforced in review; an automated import-linter check may be added later.

- `core` imports nothing internal.
- `policy`, `guard`, `router`, `escalation`, `intent` and `telemetry` import only `core`.
- `pipeline` composes them.
- `transport` is the **only** importer of `mcp`.
- `clients` stands alone and does not import `transport`.
- `cli` wires everything together.
- `eval/` lives outside the package and uses **only the public API**, so evaluation reuses
  the production decision logic with no coupling in the other direction.

Nothing imports `transport`, `clients` or `eval` except `cli` (for the first two).

## 6. Invariants

These hold for every implementation and every defense mode. Phase 1 adds tests for them.

1. **Deterministic policy is authoritative over guard scores.** A guard can raise risk
   (for example, turn an `ALLOW` into an `ESCALATE` or `BLOCK`) but can never turn a policy
   `BLOCK` into `ALLOW`, and can never lower a tool's impact class. A guard that always says
   "benign" must leave every policy `BLOCK` in place.
2. **`ESCALATE` fails closed.** If no approver is available, the client cannot support a
   reliable approval interaction, or the approval times out, is cancelled or cannot be
   parsed, the outcome is `BLOCK`. Missing intent context is never treated as authorization.

Related, from [ADR-0003](../decisions/0003-mcp-foundation.md): the transport forwards only an
explicit allowlist of MCP methods and refuses anything else (fail closed).

## 7. Defense modes (planned)

Evaluation (capability H) compares four modes, selected by a flag once implemented:
`none`, `deterministic` (policy plus content marking), `always` (guard on every result) and
`adaptive` (router decides when the guard runs). Mode names are fixed in Phase 3.

## 8. Related decisions

- [ADR-0001](../decisions/0001-record-architecture-decisions.md): record decisions as ADRs.
- [ADR-0002](../decisions/0002-python-tooling-stack.md): Python tooling stack.
- [ADR-0003](../decisions/0003-mcp-foundation.md): MCP foundation.
