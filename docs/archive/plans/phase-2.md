# Phase 2 Plan: MCP stdio Interception Proxy and Content Marking

Status: **approved 2026-11-13; in progress** (approval record and task status at the end).
Prepared 2026-11-13. Base: `main` @ `86ef530` (Phase 1 merged via PRs #2 and #3).
Sources:
- `docs/project-brief.md` (canonical), capability A (A1–A6) and the content-marking part of H2;
- `docs/architecture/overview.md` §2–§7;
- `docs/decisions/0003-mcp-foundation.md` (low-level `Server` + client session, method allowlist,
  time-boxed `fastmcp` re-evaluation at the start of Phase 2);
- `docs/plans/phase-roadmap.md`, Phase 2, and "Findings from the Phase 1 research spikes";
- `docs/research/S3-client-capabilities.md` (client timeouts, `list_changed`, protocol revisions);
- the **installed** SDK: `mcp` 2.3.0 and `mcp-types` 2.3.0 in `.venv` (checked 2026-11-13).

## 1. Objective

`mcp-security-proxy run --server-id ID -- <upstream command...>` acts as an MCP **server** over
stdio to the client and as an MCP **client** to one upstream server that it launches. Every tool
listing, tool call and tool result goes through the Phase 1 `DefensePipeline`. A blocked call
never reaches the upstream server. In `deterministic` mode, untrusted result text is wrapped in
content markers (spotlighting). This is the first phase where the proxy does something a user can
run.

Requirements covered: A1–A5 for tools over stdio, A6 (the transport is a replaceable package),
B3 enforced on the wire, E3 on the wire (`ESCALATE` without an approver is blocked), H1 events from
real traffic, and the `none` and `deterministic` configurations of H2.

## 2. Verified facts that shape the design (installed SDK, 2026-11-13)

1. **Two protocol eras.** `mcp_types.version` lists handshake revisions `2024-11-05` …
   `2025-11-25` (reached through `initialize`) and the modern revision `2026-07-28` (a per-request
   `_meta` envelope plus `discover`, no `initialize`). `Server.run` calls `serve_dual_era_loop`:
   the client's first request picks the era for the whole connection
   (`mcp/server/runner.py:602`). S3 shows Claude Code speaks both, depending on version and
   feature flags; Codex and Gemini speak the handshake era.
2. **Low-level server handlers are constructor arguments**:
   `Server(name, on_list_tools=..., on_call_tool=..., ...)` (`mcp/server/lowlevel/server.py:129`).
   `on_call_tool` may return `CallToolResult | InputRequiredResult`. Logging, roots and
   client-to-server progress are deprecated as of 2026-07-28.
3. **Client side**: `mcp/client/session.py` (`initialize`, `discover`, `adopt`, `list_tools`,
   `call_tool`, `validate_tool_result`) and `mcp/client/stdio.py` (`stdio_client`,
   `StdioServerParameters`, process-tree termination on Windows).
4. **Tool-name grammar** (SEP-986): `^[A-Za-z0-9._-]{1,128}$`
   (`mcp/shared/tool_name_validation.py`).
5. Handler-level proxying (the proxy re-issues each request with its own upstream session) means
   the client-facing era and the upstream era are negotiated **independently**. A raw JSON-RPC
   relay would have to translate between them. This supports ADR-0003's choice.

Facts 1–3 are read from source, not yet exercised. Spike S4 (P2-01) exercises them before the
contract freezes.

## 3. Architecture

```
 MCP client ──stdio──► transport/server_side.py  (low-level Server, both eras)
                         │ tools/list   ─► upstream.list_tools ─► validate ids ─► pipeline.check_tools
                         │                 BLOCK → hidden; ALLOW/ESCALATE → listed (sanitized descriptor)
                         │ tools/call   ─► validate ─► pipeline.check_call
                         │                 BLOCK/ESCALATE(no approver) → isError result, fixed text,
                         │                 upstream NOT called
                         │                 ALLOW → upstream.call_tool ─► pipeline.check_result
                         │                         ─► marking.mark(result) [deterministic mode] ─► client
                         │ notifications: tools/list_changed (upstream → re-list → client), cancelled
                         │ anything else → METHOD_NOT_FOUND / not advertised (fail closed)
                         ▼
                       transport/upstream.py  (client session + stdio_client, owns the child process)
 cli.py `run` ─► builds PolicyEngine, JsonPinStore, JsonlEventSink, DefensePipeline, transport
 marking.py   ─► pure functions, imports only core (reused by Phase 6 evaluation)
```

Rules carried in from the review of Phase 1 (P1-08):
- validate and bound `server_id`, tool names and the session ID at the transport boundary;
- drop cached descriptors that the upstream server stops listing.

### P2-02 contract (orchestrator; drafted here for approval)

> **Superseded in detail by [ADR-0006](../../decisions/0006-mcp-transport-surface.md) and
> [ADR-0007](../../decisions/0007-content-marking.md)** (2026-11-13, after spike S4). Where this
> section and the ADRs differ, the ADRs win. The main corrections: the modern discovery method is
> `server/discover`; `subscriptions/listen` is in the allowlist; the upstream is negotiated
> handshake-first; the upstream environment is passed explicitly; results are rebuilt and upstream
> `_meta` dropped; an upstream crash leads to degraded serving until stdin closes, not an
> immediate exit; transport-decided blocks are recorded through
> `DefensePipeline.record_transport_block`; marking is injected through `core.ResultMarker`.

**CLI surface (frozen):**
```
mcp-security-proxy run --server-id ID [--policy PATH] [--mode none|deterministic]
                       [--events PATH] [--pins PATH] -- COMMAND [ARG ...]
mcp-security-proxy policy validate PATH
```
- `--server-id`: required, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; otherwise exit 2.
- `--policy`: default `platformdirs.user_config_dir("mcp-security-proxy")/policy.toml`. A missing
  or invalid policy makes `run` exit 2 with a message on stderr, **before** the upstream process
  starts (fail closed), except in `--mode none`.
- `--mode`: default `deterministic`. `none` is the evaluation baseline (§H2): no policy, no marking,
  events still recorded.
- `--events`, `--pins`: default to the Phase 1 sanitized paths.
- Nothing but MCP frames is ever written to stdout. Diagnostics go to stderr.
- `discover`, `protect`, `restore` stay stubs (exit 3).
- `policy validate`: exit 0 and a one-line summary when valid, exit 2 with the loader's error otherwise.

**Core additions (`core/models.py`):**
- `DefenseMode(StrEnum)`: `none | deterministic`. Phase 3 adds `always | adaptive`.
- `DecisionContext.mode: DefenseMode = DefenseMode.DETERMINISTIC`.
- `validate_server_id(str) -> str` and `validate_tool_name(str) -> str` raise `ValueError`.
  Session IDs are generated by the proxy (`uuid4().hex`), never taken from the client.

**Pipeline addition (`pipeline.py`):** with `ctx.mode == none`, `check_tools`, `check_call` and
`check_result` return ALLOW with reason `pipeline.defense_disabled` (layer `pipeline`) without
consulting policy or pins, and still emit one event per decision. Every other invariant is unchanged.

**ADRs:**
- **ADR-0006, MCP transport surface:**
  - handler-level proxy;
  - both client eras served, upstream era negotiated separately;
  - method allowlist: `initialize`/`discover`, `ping`, `tools/list`, `tools/call`,
    `notifications/initialized`, `notifications/cancelled` and `notifications/tools/list_changed`;
  - **resources, prompts, completion, sampling and elicitation are not advertised** in Phase 2,
    because passing them through would bypass inspection;
  - blocked tools are hidden;
  - error mapping;
  - descriptor sanitizing: only fields in the `ToolDescriptor` model are forwarded, plus `_meta` stripped;
  - upstream environment and working directory: inherited from the proxy process;
  - Streamable HTTP is deferred, and the `transport/` package boundary is the A6 extension point.
- **ADR-0007, content marking:** the marking format and its limits.

The roadmap's later ADR numbers (router 0007, result handling 0008, approval channel 0009) shift
by one. P2-10 updates the roadmap (P2-09 is read-only).

### Response mapping (Worker A)
- **BLOCK**, or ESCALATE with no approver: `CallToolResult(isError=True)` with one text item:
  `Blocked by mcp-security-proxy policy (<reason codes>). The tool was not run.` It contains no
  arguments, no tool output and no rule text.
- **Upstream error** (`isError=True` from the server): forwarded through `check_result` and marking
  like any result.
- **Upstream crash, timeout or protocol error:** an MCP error to the client with a fixed message,
  plus an event with reason `transport.upstream_failure`. The proxy shuts down if the child has
  exited.
- **Pipeline exception:** already BLOCK by Phase 1 design.

### Content marking (ADR-0007, Worker C)
- `marking.mark(result: ToolResult, *, server_id, tool_name, boundary) -> ToolResult` (pure).
- Text items are wrapped with a provenance header and a **per-session random boundary token**
  (`secrets.token_hex(8)`), so tool output cannot forge the closing marker:
  ```
  [untrusted tool output | server=<id> tool=<name> | boundary=<token>]
  ...original text...
  [end untrusted tool output | boundary=<token>]
  ```
- If the text contains the token, the result is replaced with a fixed notice and the event gets
  reason `marking.boundary_collision`. Non-text items pass unchanged. `structured` content is left
  untouched, and that limitation is documented.
- Marking is a mitigation that the model may ignore, not a guarantee. ADR-0007 says so.

## 4. Work decomposition and agents

All agents are **Claude Code, model `claude-opus-5-5`, effort `high`, auto permission mode**,
each in its own Orca worktree branched from `phase-2/integration`. No AI co-author trailers or
attribution in any commit or PR (AGENTS.md rule 4).

| ID | Owner | Scope / exclusive files | Depends on |
|---|---|---|---|
| P2-01 | **Worker A** (time-boxed spike, ≤ half a day) | **S4, proxy foundation:** prototype in a scratch dir (not committed) a minimal handler-level proxy on `mcp` 2.3: client in both eras ↔ upstream fixture; `tools/list`, `tools/call`, `list_changed` propagation, `notifications/cancelled`, child shutdown on Windows; one-paragraph `fastmcp` comparison. Output: `docs/research/S4-mcp-proxy-foundation.md` with cited SDK file:line, what worked, what didn't, and a recommendation | Approval |
| P2-02 | **Orchestrator** | Contract above: `core/models.py` additions + tests, `pipeline.py` `none` mode + tests, `cli.py` argument surface (parsing only; `run` still exits 3), `docs/decisions/0006-*.md`, `0007-*.md`, this plan; worklog `P2-02.md` | P2-01 |
| P2-03 | **Worker A** | `src/.../transport/**` (`__init__`, `server_side.py`, `upstream.py`, `mapping.py`, `validation.py`), `run` wiring in `cli.py` (body of the `run` handler only), `policy validate` handler; `tests/unit/transport/**` with in-memory streams; worklog `P2-03.md` | P2-02 |
| P2-04 | **Worker B** | `tests/fixtures/servers/` (SDK-built stdio servers): `benign` (read/write/send/delete tools that log every invocation to a file given by env var), `poisoned_description`, `injected_result`, `rug_pull` (changes a description after N calls and sends `list_changed`), `crashy` (exits mid-call); fixture policies under `tests/fixtures/policies/`; worklog `P2-04-05.md` | P2-02 |
| P2-05 | **Worker B** | `tests/integration/transport/**`: spawn `python -m mcp_security_proxy run ... -- python fixture.py` over real stdio, drive it with an SDK client in **both eras**; assert forwarding fidelity, blocked calls absent from the fixture's invocation log, rug-pull hidden after change, events JSONL contents (no sentinel leakage), clean shutdown on Windows and Linux | P2-04; runs against P2-03 after merge |
| P2-06 | **Worker C** | `src/.../marking.py`, `tests/unit/test_marking.py` (incl. Hypothesis: marked output always begins and ends with the session boundary; forged boundary in input never yields an unmarked result); worklog `P2-06.md` | P2-02 |
| P2-07 | **Orchestrator** | Merge A → C → B, run integration tests, wire marking into the transport's result path if A left a seam (a single call site agreed in the contract), docs: overview §1/§2, traceability (A → in progress/implemented), README status, AGENTS.md command list | P2-03…06 |
| P2-08 | **Orchestrator** (needs owner OK at run time) | Manual E2E: in a throwaway temp dir with a project-scoped `.mcp.json` (never the user's real config), run Claude Code against the `benign` fixture through the proxy; record the transcript excerpt, the event log and the fixture invocation log in the worklog | P2-07 |
| P2-09 | **Reviewer** (fresh Claude Code session, read-only, no shared context) | prompt4-style review of `phase-2/integration`; findings CRITICAL / MAJOR / MINOR / OPTIONAL, verdict | P2-08 |
| P2-10 | **Orchestrator** | Fix loop through owners, re-verification, roadmap ADR renumbering, PR `phase-2/integration → main`, **gate G2** | P2-09 |

**Parallelism.** After P2-02, three writers run at once (A transport, B fixtures/tests, C marking)
with disjoint files. B writes fixtures and tests against the frozen CLI contract and the SDK client,
so it does not wait for A's code. Its tests go green only after A merges, which is expected and
reported as such. No worker edits `core/**`, `pipeline.py`, `pyproject.toml`/`uv.lock` or the
argument parser in `cli.py`; a needed change means `orca orchestration ask`.

**Dependencies.** No new runtime dependencies are expected (`mcp` is already declared). If S4 finds
one is needed, it goes through the orchestrator and is listed for approval.

### Explanation requirement (unchanged from Phase 1)
Terminal narration before and after each change; a worklog
`docs/worklogs/phase-2/<task>.md` updated with every commit; commit bodies that explain what and
why.

## 5. Execution order
1. On approval: commit this plan to `phase-2/integration` (from `main` @ `86ef530`) and push it so CI
   runs on the plan.
2. Dispatch Worker A for S4 (P2-01). Review the findings; adjust ADR-0006 if S4 contradicts §2.
3. P2-02 contract lands on `phase-2/integration`; push; CI green.
4. Dispatch A (P2-03), B (P2-04/05) and C (P2-06) in parallel.
5. Merge A, then C, then B (`--no-ff`); P2-07; P2-08 with your go-ahead.
6. P2-09 review → fixes → re-verify → PR → **G2** (your approval to merge to `main`).

## 6. Verification (exit criteria)
- `uv sync --locked`, `ruff format --check`, `ruff check` and `mypy` clean; `pytest` green on
  3.11 and 3.12 locally; all six CI jobs green, including **Windows**.
- Integration tests show, over real stdio:
  - `tools/list` and `tools/call` round-trip unchanged for allowed tools, in both client eras;
  - a policy-blocked or escalated call returns the fixed `isError` result and **never appears in
    the fixture's invocation log**;
  - a `rug_pull` description change makes the tool disappear and the next call blocked
    (`pinning.changed`);
  - poisoned descriptors are forwarded only through the sanitized fields; injected results are
    marked in `deterministic` mode and unmarked in `none` mode;
  - unsupported methods (`resources/list`, `prompts/list`) are refused, not forwarded;
  - an upstream crash produces an error to the client, an event, and a clean exit;
  - the JSONL log has one event per decision and no sentinel content.
- `run` with a missing policy exits 2 before launching the upstream process.
- Unit tests: ID validation boundaries, descriptor cache pruning, error mapping, marking properties.
- The architecture test shows `transport` is the only importer of `mcp` and `marking` imports only `core`.
- Manual E2E (P2-08): Claude Code lists and calls an allowed fixture tool through the proxy, and a
  blocked call is refused, with evidence recorded.
- Reviewer verdict PASS or CONDITIONAL PASS with the conditions fixed.

## 7. Risks
| Risk | Mitigation |
|---|---|
| Dual-era SDK behaviour differs from what the source suggests | S4 exercises both eras before the contract freezes; integration tests run both |
| Windows subprocess shutdown leaves orphaned upstream processes | SDK process-tree termination; a dedicated Windows integration test; `crashy` fixture |
| Anything written to stdout corrupts the MCP stream | Logging configured to stderr at `run` start; an integration test fails on any non-JSON stdout line |
| Client tool-call timeouts (Codex 60 s default) | Phase 2 adds no waits; documented for Phase 4 |
| Hiding blocked tools confuses users ("tool missing") | Reason recorded in events; `policy validate` and README explain; ESCALATE tools stay listed |
| Content marking gives a false sense of safety | ADR-0007 and README state it is a mitigation, not a guarantee |
| B's tests can't pass until A merges | Expected; B verifies fixtures standalone with the SDK client, and P2-07 runs the full suite |

## 8. Out of scope for Phase 2
- Guard, router and the `always`/`adaptive` modes (Phase 3).
- Approvers and elicitation; intent hooks (Phase 4).
- A `pins` CLI for accepting a changed tool (Phase 5, with onboarding). Until then, delete the pin
  file or use the `repin` API.
- Config discovery and rewriting (Phase 5).
- Streamable HTTP and other transports; resources and prompts proxying.
- Repository privacy clean-up before going public (tracked separately, not part of this phase).

## 9. Decisions for approval
1. The contract in §3: CLI surface, `DefenseMode`, ID validation, `none` mode semantics, refusing to
   start without a valid policy.
2. **Resources, prompts and other non-tool features are not advertised** in Phase 2 (alternative:
   pass them through uninspected).
3. **Blocked tools are hidden; ESCALATE tools stay listed** and their calls are blocked until
   Phase 4 (alternative: list everything and block at call time).
4. Content marking with a per-session random boundary, text items only (ADR-0007).
5. Stdio only; Streamable HTTP deferred.
6. Agents: A (spike + transport), B (fixtures + integration tests), C (marking), reviewer, all
   Claude Code `claude-opus-5-5`, effort `high`, auto mode.
7. Pushing `phase-2/integration` and task branches to `origin` so CI (including Windows) runs.

---

## Approval record and status

Approved by the project owner on 2026-11-13 (`APPROVED: PHASE 2`). All decisions in §9 were
accepted as recommended.

| Task | Status |
|---|---|
| P2-01 | done (Worker A): `docs/research/S4-mcp-proxy-foundation.md`; merged; worklog `P2-01.md` |
| P2-02 | done (orchestrator): core, pipeline and CLI contract, ADR-0006, ADR-0007; worklog `P2-02.md` |
| P2-03 | done (Worker A): `transport/`, `run`, `policy validate`, marker wiring, re-list on `list_changed`; merged; worklog `P2-03.md`. Startup-failure follow-up closed: the proxy-side failure did not reproduce under heavy load, startup now logs the cause (exception types and MCP error codes only), and the test-client timeout flake was fixed by a discover retry (`P2-03.md` §8, `P2-04-05.md`); carried into Phase 3 as a watch item |
| P2-04/05 | done (Worker B): five fixture servers, policies, self-tests, proxy integration tests in both eras; merged; worklog `P2-04-05.md` |
| P2-06 | done (Worker C): `marking.py`, including embedded text resources (ADR-0007 amendment); merged; worklog `P2-06.md` |
| P2-07 | done (orchestrator): integration of all worker branches (947 tests after F1); README, overview, traceability, AGENTS.md updated |
| P2-08 | done (orchestrator, owner go-ahead): Claude Code run; blocking, hiding and text marking confirmed; finding F1 (structured output bypassed marking), fixed per owner option 1 (ADR-0006/0007 amendments; implemented by Worker A, tests by Worker B, merged). F1 refinement (owner-approved after two review rounds): append structured data no text item repeats, as marked text, capped at 50,000 characters; closed `ResultNote` reason codes; `structured_content` digest; `marks_results` mode predicate. Contract by the orchestrator (ADR-0004 §6, ADR-0006 §5, ADR-0007); transport and marking by Worker A; integration tests by Worker B; worklog `P2-08.md` |
| P2-09 | done (independent reviewer, fresh Claude Code session, read-only): **CONDITIONAL PASS**, 0 critical, 1 major, 6 minor, 5 optional; report `P2-09.md` |
| P2-10 | fixes done, awaiting gate G2: M1 (non-text blocks marked or bounded) and m1, m3, m4 by Worker A, block tests by Worker B, m2 (SDK log redaction), m5, m6, O5 by the orchestrator; O1-O4 deferred to Phase 7 (roadmap). 1041 tests pass. Phase 2 is published as stacked pull requests #5 onward (owner instruction: small PRs); #4 closed |

**Ownership handover (2026-11-13, F1 refinement):** Worker C's task P2-06 is finished. `src/mcp_security_proxy/marking.py` and `tests/unit/test_marking.py` are now owned by **Worker A**, which adds `would_withhold` and keeps one collision check. The orchestrator owns `core/structured.py` and `tests/unit/test_core_structured.py`.

Owner instruction during execution (2026-11-13): commits are kept to a few hundred changed lines
with short subjects; Workers A and B re-split their branches before merging (content verified
identical).
