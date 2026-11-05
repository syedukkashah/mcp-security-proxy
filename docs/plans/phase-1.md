# Phase 1 Plan: Core Contracts, Deterministic Policy, Telemetry

Status: **approved 2026-11-06; in progress** (approval record and task status at the end).
Prepared 2026-11-06. Base: `main` @ `fa06193` (Phase 0 merged via PR #1).
Sources:
- `docs/project-brief.md` (canonical), capabilities B and H;
- `docs/architecture/overview.md` §3 and §5–6;
- `docs/plans/phase-roadmap.md`, Phase 1.

## 1. Objective
A **transport-independent defense pipeline**. It decides `ALLOW` / `ESCALATE` / `BLOCK` for tool descriptors and tool calls using **deterministic policy plus tool-identity pinning only**, and records redacted telemetry. This is the decision core that Phase 2 (transport) wraps and Phase 6 (evaluation) reuses.

Three read-only research spikes run in parallel to de-risk Phases 3–6.

**Confirmed requirements** (brief, capability B):
- rule-based authorization and impact classification (read / write / send / high-impact);
- clearly prohibited calls are blocked before execution, independent of any guard;
- the guard never overrides deterministic restrictions.

**Owner decisions** (2026-11-06):
- policy file format is TOML;
- tools the policy doesn't cover → `ESCALATE`, which fails closed to `BLOCK` until Phase 4 adds approvers;
- workers explain their work in the terminal, in a committed worklog, and in detailed commit bodies;
- G0 approved (PR #1 merged).

## 2. Architecture

```
            ┌──────────────── pipeline.DefensePipeline (Worker B) ─────────────────┐
descriptor ─►  IdentityStore.check ──► TrustStatus ─┐                              │
            │                                       ├─► Policy.evaluate_tool ───┐  │
call ──────►  (descriptor lookup + trust) ─────────┴─► Policy.evaluate_call ───┤  │
            │                                                                   ▼  │
            │       combine(verdicts) = most severe;  ESCALATE + no approver → BLOCK │
            │       any exception in any layer → BLOCK (fail closed)            │  │
            │                                                                   ▼  │
            │                                  EventSink.emit(SecurityEvent)  ─────┼─► JSONL (redacted)
result ────►  Phase 1: ALLOW, reason "result.inspection_not_implemented"          │
            └──────────────────────────────────────────────────────────────────────┘
core/ (orchestrator): models + protocols; imports nothing internal
policy/ (Worker A): TOML policy engine + JSON pin store; imports only core
telemetry/ (Worker B): sinks + redaction; imports only core
```

### P1-01 core contract (orchestrator; drafted here so you can approve it)

**`core/models.py`** uses frozen pydantic v2 models with `extra="forbid"`:

Enums:
- `ImpactClass`: `read < write < send < high_impact`, ordered, with a `max()` helper.
- `Verdict`: `allow < escalate < block`, ordered, with `combine(*v)` returning the most severe.
- `TrustStatus`: `pinned | new | changed`.
- `DecisionLayer`: `policy | pinning | pipeline | router | guard | escalation`.

Models:
- `ToolHints`: `read_only | destructive | idempotent | open_world` (all `bool | None`). These are **untrusted** server hints.
- `ToolDescriptor`: `server_id`, `name`, `title?`, `description?`, `input_schema`, `output_schema?`, `hints?`.
  - `fingerprint()` returns the SHA-256 of canonical JSON over every field except `server_id`.
- `ToolCall`: `call_id`, `server_id`, `tool_name`, `arguments: dict[str, JsonValue]`.
- `ContentItem`: `kind` (`text | image | audio | resource | resource_link | other`), `text?`, `mime_type?`, `uri?`.
- `ToolResult`: `call_id`, `items`, `structured?`, `is_error`.
- `Reason`: `code` (stable, e.g. `policy.rule_block`, `policy.unknown_tool`, `pinning.changed`), `message`, `rule_id?`.
  - `message` is a fixed template and **never echoes tool content or arguments**.
- `Decision`: `verdict`, `layer`, `reasons`, `impact?`, `latency_ms`.
- `DecisionContext`: `session_id`, `intent: str | None = None`.
  - `intent` is unused until Phase 4, and its absence never authorizes anything.
- `ContentDigest`: `length`, `sha256`.
- `SecurityEvent`, schema v1:
  - `event_id`, `timestamp`, `session_id`;
  - `event_type` (`tools_checked | call_checked | result_checked`);
  - `server_id`, `tool_name?`, `verdict`, `layer`, `reason_codes`, `impact?`, `trust?`, `latency_ms`, `guard_invocations=0`;
  - `content: ContentDigest?`.
  - **There is no raw-content field.**

**`core/protocols.py`:**
- `Policy.evaluate_tool(ToolDescriptor, TrustStatus, DecisionContext) -> Decision`
- `Policy.evaluate_call(ToolCall, ToolDescriptor | None, TrustStatus | None, DecisionContext) -> Decision`
- `IdentityStore.check(ToolDescriptor) -> TrustStatus`, with trust on first use (first sight records the pin and returns `new`)
- `IdentityStore.repin(ToolDescriptor) -> None`
- `EventSink.emit(SecurityEvent) -> None`
- `Guard`, `Router`, `Approver`: minimal provisional shapes from overview §3. No implementations in Phase 1; they exist so the pipeline invariants can be tested with fakes. Phases 3 and 4 may refine them through an ADR.

**ADRs**
- ADR-0004: decision model. Severity ordering, combination rule, fail-closed rules, and the reason-code convention.
- ADR-0005: policy file format (below).

### Policy file (ADR-0005), implemented by Worker A
```toml
version = 1

[defaults]
unknown_tool = "escalate"   # escalate | block     (owner decision: escalate)
changed_tool = "block"      # escalate | block     (descriptor differs from pin: rug-pull)
hint_raises_to = "escalate" # action floor when untrusted hints imply higher impact than the rule declares

[[servers]]
id = "filesystem"           # proxy-assigned server id (Phase 2 `run --server-id`)
trust = "untrusted"         # trusted | untrusted; recorded now, used by the Phase 3 router

[[rules]]
id = "fs-read"
server = "filesystem"       # fnmatch glob on server id (case-sensitive)
tool = "read_*"             # fnmatch glob on tool name
impact = "read"             # read | write | send | high_impact
action = "allow"            # allow | escalate | block

  [[rules.constraints]]     # optional; a violation blocks (reason policy.constraint_violation)
  argument = "path"
  kind = "path_prefix"      # path_prefix | allowed_values | denied_regex | domain_allowlist | max_length
  values = ["./workspace"]
```

**Semantics**
- Rules are order-independent. The verdict is the **most severe action among all matching rules**, so a later `allow` can never mask a `block`.
- The impact is the **maximum** over matching rules. Hints can **raise** impact but never lower it: `destructive=true` → `high_impact`; `read_only=false` → at least `write`. If a hint raises impact above every matching rule's declared impact, the action is raised to at least `hint_raises_to`.
- No rule matches → `defaults.unknown_tool`.
- A descriptor whose pin is `changed` → `defaults.changed_tool`, combined with the rule result.
- Argument constraints are deterministic and checked before the upstream call:
  - `path_prefix` normalizes (resolves `..`, compares Windows paths case-insensitively, rejects escape outside the prefix);
  - `allowed_values`: exact match;
  - `denied_regex`: argument length is capped before matching;
  - `domain_allowlist`: matches email addresses and URLs in the argument;
  - `max_length`.
- A missing or invalid policy file is a load error: loading raises, and the pipeline fails closed.

**"Clearly prohibited" baseline:** deny by default (`unknown_tool = escalate → block`) plus explicit `block` rules. No hard-coded tool-name heuristics, which are fragile and would block legitimate tools. An annotated example ships at `examples/policy.example.toml`.

### Pin store (Worker A)
- A JSON file at `platformdirs.user_state_dir("mcp-security-proxy")/pins.json`; the path can be injected for tests.
- Keyed by `(server_id, tool_name)` → `{fingerprint, first_seen}`.
- Writes are atomic: temp file plus `os.replace`.
- A corrupt or unreadable store raises, so the pipeline fails closed.
- Concurrent proxy processes: re-read before write. Last write wins on a pin race; this limitation is documented.

### Telemetry (Worker B)
- `JsonlEventSink(path)` writes one JSON object per line and flushes each event.
- `MemoryEventSink` is for tests and eval; `NullEventSink` discards.
- `redaction.digest(text) -> ContentDigest` gives length plus SHA-256.
- The event schema has no raw-content field. Opt-in raw capture is **deferred**.

### Pipeline (Worker B)
`DefensePipeline(policy, identity_store, sink, approver=None, clock=...)` provides:
- `check_tools(descriptors, ctx) -> list[tuple[ToolDescriptor, Decision]]`;
- `check_call(call, ctx) -> Decision`, which looks up the last-seen descriptor for `(server, tool)`;
- `check_result(call, result, ctx) -> Decision`, which in Phase 1 always returns ALLOW with the explicit reason `result.inspection_not_implemented`, layer `pipeline`.

Rules:
- Every decision gets exactly one event emission attempt. If building or emitting the event fails,
  the decision is BLOCK and no replacement event is attempted (ADR-0004 section 4).
- **Fail closed:** an exception from the policy, the store or the sink returns BLOCK with reason `pipeline.internal_error`. A sink failure must not turn a BLOCK into an ALLOW.
- `ESCALATE` with no approver becomes BLOCK (`escalation.unavailable`).
- An approver can only answer an `ESCALATE`. It can never lift a policy `BLOCK`.

## 3. Work decomposition and agents

| ID | Owner | Scope / exclusive files | Depends on |
|---|---|---|---|
| P1-01 | **Orchestrator** | `src/.../core/**`; `pyproject.toml` + `uv.lock` (adds `pydantic>=2.12,<3`, `platformdirs>=4`, dev `hypothesis`); `tests/unit/test_core_*.py`; `tests/unit/test_architecture.py` (import-boundary check: core imports nothing internal, policy and telemetry import only core, nothing imports `mcp` in Phase 1); `docs/decisions/0004-*.md`, `0005-*.md`; `docs/plans/phase-1.md`; worklog `docs/worklogs/phase-1/P1-01.md` | Approval |
| P1-02 | **Worker A (Codex)** | `src/.../policy/{__init__,model,loader,matching,constraints,engine}.py`, `examples/policy.example.toml`, `tests/unit/policy/**`; worklog `P1-02-03.md` | P1-01 |
| P1-03 | **Worker A** | `src/.../policy/pinning.py`, `tests/unit/policy/test_pinning.py` | P1-01 |
| P1-04 | **Worker B (Claude Code)** | `src/.../telemetry/**`, `tests/unit/telemetry/**`; worklog `P1-04-05.md` | P1-01 |
| P1-05 | **Worker B** | `src/.../pipeline.py`, `tests/unit/test_pipeline.py` + `tests/unit/test_invariants.py` (Hypothesis property tests with fake policy, store, approver and guard) | P1-01 |
| P1-06 | **Worker C (Claude Code, research)** | `docs/research/S1-agentdojo.md`, `S2-prompt-guard-2.md`, `S3-client-capabilities.md`; worklog `P1-06.md` | none (reads only) |
| P1-07 | **Orchestrator** | Integration test `tests/integration/test_policy_pipeline.py` (real policy + pin store + JSONL sink through the pipeline); docs: `docs/architecture/overview.md` (Phase 1 status), `docs/traceability.md`, README status rows | P1-02…05 merged |
| P1-08 | **Reviewer (fresh Codex)** | Read-only review in the prompt4 style, adapted to Phase 1 | P1-07 |
| P1-09 | **Orchestrator** | Fix loop through the owning workers, verification, PR #2 → gate G1 | P1-08 |

**Parallelism.** Three workers run at once: two writing code (A, B) and one writing research docs (C), with fully separate files.
- A and B both code against the `core` protocols and never import each other. B tests the pipeline with fakes.
- The real end-to-end test (policy + store + pipeline + sink) is P1-07, after both merge.
- Neither worker may change `core/**` or `pyproject.toml`. A needed change means: stop and `orca orchestration ask`.

**Spikes (Worker C):** these are read-only. Web docs and `pip download` into a temp dir for source inspection are allowed. Running agents or benchmarks, downloading models, needing API keys, or reading personal config files (`~/.claude*`, `~/.codex`, `~/.gemini`) are not.
- **S1, AgentDojo:**
  - the pipeline-element API;
  - whether a defense can run in-process;
  - suites, attack types, task counts;
  - the LLM providers it needs and a rough cost per suite;
  - Windows compatibility;
  - the license.
- **S2, Prompt Guard 2:**
  - 22M and 86M variants;
  - license and Hugging Face gating;
  - max tokens and chunking guidance;
  - whether it targets indirect injection or explicit jailbreaks;
  - reported benchmarks;
  - fallback candidates.
- **S3, client matrix** for Claude Code, Codex CLI and Gemini CLI:
  - MCP elicitation support;
  - user-prompt hooks and their payloads, especially session IDs;
  - MCP config paths, formats and merge order;
  - stdio launch environment;
  - tool-result size limits.
- Each finding cites its source URL or file and marks unverified claims.

### Explanation requirement (every worker, and the orchestrator for P1-01 and P1-07)
1. **Terminal narration.** Before each change, state the file, the intent and the design reasoning (alternatives rejected). After it, state what changed and how it was verified.
2. **Worklog** `docs/worklogs/phase-1/<task>.md`, updated with every commit. One entry per change: what, why, how it works, edge cases, tests that cover it, commands run with real output.
3. **Commit bodies** that explain the what and why in prose, not just a subject line.

## 4. Execution order
1. Commit the plan, worklog dir and P1-01 core contract to `phase-1/integration` (from `main`). Push it so CI runs on the contract alone.
2. Dispatch A, B and C at the same time, each in a new worktree based on `phase-1/integration` @ P1-01.
3. Merge A, then B, then C (`--no-ff`). Then P1-07: integration test and docs.
4. P1-08 review → fixes routed to the owners → re-verify → PR #2 `phase-1/integration → main` → **gate G1** (your approval).

## 5. Verification (exit criteria)
- `uv sync --locked`, ruff format/check and mypy strict all clean.
- `pytest` passes on 3.11 and 3.12 locally, plus green CI on the 6-job matrix.
- The unit tests prove each of these:
  - rules are order-independent, the most severe action wins, and an unknown tool resolves to escalate;
  - hints only raise impact, never lower it;
  - each constraint kind, including Windows path traversal (`..\`, mixed case, drive letters);
  - the pin store reports NEW / PINNED / CHANGED; writes are atomic; a corrupt store fails closed.
- Event-emission tests prove that a sentinel string in arguments or results **never appears** in the JSONL output.
- Property-based invariants:
  - no fake guard or approver output turns a policy BLOCK into ALLOW;
  - ESCALATE without an approver gives BLOCK;
  - any layer raising an exception gives BLOCK;
  - exactly one event emission attempt per decision; an event construction or emission failure
    gives BLOCK without a replacement event.
- The architecture test shows the import boundaries hold and nothing imports `mcp`.
- The integration test runs the example policy end to end through the pipeline and produces the expected verdicts and JSONL events.
- Each spike doc exists with sources and an explicit "unverified" list.
- The reviewer verdict is PASS or CONDITIONAL PASS, with the conditions fixed.

## 6. Risks
| Risk | Mitigation |
|---|---|
| Contract churn breaks two parallel workers | I write and land the contract first; changes go only through me |
| Path normalization bugs on Windows (`..`, case, UNC, drive-relative) | Table-driven tests plus Hypothesis, on the Windows CI job |
| Regex constraints cause catastrophic backtracking (ReDoS) | The argument length is capped before matching; policy authors are trusted (local file) |
| The pin store races across concurrent proxies | Atomic replace and re-read before write; documented limitation; revisit in Phase 2 |
| Telemetry leaks content via reason messages | Messages are fixed templates; a sentinel test covers all event fields |
| Changed-tool BLOCK strands users after a legitimate server update | Documented now: delete or re-pin through the `IdentityStore.repin` API. A `pins` CLI comes in Phase 2/5 |
| Spike claims are wrong or outdated | Sources are cited, with an unverified list; decisions are re-confirmed at each later phase's kickoff |

## 7. Out of scope for Phase 1
- MCP transport and any `mcp` import.
- The guard, router and approver implementations.
- Content marking.
- Intent capture.
- CLI changes (a `policy validate` command is deferred to Phase 2 with `run`).
- Opt-in raw-content capture.
- Config discovery.
- Evaluation code.

## 8. Decisions for approval
1. The core contract and the policy semantics above, including **order-independent "most severe wins"**.
2. `changed_tool` default = **block** (alternative: escalate).
3. New dependencies: runtime `pydantic>=2.12,<3` and `platformdirs>=4`; dev `hypothesis`.
4. Deferred to later phases: opt-in raw telemetry capture and any CLI changes.
5. Agents: A = Codex (policy and pins), B = Claude Code (telemetry and pipeline), C = Claude Code (spikes), reviewer = fresh Codex.

---

## Approval record and status

Approved by the project owner on 2026-11-06 ("write plan to repo and start implementation"). All decisions in section 8 were accepted as recommended:
- the contract and "most severe wins" semantics;
- `changed_tool = "block"`;
- dependencies pydantic, platformdirs and hypothesis;
- raw capture and CLI changes deferred;
- agents A = Codex, B = Claude Code, C = Claude Code, reviewer = fresh Codex.

The owner also asked that **every code change be explained in detail**; see the explanation requirement in section 3.

| Task | Status |
|---|---|
| P1-01 | done (orchestrator): `core/` contract, dependencies, ADR-0004/0005, architecture test; worklog `P1-01.md` |
| P1-02/03 | done (Worker A, Codex): policy engine, constraints, example policy, `JsonPinStore`; merged; worklog `P1-02-03.md` |
| P1-04/05 | done (Worker B, Claude Code): telemetry sinks and `DefensePipeline`; merged; worklog `P1-04-05.md` |
| P1-06 | done (Worker C, Claude Code): research spikes S1–S3 in `docs/research/`; merged; worklog `P1-06.md` |
| P1-07 | done (orchestrator): end-to-end integration test and doc updates; worklog `P1-07.md` |
| P1-08 | done: initial CONDITIONAL PASS followed by independent Codex PASS on the combined fixes; 115 independent probes and 258 selected regressions pass; no unresolved review blocker. One nonblocking detector limitation is documented in the overview and P1-09 worklog. |
| P1-09 | implementation and review complete: all fixes combined, 557 tests pass on Python 3.11/3.12, Ruff/mypy/build pass, six CI jobs pass on the reviewed candidate. [PR #3](https://github.com/syedukkashah/mcp-security-proxy/pull/3) integrates the remaining fixes; [PR #2](https://github.com/syedukkashah/mcp-security-proxy/pull/2) records the G1 merge outcome. The owner authorized merging the Phase 1 PR once all work is complete; current-head CI must pass before each merge. Worklog: [`P1-09.md`](../worklogs/phase-1/P1-09.md) |

Execution notes:
- Worker A's dispatch prompt sat unsent in the Codex composer. The orchestrator submitted it with a single Enter keypress, without resending or starting a new worker.
- Worker C needed the owner to approve a read-only command prompt in its session.
- Worker B's three deviations were accepted (see `P1-07.md` §1).
- Owner decisions after review: telemetry failure fails closed (ADR-0004 amended); a status-only correction to the project brief.
