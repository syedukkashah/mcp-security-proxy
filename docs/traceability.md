# Traceability: capabilities → phases → verification

Requirements are defined in [`project-brief.md`](project-brief.md) section 3; phase scope is
in [`plans/phase-roadmap.md`](plans/phase-roadmap.md). This table records where each capability
is planned to be built and how it is planned to be verified. Update the **Status** column in the
pull request that changes it, with evidence.

Status values: `not started`, `in progress`, `implemented`, `verified`.

| Capability | Requirements | Planned phase | Planned verification | Status |
|---|---|---|---|---|
| A. MCP interception | A1–A6 | Phase 2 (content marking also Phase 2) | Integration tests that run the proxy and fixture MCP servers over real stdio on Linux and Windows; forwarding fidelity; a blocked call never reaches the upstream server (confirmed by the fixture server's log); manual end-to-end run with Claude Code against a fixture server | implemented (Phase 2, under review): tools over stdio in both protocol eras; `tests/unit/transport/`, `tests/integration/transport/`; manual Claude Code run done (P2-08, `docs/worklogs/phase-2/P2-08.md`, including a re-run after finding F1) |
| B. Deterministic authorization | B1–B3 | Phase 1 (tool-identity pinning also Phase 1) | Unit tests deciding synthetic calls from fixture policies; invariant test that a guard always reporting "benign" never turns a policy `BLOCK` into `ALLOW` | implemented (Phase 1): `tests/unit/policy/`, `tests/unit/test_invariants.py`, `tests/integration/test_policy_pipeline.py`; enforced through the stdio proxy (Phase 2): blocked calls never reach the fixture server, `tests/integration/transport/` |
| C. Local prompt-injection guard | C1–C6 | Phase 3 | Guard adapter tests with a deterministic stub guard; opt-in `model`-marked test with the real local model (not in CI); CI passes without torch installed; no download without consent; latency and invocation metrics recorded | not started |
| D. Adaptive defense routing | D1–D3 | Phase 3 | Exhaustive table-driven router tests; adaptive mode makes fewer guard calls than always-on on the fixture suite with the same blocking on attack fixtures (counts reported, not assumed) | not started |
| E. Approval and escalation | E1–E3 | Phase 1 (decision model and fail-closed rule), Phase 4 (approvers) | Invariant test: `ESCALATE` without an approver → `BLOCK`; approver state-machine tests (approve, deny, timeout, unsupported); spoofing tests (tool output cannot approve) | in progress: decision model and fail-closed escalation implemented and property-tested (Phase 1); approvers are Phase 4 |
| F. MCP configuration discovery | F1–F7 | Phase 5 | Tests only against temp-directory fixtures, with a guard that fails the session if a real config path is opened; protect → restore round trip is byte-identical; no write without per-server confirmation | not started |
| G. Optional user-intent hooks | G1–G5 | Phase 4 | Intent storage isolation and TTL tests; session-matching tests; test that missing intent is never treated as authorization; content never logged | not started |
| H. Local observability and evaluation | H1–H4 | Phase 1 (telemetry), Phase 6 (evaluation) | Events written without raw content; reproducible comparison of the four defense modes, with one command regenerating every table from saved results | in progress: redacted JSONL telemetry implemented, with no-leak tests (Phase 1); events from proxied traffic and modes `none`/`deterministic` with content marking (Phase 2); evaluation is Phase 6 |

Phase 0 implements no capability. Its own verification checklist is in
[`plans/phase-0.md`](plans/phase-0.md) section I. Phase 1 status and evidence are in
[`plans/phase-1.md`](plans/phase-1.md) and the [Phase 1 worklogs](worklogs/phase-1/). Phase 2
status and evidence are in [`plans/phase-2.md`](plans/phase-2.md) and the
[Phase 2 worklogs](worklogs/phase-2/).
