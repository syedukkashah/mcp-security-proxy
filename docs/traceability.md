# Traceability: capability, status, proof

Requirements are in [`project-brief.md`](project-brief.md) section 3. This page gives a short
status and links to the proof. Update it when a capability changes. The long version from before
2026-12-24 is in Git: `git show c779681:docs/traceability.md`.

Status values: `not started`, `in progress`, `implemented`, `verified`.

| Capability | Phase | Status | Proof | Known limits |
|---|---|---|---|---|
| A. MCP interception (A1-A6) | 2 | implemented | [unit](../tests/unit/transport/), [integration](../tests/integration/transport/), [manual Claude Code run](archive/worklogs/phase-2/P2-08.md) | Tools over stdio only; no resources, prompts or HTTP |
| B. Deterministic authorization (B1-B3) | 1 | implemented | [policy tests](../tests/unit/policy/), [invariants](../tests/unit/test_invariants.py), [pipeline](../tests/integration/test_policy_pipeline.py) | Only as good as the policy the user writes |
| C. Local guard (C1-C6) | 3 | implemented | [guard tests](../tests/unit/guard/), [stdio tests](../tests/integration/transport/test_proxy_guard_modes.py), [pilot](guard.md#14-pilot-results) | Validated on one Windows setup; Wolf Small flagged 27/40 attacks and 1/40 normal items |
| D. Adaptive routing (D1-D3) | 3 | implemented | [router table tests](../tests/unit/router/test_router_table.py), [taint tests](../tests/unit/test_pipeline_guard_taint.py) | "Fewer guard calls than always-on" is not shown: the fixture comparison saved [zero calls](archive/worklogs/phase-3/P3-04.md#measured-fixture-comparison-no-detector-quality-evidence) |
| E. Approval (E1-E3) | 1, 4 | implemented, opt-in; gate G4 passed 2026-11-29 | [CI matrix](archive/worklogs/phase-4/P4-final-matrix.md#2026-11-22-corrected-candidate-hosted-revalidation), [owner check](archive/research/phase-4/P4-00s-closeout.md#revised-required-owner-smoke-complete-2026-11-23), [second-user test on Windows](archive/research/phase-4/P4-01c-ipc-proof.md#owner-executed-second-principal-result-2026-11-21) | In-chat form hid details on Claude Code 2.1.330 ([ADR-0015](decisions/0015-form-display-compatibility.md)); use terminal-only there |
| F. Client discovery and setup (F1-F7) | 5 | implemented; gate G5 passed 2026-11-30 | [unit](../tests/unit/clients/), [integration](../tests/integration/onboarding/), [real-config guard](../tests/integration/test_client_config_guard.py), [exit criteria](archive/plans/phase-5.md#7-exit-criteria) | Gemini CLI never run; macOS not covered |
| G. User-intent hooks (G1-G5) | 4 | implemented, opt-in | [intent tests](../tests/unit/intent/), [owner check](archive/research/phase-4/P4-00s-closeout.md#revised-required-owner-smoke-complete-2026-11-23), [ADR-0014](decisions/0014-destination-provenance.md) | Claude Code only; Codex unverified |
| H. Observability and evaluation (H1-H4) | 1, 6 | in progress | [telemetry tests](../tests/unit/telemetry/), [evaluation tests](../tests/eval/), [NEP-09 results](eval/nep09-study-results-2026-12-24.md) | No published overhead numbers; normal-task score unreliable for three models; gate G6 not passed |
