# Architecture overview

> **Status:** Phase 1 implemented the transport-independent decision core (`core/`, `policy/`,
> `telemetry/`, `pipeline.py`). Phase 2 added the MCP stdio transport (`transport/`), content
> marking (`marking.py`) and the `run` and `policy validate` commands. Phase 3 is implemented
> and merged as PR #49; its local guard (`guard/`), adaptive router (`router/`), guard pipeline
> path and `guard` commands are present. Horizon Small and Wolf Small are `validated` under v1 for the pinned Windows
> environment; PG2 22M remains a `candidate`, refused by ordinary loading (section 9).
> A bounded real-model pilot made Wolf Small the provisional default
> ([results](../guard.md#14-pilot-results)). Phase 4 approval, intent and provenance are present
> and opt-in; corrected hosted CI, revised owner smoke and the final Astra review are complete.
> Phase 4 is merged to `main` and closed (gate G4, 2026-11-29; [status](../traceability.md)).
> Phase 5 (client configuration discovery and consented onboarding) is implemented and awaits
> gate G5; it is not approved yet. See the [onboarding guide](../onboarding.md).
> Requirements come from [`../project-brief.md`](../project-brief.md); this document
> describes how the code is meant to be organized to meet them.

## 1. What exists (Phases 0–5 implementation; phase gates tracked separately)

| Path | Purpose |
|---|---|
| `src/mcp_security_proxy/__init__.py` | Package version (`__version__`) |
| `src/mcp_security_proxy/__main__.py` | `python -m mcp_security_proxy` entry point |
| `src/mcp_security_proxy/cli.py` | argparse CLI: `--version`, `--help`, `run` and `policy validate` (Phase 2); Phase 5 dispatches `discover`, `protect`, `restore` and `status` to `clients/ui.py` and passes it the policy and telemetry callbacks (`_client_hooks`) |
| `src/mcp_security_proxy/py.typed` | Marks the package as typed |
| `src/mcp_security_proxy/core/` | Phase 1: shared models and protocols ([ADR-0004](../decisions/0004-decision-model.md)) |
| `src/mcp_security_proxy/policy/` | Phase 1: TOML policy engine and constraints ([ADR-0005](../decisions/0005-policy-file-format.md)); `JsonPinStore` tool-identity pinning |
| `src/mcp_security_proxy/telemetry/` | Phase 1: JSONL, memory and null event sinks; sanitized default event paths |
| `src/mcp_security_proxy/pipeline.py` | Phase 1: `DefensePipeline` (fail-closed composition) and `merge_decisions` |
| `src/mcp_security_proxy/core/identifiers.py` | Phase 2: server-ID and tool-name validation at the transport boundary |
| `src/mcp_security_proxy/transport/` | Phase 2: MCP stdio proxy on the `mcp` 2.x low-level `Server` and `ClientSession`, both protocol eras ([ADR-0006](../decisions/0006-mcp-transport-surface.md)); the only importer of the SDK |
| `src/mcp_security_proxy/marking.py` | Phase 2: content marking of untrusted result text ([ADR-0007](../decisions/0007-content-marking.md)) |
| `examples/policy.example.toml` | Phase 1: annotated example policy |
| `tests/fixtures/servers/`, `tests/fixtures/policies/` | Phase 2: fixture MCP servers (benign, poisoned description, injected result, structured output, rug pull, crashy) and policies |
| `src/mcp_security_proxy/guard/` | Phase 3: local prompt-injection guard ([ADR-0009](../decisions/0009-local-guard.md)): profiles and catalog, registry of deployment combinations, model files and download, `guard doctor` and `guard validate`, `LocalGuard` runtime (one worker thread, bounded queue), `StubGuard` for tests. `torch` and `transformers` are imported lazily, only when a model loads |
| `src/mcp_security_proxy/router/` | Phase 3: `AdaptiveRouter`, the pure decision table and deterministic indicator detectors ([ADR-0008](../decisions/0008-adaptive-router.md)) |
| `src/mcp_security_proxy/escalation/` | Phase 4: opt-in form and terminal approvers, authenticated local control endpoint, `approve` and `mode` commands ([ADR-0011](../decisions/0011-approval.md), [ADR-0012](../decisions/0012-terminal-approval.md)); tested Claude deployment requires the interim terminal-only settings below; owner merge/G4 remain open |
| `src/mcp_security_proxy/intent/` | Phase 4: opt-in Claude Code prompt hook and local digest store/source; destination mismatches only raise protection ([ADR-0013](../decisions/0013-intent.md)); Codex compatibility is unverified |
| `src/mcp_security_proxy/intent/provenance.py` | Opt-in per-proxy destination observation and first-local-observation evidence ([ADR-0014](../decisions/0014-destination-provenance.md)); cross-proxy and native-tool activity is outside coverage |
| `src/mcp_security_proxy/policy/inspections.py` | Phase 3: `JsonInspectionStore`, persistent tool-metadata inspection records, separate from pins |
| `src/mcp_security_proxy/pipeline.py`, `marking.py`, `transport/` | Phase 3 additions: guard path in `check_tools`/`check_call`/`check_result` (thresholds, session taint, result cache, inspection states); bounded candidate selection and notices; fixed guard responses |
| `src/mcp_security_proxy/cli.py` | Phase 3 additions: `run --mode always|adaptive`, `run --inspections`, `guard download`, `guard doctor`, `guard validate` |
| `src/mcp_security_proxy/clients/` | Phase 5: onboarding ([ADR-0016](../decisions/0016-onboarding.md), [guide](../onboarding.md)). Per-client adapters (`claude_code.py`, `claude_desktop.py`, `codex.py`, `gemini.py`) over `locations.py` (paths from an injected environment mapping, never `os.environ` or `Path.home()`), pure wrap and unwrap rules (`edit.py`), atomic writes and the run lock (`fileio.py`, `privatefs.py`), backups and the restore planner (`backup.py`), protected state (`state.py`), masking and escaping (`display.py`, `diff.py`), and the flows and terminal wiring (`flow.py`, `ui.py`, `status.py`). Imports only `core`; no process, socket or HTTP use |
| `src/mcp_security_proxy/policy/starter.py` | Phase 5: renders the starter policy `protect` offers when none exists (no allow rules, `[approval] mode = "terminal-only"`) |
| `src/mcp_security_proxy/telemetry/reader.py` | Phase 5: bounded, read-only reader of the event files behind `status` (IDs and reason codes only) |
| `scripts/guard_pilot.py`, `scripts/guard_benchmark.py`, `scripts/phase3_pilot/`, `tests/fixtures/guard_pilot/` | Phase 3 (P3-04): pilot corpus, runner and latency/memory benchmark, outside the package and not proxy subcommands |

The dependency rules in section 5 are enforced by `tests/unit/test_architecture.py`.

## 2. Component diagram (approval remains opt-in)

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

Flow (approval is available only with the explicit `[approval]` policy section; otherwise `ESCALATE` is `BLOCK`):

1. The client lists tools. Descriptors from the upstream server pass through tool-identity
   pinning and policy before the client sees them; in a guard mode each also needs a passing
   metadata inspection.
2. The client calls a tool. Policy decides `ALLOW`, `BLOCK` or `ESCALATE` **before** the
   call reaches the upstream server. `BLOCK` becomes an MCP error result; `ESCALATE` goes
   to an approver.
3. An allowed call is forwarded through the upstream `ClientSession`. Approval is single-use,
   scoped to the exact call basis, and rechecked before dispatch.
4. The result goes through the pipeline. In `always` the guard classifies it; in `adaptive` the
   router decides first whether the guard runs. In `none` and `deterministic` there is no
   inspection.
5. Every decision is emitted as a redacted telemetry event. Evaluation reads the same events.

### Interim Claude compatibility (owner-approved 2026-11-23)

[ADR-0015](../decisions/0015-form-display-compatibility.md) restricts the observed Claude Code
2.1.330 deployment to existing explicit terminal-only settings: `mode = "terminal-only"`,
`in_chat = false`, `terminal = true`, `runtime_downgrade = "deny"`. Its complete form display
failed: Ctrl+O exposed tool arguments, not hidden server-owned disclosure. This is an operator
support/configuration restriction, not automatic client detection or a source/interface change.
Per-request form capabilities and optional self-reported `clientInfo` do not prove complete
rendering. The downstream modern 2026-07-28 approval path and independently negotiated upstream
2025-11-25 fixture path are separate observations; the wire client identity/version is unknown.

Complete bounded escaped terminal subject and provenance-evidence display, fresh single-use
consent, one merged question/shared budget, policy authority, raise-only layers and fail-closed
behavior remain required. An unavailable/incomplete/expired terminal path denies, with no
clipped-form alternative. The [completed revised owner smoke](../research/phase-4/P4-00s-closeout.md#revised-required-owner-smoke-complete-2026-11-23)
records screenshot-correlated complete terminal subject/provenance display and native named/unnamed
hook outcomes. It distinguishes those owner observations from scripted native TTY behavior and
CI denial/single-use checks; one terminal-approved execution alone is insufficient disclosure proof.
The [corrected hosted matrix](../worklogs/phase-4/P4-final-matrix.md#2026-11-22-corrected-candidate-hosted-revalidation)
covers native Linux/Windows runtime behavior, not physical keyboard use or a second-login Linux probe.
Other deployments require actual complete-rendering verification before form support is claimed.
No later binary is presumed fixed. The extra terminal/retry is an interim cost; the intended
UX emphasizes ease, convenience and security together for programmers new to proxies using
desktop agents/LLMs. Future UI work needs separate approval. No native integration, new
dependency or configuration framework is introduced; local-first operation, operator control
and ADR-0012's same-user residual risk remain. The final independent Astra review completed with
APPROVE MERGING and two nonblocking documentation findings. Phase 4 is merged to `main`
(through #94) and closed at gate G4 on 2026-11-29.

## 3. The five interfaces (defined in Phase 1)

All five are defined in `core/protocols.py`. [ADR-0004](../decisions/0004-decision-model.md) is
authoritative; the table summarizes it. Phase 3 amended `Guard` and `Router` (P3-00b,
ADR-0008, ADR-0009) and added `InspectionStore` and `ResultMarker`. Phase 4 implements the
approval protocol in `escalation/`; access remains disabled without `[approval]`. Pipeline
methods are `async`, because guard inference and approval waits are.

| # | Connects | Signature (`core/protocols.py`) |
|---|---|---|
| 1 | Outgoing call → policy | `Policy.evaluate_call(ToolCall, ToolDescriptor \| None, TrustStatus \| None, DecisionContext) -> Decision`, plus `Policy.evaluate_tool(ToolDescriptor, TrustStatus, DecisionContext)` for listings; identity comes from `IdentityStore.check(ToolDescriptor) -> TrustStatus` |
| 2 | Returned content → routing | `Router.route(RouteRequest) -> RouteDecision`; the request carries the category, the unmarked texts, impact, policy verdict, tool trust, the exemption flag and whether intent is present (never the intent) |
| 3 | Routing → guard | `async Guard.classify(Sequence[str], ContentCategory) -> GuardResult` (score, max window score, windows, `complete`, profile, model, revision, latency; never text), plus `wait_ready()`, `config_id` and `max_candidate_chars` |
| 4 | Decision → response or approval | `async request(ApprovalSubject, DecisionContext, ApprovalChannel \| None) -> ApprovalResult` (ADR-0011 §2), implemented for opt-in Phase 4 and consulted only for `ESCALATE`; the transport maps the final decision to the MCP response |
| 5 | Events → instrumentation | `EventSink.emit(SecurityEvent)`; evaluation consumes the same events |

The pipeline (`DefensePipeline.check_tools`, `check_call`, `check_result`) composes these, and
`merge_decisions` is the only way a later layer may change a decision.

## 4. Package responsibilities and dependencies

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
| `guard/` | `Guard` implementations: `LocalGuard` over versioned profiles and a registry, `StubGuard` for tests | Phase 3 (exists) |
| `router/` | Adaptive routing decision table | Phase 3 (exists) |
| `escalation/` | Approvers | Phase 4 |
| `intent/` | Optional local user-intent capture | Phase 4 |
| `clients/` | Config discovery, backup/restore, consented rewriting, `status` | Phase 5 (exists) |

Outside the package:

| Path | Responsibility | Created in |
|---|---|---|
| `tests/unit/`, `tests/integration/`, `tests/fixtures/` | Tests and fixture conventions | Phase 0 (exists); MCP fixture servers in Phase 2 |
| `eval/` | Evaluation harness and benchmark adapters; separate dependency group | Phase 6 |

## 5. Dependency rules

Checked by `tests/unit/test_architecture.py` (Phase 1), which parses every module's static imports and rejects recognized direct calls to `__import__` and `import_module` outside the entry points. Dynamic imports are prohibited there. The detector recognizes literal callable or attribute names; it does not resolve renamed imported or assigned callables, so those require source review. No such dynamic-import aliases occur in the reviewed Phase 1 source.

- `core` imports nothing internal.
- `policy`, `guard`, `router`, `escalation`, `intent` and `telemetry` import only `core`.
- `pipeline` composes them.
- `marking` imports only `core`; it holds the pure, SDK-free result conversion, so evaluation
  can reuse it.
- `transport` imports `core`, `pipeline` and `marking`, and is the **only** importer of `mcp`.
- `clients` imports only `core` (and its own modules). It does not import `policy`,
  `telemetry` or `transport`: `cli` passes it the policy and telemetry behaviour it needs as
  callbacks (`clients.ui.CliHooks`, `clients.status.StatusHooks`), for example the policy
  check and the event reader. `tests/unit/test_architecture.py` also forbids `subprocess`,
  `socket`, `http`, `urllib.request` and process-starting `os` calls in `clients`, so it never
  runs a client.
- `cli` wires everything together.
- `eval/` lives outside the package and uses **only the public API**, so evaluation reuses
  the production decision logic with no coupling in the other direction.

Nothing imports `transport`, `clients` or `eval` except `cli` (for the first two).

## 6. Invariants

These hold for every implementation and every defense mode; the unit and integration suites
exercise them.

1. **Deterministic policy is authoritative over guard scores.** A guard can raise risk
   (for example, turn an `ALLOW` into an `ESCALATE` or `BLOCK`) but can never turn a policy
   `BLOCK` into `ALLOW`, and can never lower a tool's impact class. A guard that always says
   "benign" must leave every policy `BLOCK` in place.
2. **`ESCALATE` fails closed.** If no approver is available, the client cannot support a
   reliable approval interaction, or the approval times out, is cancelled or cannot be
   parsed, the outcome is `BLOCK`. Missing intent context is never treated as authorization.

Related, from [ADR-0003](../decisions/0003-mcp-foundation.md): the transport forwards only an
explicit allowlist of MCP methods and refuses anything else (fail closed).

## 7. Defense modes

Evaluation (capability H) compares four modes, selected with `run --mode`:
`none` and `deterministic` (policy, pinning and content marking) exist since Phase 2
(`core.DefenseMode`); `always` (guard on every inspectable result and every tool descriptor) and
`adaptive` (the router decides when the guard runs on results) exist since Phase 3 and are
opt-in. `deterministic` stays the default. `core.uses_guard` classifies every mode; a guard mode
without its guard (or, in `adaptive`, its router) blocks every check.

## 8. Related decisions

- [ADR-0001](../decisions/0001-record-architecture-decisions.md): record decisions as ADRs.
- [ADR-0002](../decisions/0002-python-tooling-stack.md): Python tooling stack.
- [ADR-0003](../decisions/0003-mcp-foundation.md): MCP foundation.
- [ADR-0008](../decisions/0008-adaptive-router.md): adaptive router decision table (Accepted, 2026-11-16).
- [ADR-0009](../decisions/0009-local-guard.md): local guard and flagged-content handling (Accepted, 2026-11-16).
- [ADR-0016](../decisions/0016-onboarding.md): client configuration discovery and consented onboarding (Accepted, 2026-11-29).

## 9. Phase 3 guard path

Operator view: [`../guard.md`](../guard.md). Component view, as implemented on
`phase-3/integration`:

- **Guard (`guard/`).** A model is used only through a versioned profile and a registry entry.
  `open_guard` runs static checks (validated entry only, platform, Python and dependency
  versions, known-bad combinations, files and manifest) before the upstream starts; `start()`
  verifies file hashes and loads the model on one background thread. Inference runs one request
  at a time behind a queue of `max_pending`; a full queue fails at once (`guard.busy`). Horizon
  Small and Wolf Small are `validated` for `win32`, `x86_64`, Python 3.12.6 and five exact
  dependency pins, with CPU FP32; see the [supported environment](../guard.md#5-supported-environment).
  V1 does not enforce CPU model, threads, the `+cpu` build or the full distribution identity;
  the broader matrix, including macOS, is unvalidated. Wolf Small is the provisional ungated
  default (`wolf-small`), chosen after the pilot ([results](../guard.md#14-pilot-results)).
  PG2 failed v1 and stays a `candidate`, refused by `open_guard`.
- **Pilot observation path (`scripts/phase3_pilot/observation.py`).** Separate from the package
  and product CLI: loads candidates through the validation-only registry path, verifies their
  registered hashes and labels output `candidate, observation only`. This implements the
  approved PG2 comparison path
  ([pilot results](../guard.md#147-pg2-22m-observation-only)); no production bypass or
  validated PG2 profile is provided. Validation v2 and ADR-0010 remain parked.
- **Router (`router/`).** Pure function over a `RouteRequest`, used only by `adaptive` and only
  for results; the only skip is an operator source exemption (ADR-0008).
- **Listing (`check_tools`).** Pinning and policy as in Phase 2, then a valid inspection record
  for the exact descriptor fingerprint and the guard's `config_id`, or a new inspection bounded
  by `listing_deadline_s`. Descriptors that are flagged, awaiting, failed or over budget are
  hidden and blocked by name; completed deferred inspections trigger at least one
  `tools/list_changed` notification; completions that coincide are combined.
- **Call (`check_call`).** Policy, the tool's inspection state, escalation, then, as the last
  step before dispatch, **session taint**: a tainted session raises `ALLOW` calls with impact
  in `taint_impacts` to `ESCALATE`, which is `BLOCK` without an approver.
- **Result (`check_result`).** The transport selects a bounded, unmarked candidate, marks and
  rebuilds the reply, then makes one `check_result`: request deadline, oversize policy, no
  text (`not_inspected`), result cache (`cache_hit`), router (`adaptive`), guard, then the
  threshold bands: passed, mid confidence (release plus taint) or quarantine. Anything but
  `ALLOW` sends a constant fixed response. Exactly one event per result.
- **State.** Per session (in memory): the result cache (LRU of `cache_entries`, keyed by the
  candidate digest, category and `config_id`), the taint flag and tool inspection states.
  Persistent: `pins.json` (identity) and `inspections.json` (completed inspections), kept apart
  because a pin proves continuity while an inspection is a detector output tied to `config_id`.
- **Telemetry.** Events add `inspection`, `coverage`, `route`, `guard_profile`, `guard_score`,
  `guard_latency_ms`, `readiness_wait_ms`, `guard_invocations`, `delivered_content`,
  `session_tainted` and `tool_inspection`; never text.
