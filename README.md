# mcp-security-proxy

A local-first Python security proxy, under development, that sits between MCP-enabled coding
agents (Claude Code, Codex CLI, Gemini CLI) and the upstream MCP servers they use. It is meant
to defend against indirect prompt injection carried in tool results and tool descriptions, by
combining deterministic authorization with optional local guard-model inference that is only
run when a lightweight router decides it is needed. It is a university course project; the full
requirements are in the [project brief](docs/project-brief.md).

> [!WARNING]
> **Research prototype. Phase 4 is merged and closed (gate G4, 2026-11-29). Phase 5 (client
> onboarding) is implemented and awaits gate G5; it is not approved.** `mcp-security-proxy run` proxies **tools** over stdio: it applies deterministic
> policy and tool pinning to listings and calls, blocks prohibited calls before they reach the
> server, wraps untrusted result text in content markers, and records redacted events. The
> optional local guard modes (`always`, `adaptive`) are implemented and tested without models,
> with Horizon Small and Wolf Small now `validated` for the
> [pinned Windows environment](docs/guard.md#5-supported-environment). PG2 22M remains a
> `candidate` and is refused by guard modes. A small real-model pilot made Wolf Small the
> provisional default ([results](docs/guard.md#14-pilot-results)). Phase 4 implements opt-in
> approval and intent features, both off without their policy sections. Phase 5 adds the
> `discover`, `protect`, `restore` and `status` commands; nothing is written to a client
> configuration until you answer yes in a terminal ([guide](docs/onboarding.md)). Resources and
> prompts are not proxied, and an upstream's `instructions` are not
> forwarded. In the default `deterministic` mode, tool names, descriptions and input schemas
> reach the agent unmarked and uninspected; pinning only detects later changes. Content marking
> is a mitigation a model may ignore. The proxy only sees MCP traffic routed through it and
> offers no formal security guarantees.

## Status

| Capability | Status | Planned phase |
|---|---|---|
| A. MCP interception (stdio proxy) | implemented for tools over stdio, both protocol eras | Phase 2 |
| B. Deterministic authorization and impact classification | implemented and enforced through the stdio proxy | Phase 1 (engine), Phase 2 (wired into transport) |
| C. Local prompt-injection guard | implemented (opt-in modes `always`, `adaptive`; `guard download`, `guard doctor`, `guard validate`); Horizon/Wolf validated for the pinned Windows environment, PG2 candidate and pilot observation-only; provisional default Wolf Small, which flagged 27/40 attacks and 1/40 benign examples in the small held-out pilot ([results](docs/guard.md#14-pilot-results)) | Phase 3 |
| D. Adaptive defense routing | implemented: deterministic router table ([ADR-0008](docs/decisions/0008-adaptive-router.md)) used by `adaptive` mode; fixture comparison observed zero adaptive savings | Phase 3 |
| E. Approval and escalation (ALLOW / BLOCK / ESCALATE) | implemented in opt-in `[approval]`: client forms, terminal approval and CLI mode control; Phase 4 proof/review/gate remain open | Phase 1 (decision model), Phase 4 (approvals) |
| F. MCP configuration discovery and consented onboarding | implemented (`discover`, `protect`, `restore`, `status`; [guide](docs/onboarding.md)); awaiting gate G5, not approved; Gemini CLI covered by fixtures only, not run | Phase 5 |
| G. Optional user-intent hooks | implemented for opt-in Claude Code prompt capture and session-linked destination checks; Codex compatibility is unverified; provenance is planned | Phase 4 |
| H. Local observability and evaluation | redacted events and four modes; pilot/benchmark harness implemented; fixture comparison with `StubGuard` observed equal blocking and zero adaptive savings; bounded real-model pilot and benchmark done ([evidence](docs/research/phase-3/pilot/README.md)); broader evaluation pending | Phase 1–3 (telemetry, modes), Phase 6 (evaluation) |

Details: [traceability matrix](docs/traceability.md) and [phase roadmap](docs/plans/phase-roadmap.md).

## Developer quickstart

Requires [uv](https://docs.astral.sh/uv/) and Git. Full, Windows-first instructions are in
[docs/development/setup.md](docs/development/setup.md).

```sh
uv sync --locked                 # create .venv and install locked dependencies
uv run mcp-security-proxy --help # run, policy validate, guard, discover, protect, restore, status, approve, mode
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv build
```

Python: requires 3.11 or newer; development uses 3.12 (`.python-version`).

## Running the proxy

```sh
uv run mcp-security-proxy policy validate examples/policy.example.toml
uv run mcp-security-proxy run --server-id fs --policy examples/policy.example.toml -- <upstream command> [args...]
```

The commands are the same in PowerShell. The MCP client launches the `run` command instead of
the upstream server; everything after `--` is the original server command. `run` refuses to
start without a valid policy (exit 2), except with `--mode none` (the unprotected evaluation
baseline). Tools the policy blocks are hidden, blocked calls return an error result without
reaching the server, and events go to a JSONL file in the user state directory (`--events`
overrides; `--pins` and `--inspections` override the pin and tool-inspection stores). Details:
[ADR-0006](docs/decisions/0006-mcp-transport-surface.md) and
[ADR-0007](docs/decisions/0007-content-marking.md). Never point it at your real client
configuration while it is a prototype; use a project-scoped test setup.

Approval and intent are disabled unless their respective `[approval]` and `[intent]` policy
sections are present. See the [approval operator guide](docs/approval.md) and
[intent hook guide](docs/intent.md); the example policy does not enable either feature.

## Protect your clients

`discover` lists the MCP servers that Claude Code, Claude Desktop, Codex CLI and Gemini CLI
start, `protect` puts the local (stdio) ones behind the proxy, `status` shows what is protected
and what drifted, and `restore` undoes it. Run `restore` before you uninstall the proxy.

```sh
uv run mcp-security-proxy discover                 # read-only, values masked
uv run mcp-security-proxy protect --dry-run        # show the plan, write nothing
uv run mcp-security-proxy protect                  # asks about each server, backs up, writes
uv run mcp-security-proxy status
uv run mcp-security-proxy restore
```

The commands are the same in PowerShell. Nothing is written without a yes typed in an
interactive terminal for each server, and there is no `--yes` flag. Under the starter policy,
every tool asks for terminal approval ([approval guide](docs/approval.md)). Plugin, extension
and remote servers are not covered. The package is not on PyPI; install it from a checkout.
Read the [onboarding guide](docs/onboarding.md) first: it lists the files each client reads,
what is verified and what is not, and the known limits.

## Guard modes (opt-in)

`--mode` selects `none`, `deterministic` (the default: policy, pinning, content marking),
`always` or `adaptive`. The last two add a local prompt-injection classifier that runs on your
CPU and never calls an external service: `always` inspects every result and tool description,
`adaptive` lets a deterministic router skip results only where the operator explicitly exempted
a source. A guard can only make a decision stricter. A high score quarantines the result; a
middle score releases it marked and, by default, blocks later `write`, `send` and `high_impact`
calls for the rest of the session; flagged tools are hidden. Failures and timeouts withhold content rather
than fall back to `deterministic`.

```sh
uv sync --extra guard                                         # PyTorch + transformers, about 660 MB
uv run mcp-security-proxy guard download wolf-small           # shows license terms; add --accept-license to download
uv run mcp-security-proxy guard doctor                        # read-only readiness check
```

**Current status:** Horizon Small and Wolf Small are `validated` under v1 for Windows
(`win32`), x86_64, Python 3.12.6 and the five exact dependency pins in the
[guard guide](docs/guard.md#5-supported-environment), using CPU FP32. The v1 checks do not
enforce the CPU model, thread counts, `+cpu` build or full distribution identity; the broader
runtime matrix, including macOS, is unvalidated. PG2 22M failed v1 validation and remains a
`candidate`: ordinary `open_guard` refuses it; the pilot has a separate observation-only path.
A small pilot made **Wolf Small (`wolf-small`) the provisional ungated default**: on 40 held-out
attacks and 40 held-out benign examples it flagged 27 and 1. The default and the thresholds stay
provisional until Phase 6; results and limits are in the
[guard guide, section 14](docs/guard.md#14-pilot-results). Setup, policy settings, exemptions,
the session-taint reset and residual risks are in the [guard guide](docs/guard.md).

## Project layout

```
src/mcp_security_proxy/   package: decision core, policy, telemetry, transport, marking, guard, router, clients, CLI
tests/                    unit/ and integration/ tests, fixtures/ (fixture MCP servers, policies)
docs/project-brief.md     canonical requirements
docs/architecture/        architecture overview (components, dependencies and invariants)
docs/decisions/           architecture decision records (ADRs)
docs/development/         setup and testing guides
docs/plans/               phase roadmap and phase plans
AGENTS.md, CLAUDE.md      instructions for coding agents
.github/                  CI workflow, PR and issue templates
```

## Documentation

- [Project brief](docs/project-brief.md): the canonical specification.
- [Architecture overview](docs/architecture/overview.md)
- [Local guard guide](docs/guard.md): guard modes, models, `[guard]` settings, residual risk
- [Onboarding guide](docs/onboarding.md): `discover`, `protect`, `restore`, `status`
- [Approval operator guide](docs/approval.md) and [intent hook guide](docs/intent.md)
- [Development setup](docs/development/setup.md) and [testing](docs/development/testing.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

MIT. See [LICENSE](LICENSE).
