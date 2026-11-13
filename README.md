# mcp-security-proxy

A local-first Python security proxy, under development, that sits between MCP-enabled coding
agents (Claude Code, Codex CLI, Gemini CLI) and the upstream MCP servers they use. It is meant
to defend against indirect prompt injection carried in tool results and tool descriptions, by
combining deterministic authorization with optional local guard-model inference that is only
run when a lightweight router decides it is needed. It is a university course project; the full
requirements are in the [project brief](docs/project-brief.md).

> [!WARNING]
> **Research prototype, Phase 2 in progress (not yet reviewed or merged to `main`).**
> `mcp-security-proxy run` proxies **tools** over stdio: it applies deterministic policy and tool
> pinning to listings and calls, blocks prohibited calls before they reach the server, wraps
> untrusted result text in content markers, and records redacted events. There is no
> prompt-injection guard yet (Phase 3) and no approval prompt (Phase 4), so escalated calls are
> blocked. Resources and prompts are not proxied, and an upstream's `instructions` are not
> forwarded. Tool names, descriptions and input schemas reach the agent unmarked and
> uninspected; pinning only detects later changes. Content marking is a mitigation a model may
> ignore. The proxy only sees MCP traffic routed through it and offers no formal security
> guarantees.

## Status

| Capability | Status | Planned phase |
|---|---|---|
| A. MCP interception (stdio proxy) | implemented for tools over stdio, both protocol eras; under review | Phase 2 |
| B. Deterministic authorization and impact classification | implemented and enforced through the stdio proxy | Phase 1 (engine), Phase 2 (wired into transport) |
| C. Local prompt-injection guard | not implemented | Phase 3 |
| D. Adaptive defense routing | not implemented | Phase 3 |
| E. Approval and escalation (ALLOW / BLOCK / ESCALATE) | decision model implemented (escalation fails closed); no approvers yet | Phase 1 (decision model), Phase 4 (approvals) |
| F. MCP configuration discovery and consented onboarding | not implemented | Phase 5 |
| G. Optional user-intent hooks | not implemented | Phase 4 |
| H. Local observability and evaluation | redacted events from proxied traffic; modes `none` and `deterministic` (with content marking); no evaluation yet | Phase 1–2 (telemetry, modes), Phase 6 (evaluation) |

Details: [traceability matrix](docs/traceability.md) and [phase roadmap](docs/plans/phase-roadmap.md).

## Developer quickstart

Requires [uv](https://docs.astral.sh/uv/) and Git. Full, Windows-first instructions are in
[docs/development/setup.md](docs/development/setup.md).

```sh
uv sync --locked                 # create .venv and install locked dependencies
uv run mcp-security-proxy --help # run, policy validate; discover/protect/restore are stubs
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

The MCP client launches the `run` command instead of the upstream server; everything after `--`
is the original server command. `run` refuses to start without a valid policy (exit 2), except
with `--mode none` (the unprotected evaluation baseline). Tools the policy blocks are hidden,
blocked calls return an error result without reaching the server, and events go to a JSONL file
in the user state directory (`--events` overrides). Details:
[ADR-0006](docs/decisions/0006-mcp-transport-surface.md) and
[ADR-0007](docs/decisions/0007-content-marking.md). Never point it at your real client
configuration while it is a prototype; use a project-scoped test setup.

## Project layout

```
src/mcp_security_proxy/   package: decision core, policy, telemetry, transport, marking, CLI
tests/                    unit/ and integration/ tests, fixtures/ (fixture MCP servers, policies)
docs/project-brief.md     canonical requirements
docs/architecture/        architecture overview (planned components)
docs/decisions/           architecture decision records (ADRs)
docs/development/         setup and testing guides
docs/plans/               phase roadmap and phase plans
docs/prompts/             original project briefs (historical inputs)
AGENTS.md, CLAUDE.md      instructions for coding agents
.github/                  CI workflow, PR and issue templates
```

## Documentation

- [Project brief](docs/project-brief.md): the canonical specification.
- [Architecture overview](docs/architecture/overview.md)
- [Development setup](docs/development/setup.md) and [testing](docs/development/testing.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

MIT. See [LICENSE](LICENSE).
