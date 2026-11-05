# mcp-security-proxy

A local-first Python security proxy, under development, that sits between MCP-enabled coding
agents (Claude Code, Codex CLI, Gemini CLI) and the upstream MCP servers they use. It is meant
to defend against indirect prompt injection carried in tool results and tool descriptions, by
combining deterministic authorization with optional local guard-model inference that is only
run when a lightweight router decides it is needed. It is a university course project; the full
requirements are in the [project brief](docs/project-brief.md).

> [!WARNING]
> **Research prototype. Nothing here protects anything yet.**
> Phase 1 added the decision core as a Python library: deterministic policy, tool pinning, the
> fail-closed pipeline and redacted telemetry. Nothing calls it yet. There is no MCP transport
> (Phase 2), so the proxy still does not forward, inspect, authorize or block any MCP traffic,
> and the CLI subcommands are stubs that print "not implemented yet" and exit with code 3. Do not put this in front of a real
> MCP server expecting protection. Even once built, it will offer no formal security guarantees.

## Status

| Capability | Status | Planned phase |
|---|---|---|
| A. MCP interception (stdio proxy) | not implemented | Phase 2 |
| B. Deterministic authorization and impact classification | library implemented; not yet reachable through MCP | Phase 1 (engine), Phase 2 (wired into transport) |
| C. Local prompt-injection guard | not implemented | Phase 3 |
| D. Adaptive defense routing | not implemented | Phase 3 |
| E. Approval and escalation (ALLOW / BLOCK / ESCALATE) | decision model implemented (escalation fails closed); no approvers yet | Phase 1 (decision model), Phase 4 (approvals) |
| F. MCP configuration discovery and consented onboarding | not implemented | Phase 5 |
| G. Optional user-intent hooks | not implemented | Phase 4 |
| H. Local observability and evaluation | telemetry library implemented; no evaluation yet | Phase 1 (telemetry), Phase 6 (evaluation) |

Details: [traceability matrix](docs/traceability.md) and [phase roadmap](docs/plans/phase-roadmap.md).

## Developer quickstart

Requires [uv](https://docs.astral.sh/uv/) and Git. Full, Windows-first instructions are in
[docs/development/setup.md](docs/development/setup.md).

```sh
uv sync --locked                 # create .venv and install locked dependencies
uv run mcp-security-proxy --help # planned subcommands: run, discover, protect, restore (stubs)
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv build
```

Python: requires 3.11 or newer; development uses 3.12 (`.python-version`).

## Project layout

```
src/mcp_security_proxy/   package: Phase 1 decision core (library) and a stub CLI
tests/                    unit/ and integration/ tests, fixtures/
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
