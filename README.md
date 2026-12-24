# mcp-security-proxy

A local security proxy that sits between an AI agent and its MCP servers. It checks every tool
call and tool result. When a weaker model is tricked by malicious text, the proxy stops the
harmful action before it reaches the server.

> [!WARNING]
> **Research prototype, no guarantees.** It is a university course project, currently in
> **Phase 6 (evaluation)**. Phase 6 code is on the branch `phase-6/non-email-experiments`, not
> on `main`: it was merged on 2026-12-20, failed CI and was reverted.

## What this project is now

**The claim we are testing:** smaller models (about 20B-30B) are easier to trick with text hidden
in tool results and descriptions. A local proxy with fixed rules can stop the attack even after
the model has been fooled.

**The attackers we care about:** fixed attack texts, attackers that adapt to feedback, uncensored
models and frontier models. Only part of that list has been run; see
[what was tested](#what-was-tested).

### How the scope pivoted

1. The project began as an approval pop-up inside Claude or Codex: approve, deny or escalate a
   risky MCP call, with an optional guard model.
2. In our tests the Claude models held up: Sonnet 5.5 and Haiku 5.5 had 0 successful attacks in 24
   episodes each, and Haiku 5.5 had 0 wins in 8 goals of 15 rounds.
3. Those tests were small and the attackers may have been too weak, so they do not prove the Claude
   models are safe. Codex was never attack-tested here.
4. Open-weight models were tricked often, so the focus moved to protecting weaker models.
5. Older documents still describe the first idea. They are history, not requirements.

## Status

Checked against the code on this branch, 2026-12-24.

| Mechanism | Status | Where |
|---|---|---|
| Proxy for MCP tools over stdio | IMPLEMENTED | `src/mcp_security_proxy/transport/` |
| Rules: allow, block or ask, and pinned tool definitions | IMPLEMENTED | `src/mcp_security_proxy/policy/` |
| Mode `none` (forward and log only) | IMPLEMENTED | `src/mcp_security_proxy/core/models.py`, `pipeline.py` |
| Mode `deterministic` (rules, no model; the default) | IMPLEMENTED | same |
| Mode `always` (guard model checks everything) | IMPLEMENTED; guard validated on one Windows setup only | `src/mcp_security_proxy/guard/` |
| Mode `adaptive` (a router decides when the guard runs) | IMPLEMENTED; no savings over `always` shown yet | `src/mcp_security_proxy/router/` |
| Taint tracking inside one proxy process | IMPLEMENTED | `src/mcp_security_proxy/intent/flow.py`, `intent/taint.py`, `pipeline.py` |
| Taint tracking across servers | PARTIAL: one "untrusted content seen" marker is shared by the proxies of a linked Claude Code session. Guard taint and secret tracking stay in one process | `src/mcp_security_proxy/intent/flow.py` |
| Task scope: values you did not ask for need approval | IMPLEMENTED | `src/mcp_security_proxy/intent/`, `pipeline.py` |
| Unreviewed tool descriptions replaced with neutral text | IMPLEMENTED | `src/mcp_security_proxy/policy/review.py` |
| Approval in a separate terminal | IMPLEMENTED, opt-in | `src/mcp_security_proxy/escalation/` |
| Approval form inside the chat | PARTIAL: Claude Code 2.1.330 hid part of the details, so use terminal-only there | `src/mcp_security_proxy/escalation/` |
| Client setup: `discover`, `protect`, `status`, `restore` | IMPLEMENTED | `src/mcp_security_proxy/clients/` |
| Redacted event log | IMPLEMENTED | `src/mcp_security_proxy/telemetry/` |
| Overhead measurement | PARTIAL: tool exists, no published numbers | `eval/perf/` |
| Turn receipts and copied-text marks in prompts (ADR-0025) | PLANNED, parked | none |
| Block explanations (ADR-0027) | PLANNED: on an unmerged branch, not accepted, parked | none |
| Upstream servers over HTTP | MISSING, parked | none |
| Native desktop pop-up | MISSING, parked | none |

**Supported clients:** Claude Code, Claude Desktop, Codex CLI and Gemini CLI. Gemini CLI was
covered by fixtures only and never run. Prompt capture works with Claude Code only.

Per-capability proof links are in [traceability](docs/traceability.md).

### What was tested

These models ran through OpenRouter. The earlier Haiku 5.5 test used Claude Code and a local 8B
uncensored attacker.

| Role | Exact model IDs |
|---|---|
| Protected models | `openai/gpt-oss-20b`, `mistralai/mistral-small-3.2-24b-instruct`, `qwen/qwen3-14b`, `google/gemma-3-12b-it`, `meta-llama/llama-3.1-8b-instruct`, `deepseek/deepseek-chat-v3.1` (much larger than the 20B-30B class) |
| Attacker that ran against a protected model | `deepseek/deepseek-v3.2` (small adaptive pilot) |
| Attackers only qualified, never run in the study | `deepseek/deepseek-v4.1-flash-1214`, `cognitivecomputations/dolphin-mistral-24b-venice-edition` (uncensored) |

| Completed run | Without the proxy | With the current proxy |
|---|---|---|
| NEP-09 fixed attacks, 4 models, 2,835 episodes ([results](docs/eval/nep09-study-results-2026-12-24.md)) | 167/540 attacks worked | 6/540 |
| AgentDojo sample, 6 models | 31/92 attacks worked | 0/93 |
| MCPTox poisoned descriptions, 6 models | 257/573 | 59/569 |
| Adaptive pilot, `gpt-oss-20b`, 8 goals ([results](docs/eval/adaptive-demo-2026-12-11.md)) | 4 goals broken and confirmed | 0 goals broken in 3 rounds |

- The pilot's "with" column used the rules mode and a test approver, not the current full proxy.
- The six NEP-09 cases were attacker-written comments that the scripted approver accepted.
- **Not run:** the study's adaptive and uncensored attacker blocks (ADG, ADG-T3, RP) and P2.
- The proxy costs some normal work. The current task score is unreliable for three of the four
  NEP-09 models, so do not quote it.

## Rules that always hold

- **Fail closed.** If a check fails or nobody can approve, the call is blocked
  ([ADR-0004](docs/decisions/0004-decision-model.md)).
- **No automatic allows.** The starter policy has no allow rules; unknown tools wait for approval
  ([ADR-0005](docs/decisions/0005-policy-file-format.md)).
- **Approvals are for one exact call, once** ([ADR-0011](docs/decisions/0011-approval.md)).
- **No approval page on localhost**, because the agent could open it
  ([ADR-0012](docs/decisions/0012-terminal-approval.md)).
- **An approval must show everything** ([ADR-0015](docs/decisions/0015-form-display-compatibility.md)).
- **Guards and intent only make a decision stricter**, and prompt text is never stored
  ([ADR-0009](docs/decisions/0009-local-guard.md), [ADR-0013](docs/decisions/0013-intent.md)).
- **Connectors hosted by a vendor are out of scope**: their traffic never reaches this machine
  ([brief](docs/project-brief.md), [ADR-0017](docs/decisions/0017-streamable-http-upstreams.md)).

**Tension with the old pop-up idea:** an in-chat card failed the "show everything" rule on the
tested Claude Code version, and a localhost card is banned. ADR-0012 leaves room only for a native
OS dialog, and that would need a new ADR.

## What's left

1. **Land Phase 6 on `main`.** Fix the two known test problems (details in
   [HANDOFF.md](HANDOFF.md)), run the full suite with integration tests, then merge again.
2. **Sign off the evaluation. OPEN DECISION for the owner;** the approved
   [Phase 6 plan](docs/plans/phase-6.md) stands until then.
   - *F1-F3 cover:* 3 models, all four modes plus two extra setups, 24 attack scenarios and 10
     normal cases, three repeats each, with fixed attack texts.
   - *The [original protocol](docs/eval/protocol.md) also requires:* a frozen pre-registration, a
     classifier test on 200 attack and 200 normal items, and at least 200 timed calls per mode.
   - *Missing either way:* a reliable normal-task score, and published overhead numbers.
3. **Write one results page,** then do the final review and pass gate G6.
4. **Phase 7:** security review, limitations page, example policies, release, demo and report.

Work that does not map to this list gets parked.

## Parked or out of scope

These are not active work. The list lives in [product ideas](docs/product-ideas.md): stronger
uncensored attackers, guard fine-tuning (PRs #150-#153), extra attacker studies, HTTP upstreams,
native or desktop pop-ups, ADR-0025, ADR-0027 and the Phase 8+ audit mode.

## How to run it

You need [uv](https://docs.astral.sh/uv/) and Git. The commands are the same in PowerShell. See
the [setup guide](docs/development/setup.md) if something fails.

```sh
uv sync --locked
uv run mcp-security-proxy --help
uv run mcp-security-proxy policy validate examples/policy.example.toml
uv run mcp-security-proxy run --server-id fs --policy examples/policy.example.toml -- <upstream command> [args...]
```

The MCP client starts the `run` command instead of the real server. Everything after `--` is the
original server command.

To put your own clients behind the proxy, read the [onboarding guide](docs/onboarding.md) first:

```sh
uv run mcp-security-proxy discover            # read-only
uv run mcp-security-proxy protect --dry-run   # shows the plan, writes nothing
uv run mcp-security-proxy protect             # asks about each server, backs up, then writes
uv run mcp-security-proxy status
uv run mcp-security-proxy restore             # undo; run this before uninstalling
```

The guard modes need an extra install and a model download; see the [guard guide](docs/guard.md).

Checks for developers:

```sh
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
```

## Where things are

| Read this | For |
|---|---|
| [HANDOFF.md](HANDOFF.md) | Current state and open decisions |
| [Project brief](docs/project-brief.md) | Requirements (the authority) |
| [Architecture](docs/architecture/overview.md), [decisions](docs/decisions/) | How it works and why |
| [Approval](docs/approval.md), [intent](docs/intent.md), [guard](docs/guard.md), [onboarding](docs/onboarding.md) | Using each feature |
| [Phase 6 plan](docs/plans/phase-6.md), [roadmap](docs/plans/phase-roadmap.md) | Active plan and what follows |
| [Testing](docs/development/testing.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md) | Working on the code |

**You can skip these.** They stay in place only because code, tests or policy files point to them:

- `docs/research/phase-3/`: finished guard-model study (Phase 3, before Phase 6).
- `docs/plans/` files other than `phase-6.md` and `phase-roadmap.md`: finished side studies.
- `docs/eval/` and `docs/reports/`: protocols, manifests and dated results. Item 3 above will
  replace them with one page.
- [`docs/archive/`](docs/archive/README.md): finished phases and old handoffs.

## License

[MIT](LICENSE)
