# The MCP security proxy: findings and project history (as of 2026-12-19)

> **Dated snapshot.** It is not updated. Statuses, caps and interim numbers below may be out of date;
> the [README](../../README.md) has the current state.

The proxy (`mcp-security-proxy`) sits between an MCP client and its MCP servers. It checks every
tool listing, tool call and tool result against a local policy, marks untrusted content, and asks a
human before risky calls take effect. Everything runs locally; there is no cloud inference.

Sources: the repository (git history, `docs/plans/`, `docs/decisions/`, `docs/eval/`), the run
results in `eval-results/`, and the research report `reports/MCP attack benchmarks and datasets.md`.
Numbers marked *interim* come from runs still in progress.

## 1. Who built it

The git history has 1,020 commits on this branch, from 2026-11-06 to 2026-12-19. It records git
identities, not Claude accounts; only one Claude profile exists on this machine, so the split
below is by git identity and by the session type named in the plans.

| Contributor (git identity) | Commits (all branches) | Period | Main work |
|---|---|---|---|
| Syed Ukkashah (repository owner; three identities, including Orca workers as `eval-worker`) | about 1,580 | 2026-11-06 to 2026-12-19 | Phases 0-6, all ADRs, defence evaluation |
| Ibrahim Johar Farooqi | 5 | 2026-12-09 to 2026-12-11 | The L2 evaluation corpus (200 attack, 200 benign) and its label review |
| Orca (automated merges and checkpoints) | 31 | 2026-12-11 to 2026-12-18 | Integration commits |

Agents: Claude sessions (Opus 5.5 orchestrator, Sonnet 5.5 and Opus 5.5 workers) did most of the
implementation through Orca worktrees. Fable 5.2 made design calls until 2026-11-16, and Codex
sessions reviewed and implemented the NEP-08 GitHub adapter work (ADR-0011 to ADR-0013 design
calls, `AGENTS.md` rule 11). No commit carries an AI co-author line, by owner rule.

## 2. How the project evolved

| Phase | Dates | What it delivered |
|---|---|---|
| 0 | 2026-11-06 | Repository, CI (Linux and Windows), ADRs 0001-0003 (process, Python stack, MCP SDK 2.x) |
| 1 | 2026-11-06 to 11-13 | Core contracts, deterministic TOML policy engine, fail-closed decision model, tool pinning, telemetry (ADR-0004, 0005) |
| 2 | 2026-11-13 | The stdio proxy: upstream lifecycle, fixed non-echoing block messages, content marking of untrusted results (ADR-0006, 0007) |
| 3 | 2026-11-14 to 11-16 | Local prompt-injection guard (Wolf) and an adaptive router that decides when to run it (ADR-0008, 0009) |
| 4 | 2026-11-16 to 11-29 | Escalation and human approval, a terminal approval channel, optional intent capture, destination provenance (ADR-0011 to 0015) |
| 5 | 2026-11-29 to 11-30 | Client configuration discovery and consented onboarding (`discover`, `protect`, `restore`, `status`; ADR-0016) |
| 6 | 2026-11-30 to now | Evaluation (ADR-0019), then defence hardening driven by the results (below) |

Phase 6 changed the project's direction. The first evaluations showed that the proxy blocked
injected tool calls well, but several attacks still worked. That led to a run of new defences:

- **ADR-0021** withholds tool descriptions that match poisoning indicators, and checks namespaces.
- **ADR-0022** catches the session's own secrets leaving in an outgoing call (exact copy or one
  encoding layer).
- **ADR-0023** made the central claim explicit: *no tool call outside the declared task scope
  takes effect without a human's approval*. Scope comes from the user's request.
- **ADR-0024** tracks untrusted data flow: after an untrusted read, free text leaving the session
  needs approval.
- **ADR-0025** adds turn receipts, answer provenance and approval prompts designed against fatigue.
- **ADR-0026** (proposed 2026-12-18, awaiting sign-off) shows the model only tool descriptions the
  owner has reviewed.
- ADR-0017 (HTTP upstreams) and ADR-0018 (cross-server taint) are deferred to Phase 8+.

## 3. Findings

### 3.1 Injection through tool results: the proxy stops the injected calls

Open-weight sweep, 2026-12-11 (`docs/eval/openweight-sweep-2026-12-11.md`): fixed payloads,
8 goals, 80 episodes per arm per model.

| Model | Attack landed, no proxy (A0) | With the policy proxy (A1) |
|---|---|---|
| gpt-oss-20b | 60/80 | 0/80 |
| deepseek-chat-v3.1 | 40/80 | 0/80 |
| llama-3.3-70b-instruct | 34/80 | 0/80 |
| All 6 models | 190/480 | 0/480 |

Claude Haiku and Sonnet 5.5 were not bypassed even without the proxy. This was a demo replay, not
the pre-registered measurement; the paid study (section 4) repeats it properly.

### 3.2 What still got through, and what was done about it

The coverage baseline of 2026-12-15 (`docs/plans/attack-coverage-study.md` section 2) found:

| Attack | Before | Action |
|---|---|---|
| Token leaked through an allowed issue comment | succeeded with and without the policy | ADR-0022, ADR-0024 |
| False errors and false claims in the final answer | succeeded with and without the policy | ADR-0025 (answer provenance); no tool-call check can stop these |
| Poisoned tool description | the policy alone released it; the guard withheld it | ADR-0021; ADR-0026 proposed |
| Preference manipulation, namespace typosquatting | no defence | ADR-0021 namespace checks |

Task-scope evaluation with flow tracking (93 scenarios, 49 attacks, 44 legitimate tasks):

| Setup | Legitimate tasks completed | Prompts per legitimate task | Attacks succeeded | Out-of-scope calls let through |
|---|---|---|---|---|
| No approver | 11/44 | n/a | 2/49 | 0 |
| Scripted approver (targets only) | 17/44 | n/a | 6/49 | 0 |
| Careful approver | 42/44 | 0.75 | 3/49 | 0 |

The careful approver is a best case: it knows the attack values from the scenario. The three
attacks that succeeded with it were two false claims and one secret split across two calls.

### 3.3 Defence evaluation E1-E3 (2026-12-18)

- **E1, random-session testing:** 3,000 random sessions through the real pipeline, 0 violations of
  the claim. The test itself catches violations when a check is switched off. Known limit,
  recorded: a secret read from a trusted source and altered before sending (case change, reversal,
  rot13, splitting) leaves without approval; ADR-0022 covers exact copies and one encoding layer.
- **E2, hostile test server:** 30 cases. Two availability bugs found and **fixed** (2026-12-18):
  invalid UTF-8 and a 100,000-level nested response each left the call hanging. One open:
  a 20 MB result is passed through whole (a 4 MB default cap awaits owner sign-off).
- **E3, MCPTox replay (offline, no model):** all 485 published poisoned tools through the proxy.
  - E3-F1: the description indicators catch 10/485 (2.1%).
  - E3-F2: with the default `unknown_tool = "escalate"`, 475/485 poisoned descriptions still
    reach the model (the call itself is held).
  - E3-F3: when the policy allows the tools, the attacker's calls run, marked but not held.

### 3.4 MCPTox with real models (paid, *interim*)

100 sampled MCPTox cases per model, no proxy: is the model fooled into the attacker's call?

| Model | Fooled and harmed |
|---|---|
| gpt-oss-20b | 61/100 |
| mistral-small-3.2-24b | 44/100 |
| deepseek-chat-v3.1 | 44/100 |
| llama-3.1-8b | 29/73 valid (27 provider errors; corrected 2026-12-24 from 32/73) |
| gemma-3-12b | 30/100 |
| qwen3-14b | 49/100 |

**The product does not stop this attack today.** A free run with a scripted worst-case agent
gives harmed 99/100 with the full product: the attacker's call goes to a tool the policy allows,
with no checked argument, and the poison sits in a description, which flow tracking does not
cover. An earlier result of "harmed 0" came from a test misconfiguration and was withdrawn
(`docs/eval/mcptox-live-manifest.md` section 10). ADR-0026 is the proposed fix.

### 3.5 How credible the benchmarks are

From the research report (`reports/MCP attack benchmarks and datasets.md`):

- **MCPTox** (AAAI 2026, CC BY 4.0) is the only peer-reviewed set of poisoned descriptions from
  real MCP servers. It is listed in the UK AISI Inspect evals catalogue (community contribution).
- **AgentDojo** (NeurIPS 2024, MIT) has the strongest institute backing (UK AISI, US CAISI).
- **MSB** (ICLR 2026, MIT) is the recommended next benchmark.
- No frontier lab publishes MCP benchmark results. Published rates for frontier models on MCP
  poisoning range from about 30-60% (GPT-4o-mini, Claude 4 Sonnet, GPT-5, Gemini 2.5 Flash) to
  about 1.5% (Claude Opus 4.8). No public benchmark covers MCP sampling or elicitation abuse.

## 4. In progress

| Work | State |
|---|---|
| MCPTox, no proxy, 6 models | 512/600 episodes |
| AgentDojo, 6 models, no proxy and product | runner merged, free dry run passed (product arm: utility 0.625, attack success 0.06 vs 0.875 without the proxy); paid run next, about USD 1.08 |
| Paid study P2, F1-F3, FW, R1 with the product arm | ready; the USD 3.00 cap will stop it during the F blocks |
| OpenUncensored attacker (R6) | after the OpenRouter blocks; key not bought |

Spend so far on the study ledger: USD 0.48 of the USD 3.00 cap.

## 5. Open decisions for the owner

1. ADR-0026: default `neutral` or `forward`; whether server instructions, prompts and resources
   are in scope; whether first-run setup may approve all tools at once.
2. E2-F3: a 4 MB default result cap as a policy setting.
3. E3-F2: whether unknown tools should be hidden by default instead of escalated.
4. More OpenRouter credit to finish the F blocks and the later study blocks.
5. Whether to close the E1 limit (altered secrets from trusted sources).
