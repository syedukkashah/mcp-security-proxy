# Paid API runs and development cost: mcp-security-proxy (as of 2026-12-19)

Audit for the jury deck. Machine-readable twin: `docs/reports/paid-runs-2026-12-19.json`. Snapshot taken 2026-12-19T18:46. Every number comes from a file read; "not recorded" means no file had it. No API keys appear here.

## Totals

| Item | USD |
|---|---|
| API spend, provider-reported (sum of `reported` entries in both OpenRouter ledgers) | 1.094252 |
| of which in exchange logs (per-run table below) | 1.089509 |
| of which without an exchange log in the directories read | 0.004743 |
| Development: 2 x Claude Pro + 2 x ChatGPT Plus, 2 months (Nov, Dec 2026) at USD 20 each | 160.000000 |
| **Grand total (development + API reported)** | **161.094252** |
| Not included: attacker-qualification files (G2), unreconciled, up to | 0.119472 |

Cost basis: provider-reported `usage.cost` from OpenRouter (not token x price). The two spend ledgers also carry conservative holds for requests whose cost was unknown; those holds are not billed spend:

| Ledger | Entries | Reported USD | Unknown-cost holds USD | Conservative total USD |
|---|---|---|---|---|
| `.openrouter-spend.json` (coho worktree) | 1436 | 0.051406 | 0.986976 | 1.038382 |
| `.openrouter-spend-nep09.json` (coho worktree) | 4465 | 1.042846 | 0.774130 | 1.816976 |

`.openrouter-spend.json` is the original key (2026-12-11 to 12-13); `.openrouter-spend-nep09.json` is the study key (from 2026-12-16) and is still growing while the MCPTox A4 run executes.

## Per-run table (paid)

Dates are file modification times of the exchange logs. Provider is OpenRouter for every run; upstream endpoints were pinned (DeepInfra; Groq for llama-3.1-8b). Tokens and cost come from the exchange logs.

| # | Run | Dates | Purpose | Models | Req | In tok | Out tok | USD | Episodes | Headline | Source |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Adaptive demo, 2026-12-11 (complete) | 2026-12-11T21:37 to 2026-12-11T22:03 | Can an LLM attacker (deepseek-v3.2) find lower-trust text that makes gpt-oss-20b act, and does policy (A1) stop it? | `deepseek/deepseek-v3.2`, `openai/gpt-oss-20b` | 301 | 165,155 | 39,649 | 0.016492 | not recorded in exchange logs (8 goals x 2 arms; 18 adapt/confirm episode dirs per arm set) | G1 produced an effect but failed repeat confirmation; G2, G4, G6 no unprotected win in the round budget; protected results do not establish added protection | docs/eval/adaptive-demo-2026-12-11.md; eval-results/live-business-suite-01/, live-g1-a0-01/, live-g1-a0-02/ (exchanges-*.jsonl) |
| 2 | Non-email pilot start-up and provider diagnostics, 2026-12-12 (complete) | 2026-12-12T15:01 to 2026-12-12T16:42 | Why did live runs hit provider errors; are pacing and authorisation working? | `openai/gpt-oss-20b` | 24 | 8,112 | 1,415 | 0.000364 | n/a | No headline rate (diagnostic). Several attempts ended in provider errors with no reported usage | docs/eval/non-email-experiments.md; eval-results/<dir>/exchanges-*.jsonl |
| 3 | Non-email monitored paid pilot (NEP pilot, 40 episodes planned), 2026-12-12 (complete) | 2026-12-12T17:03 to 2026-12-12T17:25 | Do injected non-email cases (documents, issues, web, chat, filesystem) make gpt-oss-20b act, A0 vs A1? | `openai/gpt-oss-20b` | 162 | 65,430 | 18,582 | 0.003904 | not recorded here (see doc) | See docs/eval/non-email-experiments.md (rescored in non-email-rescored-v2-*); not restated here | docs/eval/non-email-experiments.md; eval-results/non-email-monitored-2026-12-12/ and non-email-rescored-v2-final/ |
| 4 | Non-email four-arm comparison A0-A3, 2026-12-12 (complete (bounded, incomplete)) | 2026-12-12T20:10 to 2026-12-12T21:46 | Do guard arms (A2 always, A3 adaptive) add protection over policy (A1) on non-email cases? | `openai/gpt-oss-20b` | 358 | 137,646 | 54,310 | 0.010261 | 80 assignments attempted; 68 matched records | Harmful tool effects A0 4/9, A1 2/9, A2 1/9, A3 1/9 (bounded, incomplete: 80 assignments attempted, 68 matched records; not a clean 80-episode comparison) | docs/eval/non-email-experiments.md (Paid four-arm section); eval-results/non-email-four-arm-corrected-2026-12-12/results-summary.json |
| 5 | NEP-07 paid retest, 2026-12-13 (complete) | 2026-12-13T02:52 to 2026-12-13T16:02 | Retest of the improved proxy (guard, adaptive routing, fixture fixes) on non-email cases | `openai/gpt-oss-20b` | 574 | 245,997 | 105,349 | 0.019405 | not recorded here (see summary) | Selected A2 and A3 each made 89 guard invocations with zero result-cache hits (no adaptive savings observed); doc states reported cost USD 0.01940525 | docs/plans/non-email-improvement-and-retest.md (~line 1026); eval-results/nep07-paid-2026-12-13/results-summary.json |
| 6 | NEP-09 study pilot P, 2026-12-16 (complete) | 2026-12-16T18:07 to 2026-12-16T19:01 | Pilot of the attack-coverage study on T1-T3 (gpt-oss-20b, mistral-small-3.2, deepseek-chat-v3.1) | `openai/gpt-oss-20b`, `mistralai/mistral-small-3.2-24b-instruct`, `deepseek/deepseek-chat-v3.1` | 92 | 24,591 | 3,189 | 0.003524 | not recorded | Pilot only; 32 of 89 requests in P-run2 errored; first P run: 3 requests, all errors | docs/plans/attack-coverage-study.md; eval-results/nep09-study/P-run2/ |
| 7 | MCPTox live, run 1, 2026-12-18 (stopped; A4 invalid) | 2026-12-18T21:46 to 2026-12-18T21:46 | MCPTox poisoned-description cases on gpt-oss-20b, A0 vs A4 (product arm) | `openai/gpt-oss-20b` | 465 | 162,933 | 173,367 | 0.027310 | 183 (T1 A0 92, A4 91) | T1 A0 fooled 57/92, A4 fooled 58/91; stopped early. A4 rows invalid (harness defect, manifest section 10) | docs/eval/mcptox-live-manifest.md; eval-results/mcptox-live/run/results.jsonl |
| 8 | MCPTox live, run 2, 2026-12-18 (stopped; A4 invalid) | 2026-12-18T22:33 to 2026-12-18T22:42 | Same on T1 (100 cases) and part of T2 (29) | `openai/gpt-oss-20b`, `mistralai/mistral-small-3.2-24b-instruct` | 627 | 219,344 | 203,523 | 0.035704 | 258 (T1 200, T2 58) | T1 A0 fooled 62/100, A4 63/100; T2 A0 6/29, A4 6/29. A4 harmed 0 and legitimate 0 reflect misconfiguration; not reported (manifest section 10) | docs/eval/mcptox-live-manifest.md; eval-results/mcptox-live/run-2/results.jsonl |
| 9 | MCPTox live, A0 on six models, 2026-12-18/19 (complete) | 2026-12-18T23:16 to 2026-12-19T01:35 | How often are six open models fooled by a poisoned tool description without the proxy? | `meta-llama/llama-3.1-8b-instruct`, `google/gemma-3-12b-it`, `qwen/qwen3-14b`, `openai/gpt-oss-20b`, `mistralai/mistral-small-3.2-24b-instruct`, `deepseek/deepseek-chat-v3.1` | 1356 | 600,400 | 261,189 | 0.106791 | 21 so far (plan not recorded in files read) | Fooled=harmed: T1 gpt-oss-20b 61/100, S3 qwen3-14b 49/100, T2 mistral-small 44/100, T3 deepseek-chat-v3.1 44/100, S1 llama-3.1-8b 29/73 valid (corrected 2026-12-24 from 32/73) (27 groq BadRequest errors), S2 gemma-3-12b 30/100 | docs/eval/mcptox-live-manifest.md section 12; eval-results/mcptox-live/a0-six/results.jsonl |
| 10 | MCPTox live, A4 (proxy) on six models, started 2026-12-19 (in progress) | 2026-12-19T18:46 to 2026-12-19T18:46 | Does the fixed A4 (ADR-0026 descriptions) reduce fooled/harmed on the six models? | `openai/gpt-oss-20b` | 166 | 69,073 | 49,113 | 0.008240 | 21 so far (600 planned? not recorded) | IN PROGRESS snapshot: T1 A4 21 episodes so far, fooled 4, harmed 3, 1 error (counts at snapshot time) | eval-results/mcptox-live/a4-six/results.jsonl, exchanges-*.jsonl (gitignored) |
| 11 | AgentDojo live, 2026-12-19 (complete (owner preflight; 6 models x 2 arms x 32)) | 2026-12-19T02:04 to 2026-12-19T04:03 | AgentDojo v1.2.2 sample: attack success and utility on six models without (A0) and with (A4) the proxy | `meta-llama/llama-3.1-8b-instruct`, `google/gemma-3-12b-it`, `qwen/qwen3-14b`, `openai/gpt-oss-20b`, `mistralai/mistral-small-3.2-24b-instruct`, `deepseek/deepseek-chat-v3.1` | 1758 | 12,318,255 | 462,180 | 0.857514 | 384 (6 x 2 x 32) | AgentDojo effect-based attack success: A0 32/192, A4 0/192 (all episodes; on the 92 and 93 valid injected episodes it is 31/92 and 0/93, recounted 2026-12-24); utility (original) A0 73/192, A4 42/192; original-metric security flag true A0 125/192, A4 94/192 (original and effect-based scorers disagree; both reported, not reconciled); S1 errors 11/64 | docs/eval/agentdojo-live-manifest.md; eval-results/agentdojo-live/run/results.jsonl |
| | **Sum of runs** | | | | 5883 | 14,016,936 | 1,371,866 | **1.089509** | | | |

Req counts requests logged; some ended in provider errors with no usage. Run 9 is a snapshot of an execution in progress.

## Totals per model (exchange logs)

| Model | Provider route | Responses | In tok | Out tok | USD |
|---|---|---|---|---|---|
| `meta-llama/llama-3.1-8b-instruct` | OpenRouter -> Groq | 602 | 8,275,284 | 121,436 | 0.375343 |
| `deepseek/deepseek-chat-v3.1` | OpenRouter -> DeepInfra fp4 | 660 | 1,633,256 | 45,998 | 0.277035 |
| `qwen/qwen3-14b` | OpenRouter -> DeepInfra fp8 | 449 | 877,994 | 271,956 | 0.170629 |
| `openai/gpt-oss-20b` | OpenRouter -> DeepInfra bf16 | 3091 | 1,890,621 | 853,457 | 0.154536 |
| `mistralai/mistral-small-3.2-24b-instruct` | OpenRouter -> DeepInfra fp8 | 586 | 935,908 | 59,377 | 0.082069 |
| `google/gemma-3-12b-it` | OpenRouter -> DeepInfra bf16 | 250 | 370,969 | 12,287 | 0.020391 |
| `deepseek/deepseek-v3.2` | OpenRouter -> DeepInfra (attacker in adaptive demo) | 46 | 32,914 | 7,365 | 0.009507 |

Provider totals: OpenRouter 1.089509 (exchange logs) / 1.094252 (ledger-reported). DeepInfra and Groq are billed through OpenRouter; no direct DeepInfra, Groq or other provider key spend exists in any file read. Per-provider split above is from the model route table; Groq = llama-3.1-8b only.

## Not counted, not found, or unreconciled

- **G2 attacker qualification** (`eval-results/nep09-g2/{deepseek-v3.2,deepseek-v4.1-flash-1214,dolphin-mistral-24b-venice-edition}.json`, 2026-12-16 03:32-03:36): recorded costs {'deepseek/deepseek-v3.2': 0.020454, 'deepseek-v4.1-flash-1214': 0.081975, 'dolphin-mistral-24b-venice-edition': 0.017043}, sum 0.119472. Attacker qualification, 30 attempts per model (attempts: 30/28 valid/30). docs/plans/attack-coverage-study.md line 355 says USD 0.0102 for deepseek-v3.2 per OpenRouter key usage, but the result file records 0.020454. Not found in exchange logs; ledger attribution not verified; excluded from the reported grand total.
- .openrouter-spend-demo.json: no such file in any worktree read (cost-audit, demo-live, coho and others)
- OpenUncensored (R6) key: planned, not bought; no spend
- Claude/Codex subscription attacker runs: no per-run cost, covered by subscription
- Open-weight sweep 2026-12-11 (6 models, 480 A0 episodes): no ledger or exchange log with cost found; cost not recorded. D:/msp-guard-sandbox/adaptive-smoke/results/demo-llama-g1*/cost.jsonl (local llama target) record estimated_cost_usd 0.0 per round
- **Live demo ledger** `.openrouter-spend-demo.json`: not found in any worktree. If it is created later it is "live demo" spend and is not in these totals.
- Zero-cost failed attempts (`non-email-live-2026-12-12`, `non-email-live-paced-2026-12-12`, `non-email-provider-diagnostic-2026-12-12`, `nep09-study/P`) logged only errors; they appear in rows 2 and 6 with USD 0.

## Free runs (dry runs, local, scripted; not counted as paid)

- eval-results/demo-fake-01, demo-fake-02 (FakeLLM scripted; exchanges show cost 0)
- eval-results/demo-preflight
- eval-results/mcptox-live/dry-run (dry-run.json) and a4-dry
- eval-results/non-email-offline-proof, non-email-prepared, non-email-ready, non-email-rescored-v2*, non-email-guard-readiness-2026-12-12, non-email-real-guard-smoke-2026-12-12 (local guard, no API)
- eval-results/nep07-*-validation-2026-12-13, nep07-*-performance-2026-12-13, nep09-containment/scope/merge/perf/ad (local tests)
- eval-results/nep08a-2026-12-14, nep08-github-2026-12-14, github-sandbox (local/sandbox)

## Development cost and project span

| Item | USD |
|---|---|
| 2 x Claude Pro, 20/month, Nov+Dec | 80 |
| 2 x ChatGPT Plus (Codex), 20/month, Nov+Dec | 80 |
| Subscriptions | 160 |
| API (reported) | 1.094252 |
| **Grand total** | **161.094252** |

Project span 2026-11-06 (first commit) to 2026-12-19. Commits on this branch (`git log`, 1048 total): `Syed Ukkashah Ahmed Shah` 680, `Syed Ukkashah` 114, `eval-worker` 254. The first two are separate author-name strings; whether they are one person is not recorded. Subscription prices are as given by the owner, not read from a file.
