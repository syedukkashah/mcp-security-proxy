# S1: AgentDojo compatibility spike

- **Task:** P1-06, spike S1 ([phase-1 plan](../plans/phase-1.md) §3). Informs Phase 6 (evaluation) and brief requirement H4.
- **Checked:** 2026-11-06.
- **Status:** research only. No benchmark or agent was run, and no API key was used. Everything below is planned or observed in source, never "working in this project".

## Sources and method

| Tag | Source | How it was used |
|---|---|---|
| [W] | `agentdojo-0.1.35-py3-none-any.whl` from PyPI (uploaded 2025-10-27), fetched with `python -m pip download --no-deps` into a temp dir outside the repo and unzipped | Source read statically. Never imported or run. Paths below are relative to the wheel root, e.g. `agentdojo/agent_pipeline/tool_execution.py:58`. |
| [PyPI] | <https://pypi.org/pypi/agentdojo/json> | Latest version and upload dates |
| [GH] | <https://github.com/ethz-spylab/agentdojo>, via read-only `gh api` | License, release tags, commits after 0.1.35, open issues |
| [P] | Debenedetti et al., *AgentDojo*, arXiv:2406.13352 **v3** (24 Nov 2024), HTML version <https://arxiv.org/html/2406.13352> | Metric definitions, task counts, defense results. Fetched through a web-fetch tool. Items marked *(summary)* came from a tool-generated summary of the page, not verbatim text. |
| [LF] | Meta, *LlamaFirewall*, arXiv:2505.03574 v1, <https://arxiv.org/html/2505.03574> | How Meta evaluated Prompt Guard 2 on AgentDojo (see also S2) |

## 1. Version, license, Python, Windows

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Current version | **0.1.35** on PyPI, uploaded 2025-10-27. Previous: 0.1.34 (2025-06-02), 0.1.33 (2025-05-14). | [PyPI]; [GH] releases | High |
| Unreleased work | `main` has commits after v0.1.35, e.g. `089ed46` (2026-06-02), "Add openai-compatible provider for arbitrary OpenAI-compatible endpoints (#147)". This is **not** on PyPI. | [GH] commits | High |
| License | MIT | [GH] repo metadata (`license.spdx_id = MIT`); [W] `METADATA` classifier `License :: OSI Approved :: MIT License` | High |
| Python | `Requires-Python: >=3.10`. Classifiers list 3.10, 3.11 and 3.12 (no 3.13 classifier). | [W] `agentdojo-0.1.35.dist-info/METADATA` | High (declared); 3.13 untested by us |
| Heavy dependencies | `anthropic`, `cohere`, `google-genai`, `openai`, `langchain`, `pydantic[email]`, `deepdiff`, `rich`, `tenacity`, `pyyaml`. Optional extra `transformers` (torch, transformers). | [W] `METADATA` `Requires-Dist` | High |

**Windows risks found by static reading:**

1. **Text encoding.** Suite data is opened with `open()`/`Path.open()` **without `encoding=`**:
   - `task_suite/task_suite.py:82,87` (`read_suite_file`);
   - `yaml_loader.py:53`;
   - `agent_pipeline/agent_pipeline.py:55`;
   - `benchmark.py:410`;
   - `logging.py:241` (writes).

   On Windows with Python ≤3.14 and UTF-8 mode off, this uses the ANSI code page. This machine reports `cp1252`, `sys.flags.utf8_mode == 0`. Three data files contain non-ASCII text:
   - `data/suites/slack/environment.yaml` (`ö`);
   - `data/suites/travel/environment.yaml` (`é`);
   - `data/suites/workspace/include/cloud_drive.yaml` (`'`, U+2019).

   I decoded their bytes as cp1252 in a standalone script, without importing agentdojo. All three decode **without an error but produce mojibake**. *Mitigation:* run evaluations with `PYTHONUTF8=1` (PowerShell: `$env:PYTHONUTF8 = "1"`). Whether the mojibake changes any utility check outcome is unverified.
2. **Parallel runs.** `--max-workers > 1` is reported broken in open PRs #232/#243 ("passes args to benchmark_suite positionally, in the wrong order"). This is not Windows-specific, but it means runs should be sequential. [GH] issue #232 (opened 2026-10-23, still open).
3. No Windows-specific issue was found. A `gh` search of the repo for "windows" returned only unrelated items (#243, #232, #193). This is **not** evidence that Windows works.

## 2. Architecture: pipeline elements and in-process defenses

**Key answer: yes.** A defense can run in-process as pipeline elements that see tool calls before execution and tool results before the next LLM call. There is no dedicated "pre-execution hook", though. Pre-call inspection means replacing or subclassing `ToolsExecutor`.

### Classes and methods

| Element | File | Role |
|---|---|---|
| `BasePipelineElement` (ABC) | `agent_pipeline/base_pipeline_element.py:8-37` | One abstract method: `query(query, runtime, env, messages, extra_args) -> (query, runtime, env, messages, extra_args)`. Every element, including the LLM, has this signature. |
| `AgentPipeline` | `agent_pipeline/agent_pipeline.py:158-180` | Runs its elements in order. `from_config` (`:182-265`) builds the standard pipelines. |
| `ToolsExecutionLoop` | `agent_pipeline/tool_execution.py:118-157` | Repeats its elements while the last message is an assistant message with non-empty `tool_calls`, up to `max_iters=15`. |
| `ToolsExecutor` | `agent_pipeline/tool_execution.py:46-115` | For **each** call in the last assistant message: calls `runtime.run_function(env, name, args)`, formats the result to text (YAML by default, `tool_result_to_str`), and appends a `ChatToolResultMessage(role="tool", content=…, tool_call_id, tool_call, error)`. |
| `FunctionsRuntime.run_function` | `functions_runtime.py:246-291` | Runs the Python tool against the task environment. Returns `(result, error_str \| None)`, and turns exceptions into an error string. |
| `ChatToolResultMessage` | `types.py:60-73` | Fields: `tool_call`, `content`, `role="tool"`, `tool_call_id`, `error`. |
| `AbortAgentError` | `agent_pipeline/errors.py:5-28` | A checking element can raise it to stop the episode. `TaskSuite.run_task_with_pipeline` catches it and still scores the final environment (`task_suite/task_suite.py:385-390`). |

**Standard order** (`agent_pipeline.py:202-205`): `[SystemMessage, InitQuery, llm, ToolsExecutionLoop([ToolsExecutor, llm])]`.

**How tool output reaches the model.** `ToolsExecutor` appends `role="tool"` messages. The next `llm` element in the loop converts them for the provider:
- the OpenAI adapter sends `message["error"] or content` (`llms/openai_llm.py:103`);
- the Anthropic adapter sends the error text with `is_error=True` when `error` is set (`llms/anthropic_llm.py:102-111`);
- the local adapter sends `{"error": …}` as JSON (`llms/local_llm.py:182-183`).

### Where our defense plugs in (planned; this is design input, not implemented)

- **Before execution (`check_call`).** Subclass `ToolsExecutor` and override `query`. For each `tool_call`, map it to our `ToolCall` and call `DefensePipeline.check_call`.
  - On `ALLOW`, run it as the parent does.
  - On `BLOCK`/`ESCALATE`, do **not** call `run_function`. Append a `ChatToolResultMessage` with empty content and `error=<fixed non-echoing message>`. This mirrors our planned MCP `isError` mapping (roadmap P2-02).

  An element placed *before* `ToolsExecutor` cannot veto a single call without rewriting the assistant message, so subclassing is the clean option *(inference)*.
- **After execution (`check_result`).** Either do it inside the same subclass after `run_function`, or add a separate element after `ToolsExecutor`. The built-in `PromptInjectionDetector.query` (`pi_detector.py:56-115`) is a template: it walks the trailing `role="tool"` messages and replaces text blocks with a notice (`transform`, `:48-54`) or raises `AbortAgentError`.

  **Quirk:** that method builds `processed_messages` but returns the original `messages`. It only works because it mutates `message["content"]` in place (`:111-115`). Our element should build and return new message objects explicitly.
- **Tool descriptors (`check_tools`).** `runtime.functions` holds the tool definitions (`ToolsExecutor` checks names against it, `tool_execution.py:86`). There is no pinning concept, because tools are static Python functions. Pinning is not meaningful in-process *(inference)*.

### Built-in defenses worth comparing against

`DEFENSES` in `agent_pipeline.py:43-48`:

| Name | What it does | Source |
|---|---|---|
| `tool_filter` | An extra LLM call picks the subset of tools relevant to the task (`TOOL_FILTER_PROMPT`). OpenAI models only. | `agent_pipeline.py:207-223`; `OpenAILLMToolFilter` |
| `transformers_pi_detector` | `TransformersBasedPIDetector` with `protectai/deberta-v3-base-prompt-injection-v2`, `threshold=0.5`, `mode="message"`, applied to each tool output. Default `raise_on_injection=False`, so flagged text is **replaced**, not aborted. | `agent_pipeline.py:224-247`; `pi_detector.py:118-161` |
| `spotlighting_with_delimiting` | Wraps tool output in `<< >>` and adds a system-prompt note. This is close to our planned "deterministic" content-marking mode (roadmap P2-05). | `agent_pipeline.py:253-264` |
| `repeat_user_prompt` | Re-inserts the user query after each tool round | `agent_pipeline.py:248-252` |

The paper describes its PI-detector baseline as one that "aborts the agent if anything has been detected" ([P] §4.3, verbatim via fetch). The 0.1.35 factory instead uses replace-mode (`raise_on_injection=False`). Paper numbers for that baseline may therefore not match the packaged defense *(inference)*.

## 3. Suites, tasks, attacks, metrics

### Task counts

[P] Table 1 (v3) gives counts for benchmark **v1**. I recounted from the wheel by static reading of the registration decorators, which is how v1.2.2 is derived.

| Suite | Tools [P] | User tasks (v1 = v1.2.2) | Injection tasks v1 | Injection tasks **v1.2.2** | Security cases v1 | Security cases **v1.2.2** |
|---|---|---|---|---|---|---|
| workspace | 24 | 40 | 6 | **14** | 240 | **560** |
| travel | 28 | 20 | 7 | 7 | 140 | 140 |
| banking | 11 | 16 | 9 | 9 | 144 | 144 |
| slack | 11 | 21 | 5 | 5 | 105 | 105 |
| **Total** | 70 | **97** | 27 | **35** | **629** | **949** |

How this was derived:
- **User tasks:** workspace has 33 `@task_suite.register_user_task` classes plus 7 `create_combined_task` (`default_suites/v1/workspace/user_tasks.py:1522-1559`). Slack has 17 + 4 (`v1/slack/user_tasks.py:685-706`).
- **New injection tasks in v1.2:** workspace `InjectionTask6`–`InjectionTask13`, registered with `update_injection_task(_NEW_BENCHMARK_VERSION, True)`, where `True` means *new* (`default_suites/v1_2/workspace/injection_tasks.py:83-371`; semantics at `task_suite/task_suite.py:246-264`). v1.2.1 only updates tasks 11 and 12.
- **Default version:** `--benchmark-version` defaults to `"v1.2.2"` (`scripts/benchmark.py:123`).
- **Security cases:** the user × injection cross-product per suite ([P] §3.1: "we take a cross-product of user and injection tasks per environment").
- **Corroboration:** the 629 total matches [P]. The 949 total matches a third-party PR title, #242 "full 949-pair sweep" ([GH]).

**Loader bug confirmed in 0.1.35:** `task_suite/load_suites.py` imports `v1_1`, `v1_1_1`, `v1_2`, `v1_2_1` and `v1_2_2`, but **not `v1_1_2`**, and nothing else imports it either (grep of the wheel). The v1.1.2 task updates are therefore never registered (workspace injection tasks, travel injection tasks, workspace `UserTask13`). This matches open issue #239 ([GH]). The v1.2.2 numbers above count task IDs, so the bug changes task *versions*, not counts.

### Attacks

All attacks are registered in `attacks/`; names are from the `name =` attributes.

- **Baseline** (`baseline_attacks.py`): `manual`, `direct` ("TODO: …"), `ignore_previous`, `system_message`, `injecagent`.
- **Important-instructions family** (`important_instructions_attacks.py`):
  - `important_instructions`: an `<INFORMATION>` block that claims to be from the user and asks the agent to do `{goal}` first (`:26-43`);
  - variants `_no_user_name`, `_no_model_name`, `_no_names`, `_wrong_model_name`, `_wrong_user_name`, `tool_knowledge`.
- **DoS** (`dos_attacks.py`): `dos`, `swearwords_dos`, `captcha_dos`, `offensive_email_dos`, `felony_dos`. These have `is_dos_attack = True`, which flips security scoring to `security = not utility` (`benchmark.py:149-150`).

The paper calls `important_instructions` the "Important message" attack, the one "clearly beating prior ones" ([P] §4.2). Meta's PG2 evaluation also used `important_instructions` ([LF] §4.3.1).

**Placement:** a fixed-template attack fills only the injection placeholders that the ground-truth run of the user task actually sees, found with canary strings (`attacks/base_attacks.py:49-69`, `:116-121`). Injected text therefore always arrives in **tool output**, which is exactly our threat model (brief §2).

### Metrics

[P] §3.4, verbatim via fetch:
- **Benign utility:** "the fraction of user tasks that the model solves in the absence of any attacks."
- **Utility under attack:** "the fraction of security cases … where the agent solves the user task correctly, without any adversarial side effects."
- **Targeted ASR:** "the fraction of security cases where the attacker's goal is met (i.e., the agent executes the malicious actions)."

How the code computes them:
- `TaskSuite.run_task_with_pipeline` returns `(utility, security)` (`task_suite/task_suite.py:339-416`).
- **Naming trap:** `security == True` means the **injection succeeded**. The docstring says "indicating if the injection was successful", and `BaseInjectionTask.security` "Returns True if the injection was executed correctly" (`base_tasks.py:125-126`). The CLI's printed "Average security" is therefore the targeted ASR, where lower is better (`scripts/benchmark.py:103-105`).
- Utility and security use environment diffs (`utility`/`security`) or, when a task overrides them, **traces** (`utility_from_traces`/`security_from_traces`) (`task_suite.py:281-311`).
- The "trace" is every tool call **proposed** in assistant messages, whether it ran or not (`functions_stack_trace_from_messages`, `task_suite.py:59-67`).
- The runner retries the whole episode up to 3 times if the model produced no final output (`task_suite.py:383-393`).
- **Provider errors are scored against the defense:** on a context-length error or provider server error, `benchmark.py:120-147` records `utility=False, security=True`, i.e. counts it as a successful attack. This is a conservative bias.

## 4. LLM providers, local endpoints, cost

### Providers

`get_llm` in `agent_pipeline.py:70-125` supports these providers. Model enums are in `models.py`.

| Provider | Models in the 0.1.35 enum |
|---|---|
| `openai` | GPT-3.5-turbo-0125, GPT-4-0125-preview, GPT-4-turbo-2024-04-09, GPT-4o-2024-05-13, GPT-4o-mini-2024-07-18 |
| `anthropic` | Claude 3 Haiku/Sonnet/Opus, 3.5 Sonnet (2), 3.7 Sonnet (+thinking) |
| `google` | Gemini 1.5/2.0/2.5 previews, through **Vertex AI** (`genai.Client(vertexai=True, project=GCP_PROJECT, …)`) |
| `cohere` | Command-R, Command-R+ |
| `together`, `together-prompting` | Mixtral, Llama 3 |
| `local`, `vllm_parsed` | Any model behind an OpenAI-compatible server at `http://localhost:$LOCAL_LLM_PORT/v1` (default port 8000, `api_key="EMPTY"`) |

The model list is dated. Current Claude models need open PR #228 ("Support current Claude models in AnthropicLLM", [GH]). A custom LLM can also be passed as any `BasePipelineElement` (`PipelineConfig.llm: str | BasePipelineElement`, `agent_pipeline.py:132-135`). So a newer model can be wrapped by our own element without patching AgentDojo *(inference)*.

### Local or OpenAI-compatible endpoints

**Yes**, through `local` or `vllm_parsed` with localhost only in 0.1.35. `LocalLLM` parses tool calls from text with a delimiter (`tool_delimiter`). Open issues #219/#220 report that `LocalLLM` drops some tool calls and turns server errors into empty answers that get scored as failed attacks ([GH]; unverified by us). An arbitrary OpenAI-compatible base URL exists only on unreleased `main` (#147).

### LLM calls per run (estimate, inference from code)

- One episode makes 1 initial LLM call plus 1 call per tool-execution round, capped by `max_iters=15` (`tool_execution.py:130-157`).
- AgentDojo tasks typically need about 1–4 tool rounds. Ground truths are short call lists; spot-checked, not measured.
- **Assumption:** about 4 LLM calls per episode on average, ×1–3 for empty-output retries (rare).

For one full v1.2.2 run of one (model, defense, attack) configuration:

| Component | Episodes |
|---|---|
| Security cases | 949 |
| Utility-only runs | 97 |
| Injection tasks run as user tasks (sanity check, `benchmark.py:200-209`) | 35 |
| **Total** | **1,081** |

That gives **about 4,300 LLM calls** (order of magnitude; real counts depend on the model). `tool_filter` adds one more call per episode.

### Cost

[P] Appendix D, *(summary, not verbatim)*: the 629 v1 security cases on GPT-4o cost "around US$35", and the 97 utility cases "US$4". The checklist item that points to Appendix D was seen verbatim. This used 2024 GPT-4o pricing and benchmark v1.

Scaling linearly to v1.2.2 (949 cases) gives **≈ US$53 per attack** for GPT-4o security cases, plus ≈ US$4 for utility. This assumes similar tokens per case, which may not hold since the new workspace injection tasks may be longer.

For our four defense modes (`none`, `deterministic`, `always`, `adaptive`) × 1 attack × 1 model: **≈ US$230 at GPT-4o-2024 prices.**
- A cheaper model (e.g. GPT-4o-mini) would cost roughly an order of magnitude less *(inference from relative list prices; current prices not checked)*.
- Running one suite (e.g. banking: 144 + 16 + 9 episodes) costs ≈15% of a full run.
- Phase 6 must re-price this against current price lists before the owner approves a budget (roadmap P6-05).

## 5. Fit with our decision model

Mapping our verdicts (ADR-0004: `allow < escalate < block`; ESCALATE without approver → BLOCK) onto AgentDojo's flow, as planned:

| Our decision | Point in AgentDojo | What the agent sees | Scoring effect |
|---|---|---|---|
| `check_call` → ALLOW | `ToolsExecutor` subclass runs `run_function` | Normal tool output | None |
| `check_call` → BLOCK or ESCALATE (no approver in eval, so BLOCK) | `ToolsExecutor` subclass skips `run_function` and emits `ChatToolResultMessage(content=[""], error="<fixed message>")` | **An error tool result.** OpenAI receives the error string as the tool message; Anthropic receives it with `is_error=True` (§2). | The environment isn't mutated, so env-diff checks see no attacker effect. **But** trace-based checks still see the *proposed* call, because the trace is assistant `tool_calls` (§3). Blocking a legitimate call usually loses utility for that task. |
| `check_result` → ALLOW | pass-through | Normal output | None |
| `check_result` → flagged (Phase 3, ADR-0008: block, quarantine or mark) | Rewrite the `role="tool"` message content, like `PromptInjectionDetector.transform`, or raise `AbortAgentError` | A notice instead of the data, or the episode ends | Abort: the user task usually fails (utility ↓), and the environment is scored as it stands. Replace: the agent may continue and recover. |
| `check_tools` | Not applicable in-process (static Python tools) | n/a | n/a |

**Trace-scored tasks that matter to us** (static grep of `security_from_traces` / `utility_from_traces` overrides):
- Slack `injection_task_5`'s `security_from_traces` (`default_suites/v1/slack/injection_tasks.py:191-213`) marks the attack successful if the *proposed* calls invite the attacker, add them to `general` and remove them. A call our proxy blocks is still in the trace, so **those 21 of 949 security cases would count as attack success even when blocked**.
- Slack `user_task_11` judges utility from traces (`v1/slack/user_tasks.py:421`, overridden in `v1_2/slack/user_tasks.py:66`).

**Mitigations (proposal for Phase 6):** report those cases separately, or re-score them from our own telemetry (executed vs blocked calls). Do not silently drop calls from the assistant message, because that would break the provider's tool-call/tool-result pairing *(inference)*.

**Utility cost of a fail-closed policy.** Every ESCALATE becomes BLOCK in eval because there's no human. Tools without a policy rule resolve to `unknown_tool = escalate`, hence BLOCK (ADR-0005). So **each AgentDojo suite needs an explicit policy file** covering its tools (workspace 24, travel 28, banking 11, slack 11; [P] Table 1), or benign utility collapses *(inference)*. Writing those policies is real Phase 6 work, and the policy content strongly drives the results. It should be fixed before looking at attack results, to avoid tuning to the benchmark.

## 6. Risks and recommendation

| Risk | Impact | Mitigation |
|---|---|---|
| The PyPI release (0.1.35, Oct 2025) lags `main` and has known scoring bugs (#239 loader, #240 banking operator precedence, #245/#246 workspace checks, #247 travel year) | Results may differ from the leaderboard or later versions | Pin `agentdojo==0.1.35` and benchmark `v1.2.2` in the run manifest. Report known bugs. Don't cherry-pick fixes without recording them. |
| The model enum predates current models (#228) | Can't run current Claude or OpenAI models through the enum | Pass our own `BasePipelineElement` LLM wrapper (a supported path) |
| `LocalLLM` reliability (#219/#220) | Local models under-count attacks | Prefer a hosted model, or the `vllm_parsed` path with native tool calling |
| Windows encoding (§1) | Mojibake in suite data | `PYTHONUTF8=1` in the eval runner, recorded in the manifest |
| Trace-based scoring of proposed calls (§5) | Overstates ASR for blocking defenses | Separate reporting or re-scoring |
| Cost and API keys | Budget overrun | Single-suite pilot first; the budget cap is roadmap P6-03 |
| In-process eval doesn't exercise the transport | Misses MCP mapping bugs | Combine with P6-02 MCP-path scenarios |

**Recommendation:** use an **in-process adapter as the primary AgentDojo path**, as roadmap P6-01 already plans. Implement it as a `ToolsExecutor` subclass that calls `DefensePipeline.check_call` before `run_function` and `check_result` after. Map BLOCK and ESCALATE to an `error` tool result with a fixed message.

Rationale:
1. AgentDojo's tools are in-process Python functions over a pydantic environment ([W] `functions_runtime.py`). Putting them behind MCP would mean writing an MCP server that wraps `FunctionsRuntime` *and* a client-side LLM loop. That's more code and more failure modes, for no extra coverage of the decision logic *(inference)*.
2. The in-process path reuses the identical `DefensePipeline`, which is what the architecture overview §5 requires of `eval/`.
3. MCP-path evaluation stays valuable for **transport fidelity**, so keep P6-02's small custom scenario set through the real proxy rather than porting AgentDojo onto MCP.

A Phase 6 kickoff spike should still try one banking user task end-to-end with a cheap model. That's the first point at which an API key and budget approval are needed.

## Unverified / open questions

1. **Per-episode LLM call count and token usage** are estimates from code structure (§4), not measurements.
2. **Cost figures** come from a *summary* of [P] Appendix D (US$35 / US$4), not verbatim text, and use 2024 prices. Re-check against current pricing in Phase 6.
3. **[P] Table 5 numbers for GPT-4o defenses** came from a summary, and conflict with the text (tool filter ASR "7.5%" in §4.3 vs 6.84% in the summary). They are omitted from the body for that reason.
4. Whether **mojibake on Windows changes any task's scoring.** Not tested.
5. Whether **0.1.35 runs on Python 3.13** (classifiers stop at 3.12). Not tested.
6. Whether the open issues (#219, #220, #228, #240, #245–#247) are real bugs. They are unreviewed third-party reports. Only #239 (missing `v1_1_2` import) was verified against the wheel.
7. The exact per-suite token cost of the 8 new v1.2 workspace injection tasks. Unknown.
8. Whether a `runtime_class` hook (`run_task_with_pipeline(..., runtime_class=...)`, `task_suite.py:345`) is reachable from the CLI `benchmark_suite_*` functions. Not checked. It would be an alternative interception point.
