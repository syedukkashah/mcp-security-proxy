# S3: Client capability matrix (Claude Code, Codex CLI, Gemini CLI)

- **Task:** P1-06, spike S3 ([phase-1 plan](../plans/phase-1.md) §3). Informs Phase 2 (stdio launch, limits), Phase 4 (elicitation, hooks, session correlation) and Phase 5 (config discovery).
- **Checked:** 2026-11-06.
- **Status:** research only. No agent session was started, and **no real client configuration file was read** (`~/.claude*`, `~/.codex`, `~/.gemini`, `.mcp.json`). Facts come from official docs, public source at pinned tags, and `--help` output.

## Versions anchoring these facts

| Client | Version used | How |
|---|---|---|
| Claude Code | **2.1.318** installed locally (`claude --version` → `2.1.318 (Claude Code)`) | Closed source. Facts from the official docs fetched as markdown on 2026-11-06 (these track the latest release, not necessarily 2.1.318), plus `claude --help`, `claude mcp --help` and `claude mcp add --help`. |
| Codex CLI | **0.163.0** installed locally (`codex --version` → `codex-cli 0.163.0`). The latest GitHub release is `rust-v0.166.0` (2026-10-29). | Docs at `developers.openai.com/codex/*.md`, plus **source at tag `rust-v0.163.0`** (commit `83086188ae06`) in `openai/codex`, plus `codex --help`, `codex mcp --help` and `codex mcp add --help`. |
| Gemini CLI | **Not installed.** Facts anchored to the latest release **v0.67.0** (2026-11-04), commit `dc6602cec4a6`. | Docs and source at that commit in `google-gemini/gemini-cli` |

### Sources

| Tag | Source |
|---|---|
| [CC-mcp] | <https://code.claude.com/docs/en/mcp.md> |
| [CC-hooks] | <https://code.claude.com/docs/en/hooks.md> |
| [CC-env] | <https://code.claude.com/docs/en/env-vars.md> |
| [CC-set] | <https://code.claude.com/docs/en/settings.md> |
| [CX-mcp] | <https://developers.openai.com/codex/mcp.md> |
| [CX-basic] | <https://developers.openai.com/codex/config-basic.md> |
| [CX-adv] | <https://developers.openai.com/codex/config-advanced.md> |
| [CX-ref] | <https://developers.openai.com/codex/config-reference.md> |
| [CX-hooks] | <https://developers.openai.com/codex/hooks.md> |
| [CX-src] | `openai/codex` @ `rust-v0.163.0`. Paths relative to the repo root, e.g. `codex-rs/rmcp-client/src/utils.rs`. |
| [GM-mcp] | `google-gemini/gemini-cli` @ v0.67.0 `docs/tools/mcp-server.md` |
| [GM-conf] | same @ v0.67.0, `docs/reference/configuration.md` |
| [GM-hooks] | same @ v0.67.0, `docs/hooks/reference.md` and `docs/hooks/index.md` |
| [GM-trust] | same @ v0.67.0, `docs/cli/trusted-folders.md` |
| [GM-src] | same @ v0.67.0, `packages/core/src/tools/mcp-client.ts`, `packages/core/src/tools/mcp-tool.ts`, `packages/cli/src/config/settingsSchema.ts` |

Section references such as "§Time limits on MCP tool calls" are the page's own headings.

---

## Claude Code (2.1.318)

### C1. MCP stdio launch

| Aspect | Finding | Source |
|---|---|---|
| Add a server | `claude mcp add [options] <name> -- <command> [args...]`. `-e/--env KEY=value` (repeatable), `-s/--scope local\|user\|project` (default `local`), `-t/--transport stdio\|sse\|http` (default stdio). Everything after `--` goes to the server untouched. | `claude mcp add --help`; [CC-mcp] §Option 3 |
| Config entry keys (stdio) | `command`, `args`, `env`; optional `type`, per-server `timeout` (ms) | [CC-mcp] §Project scope example, §Time limits on MCP tool calls |
| Environment given to the server | Inherits the shell environment by default. Implied by `CLAUDE_CODE_MCP_ALLOWLIST_ENV=1`, which spawns "with only a safe baseline environment plus the server's configured `env`, instead of inheriting your shell environment". `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` strips credentials. | [CC-env] rows `CLAUDE_CODE_MCP_ALLOWLIST_ENV`, `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` |
| Variables Claude Code adds | `CLAUDE_PROJECT_DIR` (the project root, stable across `--add-dir`) and **`CLAUDE_CODE_SESSION_ID`** (see C4) | [CC-mcp] §Option 3; [CC-env] `CLAUDE_CODE_SESSION_ID` |
| Working directory | **Not documented.** The docs tell servers to use `CLAUDE_PROJECT_DIR` "without depending on the working directory". | [CC-mcp] §Option 3 |
| Shutdown | macOS/Linux: SIGINT, then SIGTERM after 100 ms, then SIGKILL after a further 400 ms. **Windows: close the server's stdin, then end the server's process tree if it's still running 300 ms later** (before v2.1.296 it killed the tree at once). | [CC-mcp] §How Claude Code stops a stdio server |
| Session ID to servers | **Yes, as an environment variable:** `CLAUDE_CODE_SESSION_ID`, set in "stdio MCP server subprocesses" | [CC-env] |

Phase 2 implication *(inference)*: on Windows the proxy and its upstream child get ≈300 ms after stdin EOF before the whole process tree is killed. The proxy must treat stdin EOF as an immediate, clean shutdown signal, and must not rely on lengthy cleanup such as a final telemetry flush taking longer than that.

### C2. MCP config files

| Scope | File | Format and keys | Notes |
|---|---|---|---|
| Local (default) | `~/.claude.json`, under `projects["<abs project path>"].mcpServers` | JSON | Private, per project |
| Project | `.mcp.json` at the project root | JSON `{ "mcpServers": { "<name>": { "type"?, "command", "args", "env", … } } }` | Shared through version control. **Needs per-server approval in interactive sessions.** `-p`/SDK sessions load it without asking. Approvals come from `enableAllProjectMcpServers`, `enabledMcpjsonServers` and `disabledMcpjsonServers`, which are ignored when committed in an untrusted folder. |
| User | `~/.claude.json`, top-level `mcpServers` | JSON | All projects |
| Session | `--mcp-config <files or JSON>`; `--strict-mcp-config` = only those | JSON | `claude --help` |
| Other | Plugin-provided servers, claude.ai connectors, managed `managedMcpServers` / `managed-mcp.json` | | Managed paths not read in this spike |

- **Precedence:** "Local scope → Project scope → User scope → Plugin-provided → claude.ai connectors". "The entire server entry from that source is used; **fields are not merged across scopes**". Managed servers rank above all of these (v2.1.259+). [CC-mcp] §Scope hierarchy and precedence.
- **Env expansion:** `${VAR}` and `${VAR:-default}` in `command`, `args`, `env`, `url` and `headers`. An unset variable with no default is left **unexpanded** (with a warning). [CC-mcp] §Environment variable expansion.

Phase 5 implication *(inference)*: when rewriting a user- or local-scoped entry, the same server name may also exist in `.mcp.json`, and the local entry wins. `discover` should show all scopes and which one is effective.

### C3. MCP elicitation

- **Supported.** "Claude Code displays an interactive dialog in the terminal and passes your response back to the server."
  - **Form mode:** a dialog with server-defined fields.
  - **URL mode:** asks whether to open a link, with a URL length cap of about 8,000 characters.

  [CC-mcp] §Respond to MCP elicitation requests.
- **Declared capability:**
  - `elicitation: {form: {}, url: {}}` on connections using protocol revision **2026-07-28**;
  - the same on earlier revisions (**2025-11-25 and older**) for the user's stdio/sse/http/ws servers, from **v2.1.287**;
  - bare `elicitation: {}` (form only) on other connections such as claude.ai connectors.

  [CC-mcp] §Elicitation modes Claude Code declares.
- **Two client runtimes:**
  - **v1** is MCP TS SDK 1.x;
  - **v2** is TS SDK 2.0 and adds revision 2026-07-28. v2 is the default on ≥2.1.232 when feature flags are fetched, and on ≥2.1.274 otherwise in some setups.
  - `MCP_SDK_GENERATION=v1|v2` forces one.

  [CC-mcp] §MCP client runtimes.
- **Caveat for approvals:** an **`Elicitation` hook** can answer `accept` (with `content`), `decline` or `cancel` **without showing a dialog**. The matcher is the MCP server name. [CC-hooks] §Elicitation. A "yes" via elicitation therefore doesn't prove a human answered. In MCP-task context, `elicitation/create` "is served only in interactive terminal sessions" [CC-mcp] §MCP tasks for server authors.
- **Alternative approval channel (Claude Code only):**
  - A tool whose `tools/list` entry has `_meta["anthropic/requiresUserInteraction"]: true` gets Claude Code's **own permission prompt on every call**, even in `bypassPermissions`, with no "don't ask again" option.
  - In `dontAsk` mode the call is **denied**.
  - With `--permission-prompt-tool`, an allow is converted to deny.

  [CC-mcp] §Require approval for a specific tool. Phase 4 could set this on descriptors the policy classifies as ESCALATE *(proposal)*.

### C4. Hooks

- **Prompt hook:** `UserPromptSubmit` "Runs when a prompt is submitted, before Claude processes it" [CC-hooks] §UserPromptSubmit.
- **Payload:** common fields `session_id`, `prompt_id`, `transcript_path`, `cwd`, `scratchpad_dir` (v2.1.257+), `permission_mode`, `hook_event_name`, plus **`prompt`** (and `session_title` if set) [CC-hooks] §Common input fields, §UserPromptSubmit input.
- **Output:** block with `decision: "block"` (or exit code 2). Add context with stdout or `additionalContext`. Default timeout **30 s** for this event (600 s for most others). On timeout the output is discarded and the prompt proceeds unless `onFailure: "block"` is set.
- **Not always user-typed:** `UserPromptSubmit` "also" fires for scheduled tasks and `/loop` iterations, **background subagents reporting back**, and messages from other sessions. Pasted text arrives expanded, wrapped in `<pasted_content …>` markers [CC-hooks] §UserPromptSubmit. Phase 4 must not treat every `prompt` as trusted user intent, because a subagent report could carry injected content *(inference)*.
- **Configuration:**
  - `hooks` in `~/.claude/settings.json` (user), `.claude/settings.json` (project, committable), `.claude/settings.local.json`, managed policy, plugins, and skill/subagent frontmatter.
  - Hook entries **merge** across levels.
  - Settings precedence: managed > `--settings` > project local > shared project > user. Lists merge.

  [CC-hooks] §Hook locations; [CC-set] §Settings precedence.
- **Session correlation with the MCP server (key for Phase 4): yes, with documented drift cases.** [CC-env] `CLAUDE_CODE_SESSION_ID`:
  - It is set "in … hook command subprocesses, and stdio MCP server subprocesses. For Bash, PowerShell, and hooks this **matches the `session_id` field in the hook JSON input** and is updated on `/clear`."
  - "An MCP server subprocess **retains the ID it was spawned with**."
  - "On `--resume <session-id>` it receives the resumed ID, matching hooks and Bash."
  - "On `--continue` or `--resume` without an explicit ID **it may receive the initial startup ID instead**."
  - **Consequence:** after `/clear`, or with `--continue`, a hook's `session_id` may no longer equal the proxy's `CLAUDE_CODE_SESSION_ID`. In that case the proxy must find no intent rather than guess (G4/G5).
  - The proxy is itself the stdio server, so it reads `CLAUDE_CODE_SESSION_ID` from its own environment at start *(inference)*.

### C5. Result size and timeouts

- **Output tokens:**
  - a warning above 10,000 tokens;
  - default max **25,000 tokens** (`MAX_MCP_OUTPUT_TOKENS`);
  - a text result over **50,000 characters** (or a tool's `_meta["anthropic/maxResultSizeChars"]`, ceiling 500,000) is **saved to a file**, and the conversation gets the file path instead;
  - `isError` text over about 11,000 characters keeps only the first and last 5,000.

  [CC-mcp] §MCP output limits and warnings. Implication: content past these limits reaches the model only by being read later through a file-read tool, which is outside the proxy *(inference)*. The proxy must therefore inspect the **full** result, not a truncated view.
- **Timeouts:**
  - per-server `timeout` (ms; values <1000 are ignored) or `MCP_TOOL_TIMEOUT` (default ≈**28 hours** when unset);
  - idle timeout with no response or progress: **30 min for stdio** (5 min for remote), via `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`;
  - a main-conversation call still running after **2 minutes moves to a background task**;
  - startup: `MCP_TIMEOUT`, "Timeout in milliseconds for MCP server startup (default: 30000, or 30 seconds)" ([CC-env]).

  [CC-mcp] §Time limits on MCP tool calls, §Automatic backgrounding. Phase 4 implication *(inference)*: an approval wait over 2 min would run while the agent continues in the background.

### C6. Other security-relevant behavior

- **`list_changed`:** supported. Interactive sessions re-fetch tools, prompts and resources. `-p`/SDK sessions refresh only tools [CC-mcp] §Dynamic tool updates.
- **Roots:** `roots/list` is answered with the launch directory plus `--add-dir` directories, and `notifications/roots/list_changed` is sent when that set changes [CC-mcp] §Option 3.
- **Annotations:**
  - `readOnlyHint` lets calls run in parallel and makes them safe to retry;
  - `idempotentHint` allows one retry on a new connection (HTTP and connectors).

  [CC-mcp] §Mark tools that are safe to call twice. No documentation was found on displaying `title`/`destructiveHint` to the user.
- **Naming:** tools appear to hooks as `mcp__<server>__<tool>` [CC-hooks] §Match MCP tools. Tool names over 128 characters are handled specially [CC-mcp] §Tools with names longer than 128 characters (section not read in detail).

---

## Codex CLI (0.163.0)

### X1. MCP stdio launch

| Aspect | Finding | Source |
|---|---|---|
| Add a server | `codex mcp add <NAME> [--env KEY=VALUE] -- <COMMAND>...` (`--url` for streamable HTTP) | `codex mcp add --help` |
| Config keys | `[mcp_servers.<name>]`: `command` (required), `args`, `env` (map), `env_vars` (names to forward), `cwd`, `startup_timeout_sec` (default 10), `tool_timeout_sec` (default 60), `enabled`, `required`, `enabled_tools`, `disabled_tools`, `default_tools_approval_mode` (`auto`/`prompt`/`writes`/`approve`), `tools.<tool>.approval_mode`, `tools.<tool>.output_token_limit` | [CX-mcp] §Configure with config.toml; [CX-ref] |
| Environment given to the server | **A whitelist, not the full shell env.** `create_env_for_mcp_server` includes only `DEFAULT_ENV_VARS`, plus `env_vars`, plus configured `env`, plus custom-CA variables. It removes `NON_INHERITABLE_ENV_VARS`. Unix list: `HOME, LOGNAME, PATH, SHELL, USER, __CF_USER_TEXT_ENCODING, LANG, LC_ALL, TERM, TMPDIR, TZ`. Windows uses `WINDOWS_CORE_ENV_VARS`: `PATH, PATHEXT, SHELL, COMSPEC, SYSTEMROOT, WINDIR, SYSTEMDRIVE, USERNAME, USERDOMAIN, USERPROFILE, HOMEDRIVE, HOMEPATH, PROGRAMFILES, PROGRAMFILES(X86), PROGRAMW6432, PROGRAMDATA, LOCALAPPDATA, APPDATA, TEMP, TMP, TMPDIR, POWERSHELL, PWSH`. | [CX-src] `codex-rs/rmcp-client/src/utils.rs:16-58, 163-179`; `codex-rs/protocol/src/shell_environment.rs:6-23, 184-212` |
| Working directory | Configured `cwd`, else a `fallback_cwd`, documented as "the caller's runtime working directory" | [CX-src] `codex-rs/rmcp-client/src/stdio_server_launcher.rs:189-195, 277-283` |
| Process handling | Spawned with `ProcessMode::NewGroup`. On Windows, inside a Job Object (`JobObject::create_without_breakaway`). | same file `:283-300` |
| Session ID to servers | **Not in the environment** (no session or thread variable is added in `create_env_for_mcp_server`). **Yes, in each `tools/call` request's `_meta`:** `threadId` and `sessionId` (plus `windowId`/`itemId` when present). See X4. | [CX-src] `codex-rs/core/src/mcp_tool_call.rs:521-533, 1238-1240`, `with_mcp_tool_call_ids_meta` |

Phase 2/5 implication *(inference)*: a proxy launched by Codex will **not** see the user's shell environment, e.g. API keys the upstream server needs, unless the rewritten entry keeps the original `env`/`env_vars`. `protect` must carry them over unchanged.

### X2. MCP config files

- **Files:** `~/.codex/config.toml` (user; `CODEX_HOME` overrides `~/.codex`) and **project `.codex/config.toml`, loaded only for trusted projects**. Profiles live in `~/.codex/<name>.config.toml` (`--profile`). There's also cloud-managed config and `/etc/codex/config.toml` on Unix [CX-basic] §Configuration precedence; [CX-adv] §Config and state locations, §Project config files.
- **Precedence**, highest first:
  1. CLI flags and `-c/--config` overrides;
  2. project `.codex/config.toml`, from the project root down to the cwd ("closest wins; trusted projects only");
  3. profile file;
  4. user config;
  5. cloud-managed defaults;
  6. system config;
  7. built-in defaults.

  [CX-basic].
- **Format:** TOML, `[mcp_servers.<name>]` tables (example in [CX-mcp] §config.toml examples). `--strict-config` errors on unknown fields (`codex --help`).
- **Merge semantics for `mcp_servers`** across layers (whole-table replace vs per-key merge): not stated in the docs read. Open question.

### X3. MCP elicitation

- **Supported, with policy-dependent automatic answers.** Everything below comes from **source inspection** of [CX-src] at `rust-v0.163.0` (module doc of `codex-rs/codex-mcp/src/elicitation.rs`: "decides whether the request can be automatically accepted, must be declined by policy, or should be surfaced"). **No live Codex behavior test was run.** *(Corrected after review finding N1; see the worklog §4.)*
- **Handler order.** The elicitation handler (`elicitation.rs`, closure starting at [L442](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L442)) checks these in order; the **first** match returns:
  1. **User-verification** requests: cancelled unless the host enabled that route, otherwise routed separately ([L452-L482](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L452-L482)).
  2. **Router `auto_deny` flag set** → `Decline` ([L483-L489](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L483-L489)). It's a runtime switch (`McpRuntime::set_elicitations_auto_deny`, [`runtime.rs` L594-L596](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/runtime.rs#L594-L596)).
  3. **Tool-suggestion approval kind** in `_meta` → `Decline` ([L491-L502](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L491-L502)).
  4. **No authority**, or **no permission profile for the server** → `Decline` ([L504-L525](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L504-L525)).
  5. **Server-requested strict auto-review** (`_meta` strict-auto-review key = `true`) → only an `auto_review` reviewer's accept-with-`{}` or decline/cancel is honored; anything else declines ([L527-L575](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L527-L575)).
  6. **Auto-accept of empty-schema forms.** `permission_prompt_is_auto_approved` is computed with `McpPermissionPromptAutoApproveContext::default()` ([L577-L581](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L577-L581)). If it is true **and** the request is an MCP form whose `requested_schema.properties` is **empty** (`can_auto_accept_elicitation`, [L725-L739](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L725-L739)), Codex returns **`Accept` with `{}`** without asking ([L582-L588](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L582-L588)). **This runs before the policy rejection in step 8.**
  7. **Full-access form surfacing.** `should_surface_form_in_full_access` is true only when **all** of these hold ([L590-L611](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L590-L611)):
     - the router's `full_access_form_input_enabled` runtime flag is set (`McpRuntime::enable_full_access_form_input`, [`runtime.rs` L598-L600](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/runtime.rs#L598-L600));
     - `permission_prompt_is_auto_approved` is true;
     - the request has no approval-kind `_meta`;
     - it is a form with a **non-empty** schema.

     When true, steps 8–9 are skipped and the form goes to the user.
  8. **Policy rejection** (only when step 7 is false): `elicitation_is_rejected_by_policy` declines for `approval_policy = never`, and for a granular policy with `mcp_elicitations = false` ([L613-L620](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L613-L620); predicate [L714-L721](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L714-L721)). Docs: "When `true`, MCP elicitation prompts are allowed to surface instead of being auto-rejected" [CX-ref] `approval_policy.granular.mcp_elicitations`.
  9. **Reviewer** (only when step 7 is false): a configured reviewer (e.g. `approvals_reviewer = "auto_review"`, [CX-adv] §Approval policies) may return any response before the user sees the form ([L622-L631](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L622-L631)).
  10. **Otherwise** the form or URL request goes to the user interface. Other MCP elicitation variants are declined ([L634-L697](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/elicitation.rs#L634-L697)).
- **The auto-approve predicate on this path.** `mcp_permission_prompt_is_auto_approved` ([`mcp/mod.rs` L91-L110](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/mcp/mod.rs#L91-L110)) has three branches:
  - It returns true when `context.tool_approval_mode == Some(Approve)`. But the elicitation call passes the **derived default context** ([L112-L115](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-mcp/src/mcp/mod.rs#L112-L115)), whose `tool_approval_mode` is `None`. So a tool's `approve` approval mode is **not** what triggers elicitation auto-accept.
  - It returns false whenever `approval_policy != Never`.
  - With `Never`, it returns true for a `Disabled` or `External` permission profile, or a `Managed` one with full-disk write access.
- **Outcomes by case** (MCP form elicitations, assuming steps 1–5 don't apply):

  | Approval policy and sandbox | Empty schema | Non-empty schema |
  |---|---|---|
  | `never` + full access (Disabled / External / full-disk write) | **Accept `{}`, no prompt** (step 6) | Surfaced to the user if the full-access form-input flag is set (step 7). Otherwise **Decline** (step 8). |
  | `never` + restricted sandbox | Decline (step 8) | Decline (step 8) |
  | `on-request` / `unless-trusted` | Reviewer may answer (step 9), else shown to the user | Same |
  | granular with `mcp_elicitations = false` | Decline (step 8) | Decline (step 8) |
  | granular with `mcp_elicitations = true` | Reviewer may answer, else shown to the user | Same |

  The granular rows assume the predicate is false, which it is for any policy other than `Never`.
- **What turns the runtime flags on (partly traced).**
  - `auto_deny` is set from `Session::set_app_server_client_info(..., mcp_elicitations_auto_deny)` ([`core/src/session/mod.rs` L2130-L2146](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/core/src/session/mod.rs#L2130-L2146)), so it is tied to app-server client info. Which clients pass `true`, and whether the plain TUI ever does, was **not traced**.
  - `full_access_form_input_enabled`: that file at the tag has **no call** to `enable_full_access_form_input`. Its callers were **not traced**, so whether the flag is on in a normal CLI session is unknown.
- **Form types:** MCP standard form elicitation. The app-server protocol has schema types for string, number, boolean, enum, multi-select and titled enums (`codex-rs/app-server-protocol/schema/typescript/v2/McpElicitation*.ts`). URL-mode support for third-party servers was not confirmed.
- **Spec revision:** not determined. Test servers named `test_mcp_2026_stdio_server.rs` exist under `rmcp-client/src/bin/`.
- **UI:** surfaced as a Codex protocol event to the TUI. The exact rendering was not inspected.

Phase 4 implications (from the source inspection above, not a live test):
- An `ElicitationApprover` must use a schema with at least one **required** field that the user must set explicitly (e.g. an enum `approve`/`deny`), and must treat `accept` with missing or invalid content as deny.
- An empty "confirm" form is **auto-accepted** under `never` + full access (step 6).
- A non-empty form is never auto-*accepted* by this handler, but it can still be answered by a reviewer (step 9) or declined by policy (step 8).
- **An `accept` therefore does not prove that a human approved.** Declines and cancels must map to BLOCK (E3).

### X4. Hooks

- **Prompt hook:** `UserPromptSubmit`. Fields: common `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`, `permission_mode`, plus `turn_id` and **`prompt`**. Block with `decision: "block"` or exit code 2. Add context with `additionalContext` or plain stdout [CX-hooks] §Common input fields, §UserPromptSubmit.
- **Configuration:**
  - `hooks.json` or inline `[hooks]` next to each config layer: `~/.codex/hooks.json`, `~/.codex/config.toml`, `<repo>/.codex/hooks.json`, `<repo>/.codex/config.toml`;
  - all sources load (higher layers don't replace lower ones);
  - project hooks load only in trusted projects.

  [CX-hooks] §Where Codex looks for hooks.
- **Trust:** a non-managed hook runs only after the user reviews and trusts its exact definition hash in `/hooks` (or `--dangerously-bypass-hook-trust`) [CX-hooks] §Review and trust hooks.
- **Defaults:** timeout 600 s for most events (seconds unit) [CX-hooks] §Config shape. Hooks are on by default; turn them off with `[features] hooks = false` [CX-hooks] §Turn hooks off.
- **Session correlation with the MCP server: yes, per call, from source (not documented).**
  - Hook input `session_id` is `sess.session_id()` (`codex-rs/core/src/hook_runtime.rs:156` and the other call sites; `codex-rs/hooks/src/events/user_prompt_submit.rs:25, 84`).
  - The same `sess.session_id()` is sent as `_meta.sessionId` on every `tools/call` (`codex-rs/core/src/mcp_tool_call.rs:528-533`).
  - A proxy acting as the MCP server can therefore match the hook's `session_id` to `params._meta.sessionId` on each call.
  - Caveats: this is an undocumented implementation detail at 0.163.0, and "Subagent hooks use the parent session id" [CX-hooks]. What `_meta.sessionId` a subagent's MCP calls carry was not checked.

### X5. Result size and timeouts

- **Tool timeout:** `tool_timeout_sec` default **60 s**. Startup timeout `startup_timeout_sec` default **10 s**. `mcp_optional_startup_grace_ms` default 1000 [CX-mcp] §Other configuration options. Implication: a proxy approval wait must fit inside the 60 s default, or the entry needs a raised `tool_timeout_sec` *(inference)*.
- **Output:**
  - `tools.<tool>.output_token_limit` "overrides the model's default output truncation budget for that tool";
  - `tool_output_token_limit` is the "token budget for storing individual tool/function outputs in history" [CX-ref];
  - the default comes from model metadata; the fallback for unknown models is `TruncationPolicyConfig::bytes(10_000)` (`codex-rs/models-manager/src/model_info.rs:126`).

  Per-model defaults for known models were not checked.

### X6. Other security-relevant behavior

- **Annotations:** approval mode `writes` "prompts for tools that aren't marked read-only" [CX-mcp]. `readOnlyHint`, `destructiveHint` and `openWorldHint` are read into approval metadata (`mcp_tool_call.rs:406-434, 1545-1547`).
- **Untrusted connector `_meta` keys** are stripped from tool definitions (`codex-rs/codex-mcp/src/rmcp_client.rs:110, 867-874`).
- **Server instructions** (`initialize.instructions`) are read and used as server-wide guidance [CX-mcp] §Supported MCP features. This is another channel for untrusted metadata the proxy may want to inspect *(inference)*.
- **`list_changed` and roots:** not found in the files read. Unverified.
- **Tool naming in hooks:** `mcp__<server>__<tool>` [CX-hooks] §Matcher patterns.

---

## Gemini CLI (v0.67.0, not installed)

### G1. MCP stdio launch

| Aspect | Finding | Source |
|---|---|---|
| Config keys | `mcpServers.<name>`: `command` or `url` or `httpUrl` (precedence `httpUrl` > `url` > `command`), `args`, `env`, `cwd`, `timeout` (ms, **default 600,000**), `trust` (bypass all confirmations), `includeTools`, `excludeTools` | [GM-mcp] §Configuration properties; [GM-conf] §mcpServers |
| Global `mcp` | `mcp.serverCommand`, `mcp.allowed`, `mcp.excluded` | [GM-mcp] §Global MCP settings |
| Environment given to the server | The process env, **sanitized**: variables matching `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*KEY*`, `*AUTH*`, `*CREDENTIAL*`, plus core keys, are redacted. Then `GEMINI_CLI=<value>` and extension env are added, and configured `env` is applied (with `$VAR`/`${VAR}`/`%VAR%` expansion; undefined → empty string). "Dangerous" variable overrides are blocked. | [GM-mcp] §Security and environment sanitization; [GM-src] `mcp-client.ts:2382-2432`; `GEMINI_CLI` constant in `packages/core/src/services/shellExecutionService.ts:59` |
| Working directory | `cwd` from config, passed to the SDK `StdioClientTransport`. If unset, presumably inherits Gemini's cwd *(inference; SDK default not checked)*. | [GM-src] `mcp-client.ts:2425-2430` |
| Trust gate | Stdio servers are refused in untrusted folders: "uses stdio transport but current folder is not trusted. Use 'gemini trust' to enable it." | [GM-src] `mcp-client.ts:2382-2386`; [GM-trust] "MCP servers do not connect" |
| Session ID to servers | **Not found.** `GEMINI_SESSION_ID` appears only in the hook runner. The MCP env is built without it, and no `_meta` session field was found in `mcp-tool.ts`. | `gh` code search for `GEMINI_SESSION_ID` (hits: `docs/hooks/index.md`, `packages/core/src/hooks/hookRunner.ts`, its test); [GM-src] |

### G2. MCP config files

- **Files:**

  | Scope | Linux | Windows | macOS |
  |---|---|---|---|
  | System defaults | `/etc/gemini-cli/system-defaults.json` | `C:\ProgramData\gemini-cli\system-defaults.json` | `/Library/Application Support/GeminiCli/system-defaults.json` |
  | User | `~/.gemini/settings.json` | same | same |
  | Project | `.gemini/settings.json` at the project root | same | same |
  | System override | `/etc/gemini-cli/settings.json` | `C:\ProgramData\gemini-cli\settings.json` | `/Library/Application Support/GeminiCli/settings.json` |

  Paths can be overridden by `GEMINI_CLI_SYSTEM_DEFAULTS_PATH` / `GEMINI_CLI_SYSTEM_SETTINGS_PATH` [GM-conf] §Settings files.
- **Precedence**, lowest to highest: defaults → system defaults → user → project → system settings → environment variables → CLI args [GM-conf] §Configuration layers.
- **Format:** JSON with a nested structure. The schema is at `schemas/settings.schema.json`.
- **`mcpServers` merge:** `mergeStrategy: MergeStrategy.SHALLOW_MERGE` ([GM-src] `settingsSchema.ts:161-173`), so server names from all files are combined. That a same-named entry is replaced as a whole by the higher layer is an *inference* from "shallow".
- The docs also mention an `mcp_config.json` "if configuring standard MCP clients or remote skills" [GM-mcp] §Explicit overrides. Its role and location were not investigated.

### G3. MCP elicitation

- **Not supported in v0.67.0.**
  - The client registers only `roots: { listChanged: true }` as a capability ([GM-src] `mcp-client.ts:1880-1884`), and the file contains no elicitation handler (zero "elicit" matches in `mcp-client.ts`/`mcp-tool.ts`).
  - Issue #28074 "MCP client advertises no elicitation capability (only `roots`)" was closed as **not_planned** (2026-09-06).
  - PR #28089 "feat(core): implement MCP elicitation (form + url) capability" was **closed unmerged** (2026-07-07).
- **Consequence:** on Gemini CLI, `ESCALATE` cannot be answered in-band, so it fails closed to `BLOCK` (E3).

### G4. Hooks

- **Prompt hook:** **`BeforeAgent`**, which "Fires after a user submits a prompt, but before the agent begins planning". Input `prompt`. Output `hookSpecificOutput.additionalContext`, `decision: "deny"` (discards the message), `continue: false`, or exit code 2 [GM-hooks] reference §BeforeAgent.
- **Common input:** `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp` [GM-hooks] reference §Base input schema.
- **Environment variables for hooks:** `GEMINI_PROJECT_DIR`, **`GEMINI_SESSION_ID`**, and `CLAUDE_PROJECT_DIR` (alias) [GM-hooks] index §Environment variables.
- **Configuration:** a `hooks` object in `settings.json` (same file layers as G2). Only `type: "command"`. Default timeout 60,000 ms [GM-hooks] reference §Configuration schema.
- **Project hooks** are fingerprinted: a changed name or command is treated as a new, untrusted hook [GM-hooks] index (lines 154-156).
- **Session correlation with the MCP server: no verified mechanism.** The hook gets `session_id`/`GEMINI_SESSION_ID`, but the MCP server gets neither (G1). Per roadmap P4-02, intent must be **ignored** for Gemini unless a mechanism is found later.

### G5. Result size and timeouts

- **Timeout:** per-server `timeout` default **600,000 ms (10 min)** [GM-mcp].
- **Truncation:**
  - `tools.truncateToolOutputThreshold` default **40,000** characters ("Maximum characters to show when truncating large tool outputs");
  - `contextManagement.tools.distillation.maxOutputTokens` default 10,000;
  - `summarizationThresholdTokens` default 20,000 ("Threshold above which truncated tool outputs will be summarized by an LLM").

  [GM-conf] §tools, §contextManagement.

### G6. Other security-relevant behavior

- **Tool naming:**
  - every MCP tool is renamed `mcp_{serverName}_{toolName}`;
  - names are sanitized to `[A-Za-z0-9_.:-]` and truncated past 63 characters;
  - **underscores in server names break policy parsing** ("can cause wildcard rules and security policies to fail silently").

  [GM-mcp] §Tool naming and namespaces. Phase 5 implication: `protect` should not introduce `_` into server aliases.
- **Schemas** are rewritten (`$schema` and `additionalProperties` removed, `anyOf` defaults removed) [GM-mcp] §Schema processing. Pinning fingerprints must be computed on what the *upstream* sends, not on what the client shows *(inference)*.
- **`list_changed`:** handled for tools, resources and prompts, "Listening anyway for robustness" even if not declared ([GM-src] `mcp-client.ts:404-466`).
- **Roots:** declared with `listChanged: true`. `roots/list` returns the workspace directories ([GM-src] `mcp-client.ts:1880-1903`).
- **Annotations:** stored on `DiscoveredMCPTool` (`toolAnnotations`, [GM-src] `mcp-tool.ts:518-548`). How they're displayed was not checked.
- **Confirmation:** per-server `trust: true` bypasses confirmation. Otherwise the user can choose "Proceed once / Always allow this tool / Always allow this server / Cancel" [GM-mcp] §Confirmation process.

---

## Cross-client summary

| Question | Claude Code | Codex CLI | Gemini CLI |
|---|---|---|---|
| Server env | Full shell env (opt-in allowlist or scrub) | **Whitelist** + `env_vars` + `env` | Sanitized env (secret-like names redacted) + `env` |
| Server cwd | Not documented; `CLAUDE_PROJECT_DIR` given | `cwd` or the caller's cwd | `cwd`, else (inference) the CLI's cwd |
| MCP config | `~/.claude.json` (user/local), `.mcp.json` (project, approval needed) | `~/.codex/config.toml`, `.codex/config.toml` (trusted) | `~/.gemini/settings.json`, `.gemini/settings.json`, system files |
| Cross-scope merge | No field merge; highest scope wins per name | Not documented | `SHALLOW_MERGE` |
| Elicitation | Yes: form + URL (spec 2025-11-25 / 2026-07-28); **hook can auto-answer** | Yes: form. Source inspection at `rust-v0.163.0` (X3): under `never` + full access, **empty-schema forms are auto-accepted** before the policy check, and non-empty forms are surfaced only if a runtime flag is set, else declined. `never` + restricted sandbox, or granular `mcp_elicitations = false`: declined. Otherwise a reviewer may answer. **Acceptance doesn't prove a human approved.** | **No** |
| Prompt hook | `UserPromptSubmit` (also fires for non-typed prompts) | `UserPromptSubmit` | `BeforeAgent` |
| Hook ↔ MCP session link | `CLAUDE_CODE_SESSION_ID` env in server == hook `session_id` (drifts after `/clear` / `--continue`) | `_meta.sessionId` on each `tools/call` == hook `session_id` (source, undocumented) | None found |
| Tool-call timeout default | ≈28 h wall clock; 30 min idle (stdio); backgrounded after 2 min | 60 s | 10 min |
| Result limits | 25k tokens / 50k chars → saved to file | Model truncation budget (fallback 10,000 bytes) | 40,000 chars shown; summarized above 20k tokens |
| `list_changed` | Yes | Not verified | Yes |
| Roots | Yes | Not verified | Yes |

## Unverified / open questions

1. **Claude Code stdio server working directory.** Not documented. Needs an observation with a fixture server (Phase 2).
2. **Claude Code:** whether `CLAUDE_CODE_SESSION_ID` has a minimum version. The [CC-env] row states none.
3. **Claude Code `managed-mcp.json` paths.** Not read.
4. **Codex `mcp_servers` merge semantics** across config layers. Not documented in pages read.
5. **Codex `_meta.sessionId`** is undocumented. Re-verify at Phase 4 kickoff against the then-current tag, and check what subagent MCP calls carry.
6. **Codex elicitation URL mode and spec revision**, and how the TUI renders forms. Not checked.
   Also not traced: which callers set the elicitation `auto_deny` flag to `true`, and which enable `full_access_form_input_enabled` (X3). The X3 handler order is from **source inspection only**; no live Codex session confirmed it.
7. **Codex `list_changed` and roots handling.** Not found in files read.
8. **Gemini CLI** facts come from the v0.67.0 source and docs, **not an installed binary**. Behavior on Windows (e.g. `%VAR%` expansion, cwd) is untested.
9. **Gemini `mcp_config.json`.** Its role and location are unclear.
10. **Annotation display** (`title`, `destructiveHint`) in all three UIs. Not verified.
11. All Claude Code doc facts are from the **live docs on 2026-11-06**, which may describe features newer than 2.1.318 where the docs give a version floor. The highest version floor in the [CC-mcp]/[CC-hooks] pages is v2.1.309, which is ≤ the installed 2.1.318.
