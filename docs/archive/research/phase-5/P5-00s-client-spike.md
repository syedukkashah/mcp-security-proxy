# P5-00s: client behaviour spike (Phase 5 kickoff)

Date: 2026-11-29. Orchestrator with the owner at the keyboard. Windows 11, Claude Code 2.1.332,
Codex CLI 0.163.0; Gemini CLI not installed (source only). Every client run used throwaway
directories with `USERPROFILE`, `HOME`, `APPDATA`, `LOCALAPPDATA` (and `CODEX_HOME` or
`CLAUDE_CONFIG_DIR`) pointed at them. The owner's real `~/.claude.json` and
`~/.codex/config.toml` were never opened; their modification times were unchanged afterwards.
Answers the "not verified" list of the [Phase 5 plan](../../plans/phase-5.md) (approval record)
and checks facts 13-17.

## Results

| # | Question | Result | Method |
|---|---|---|---|
| 1 | Does `CLAUDE_CONFIG_DIR` move `.claude.json`? | **Yes**: `$CLAUDE_CONFIG_DIR/.claude.json`; without it, `<home>/.claude.json`. Claude keeps its own copies in `<config dir>/backups/`. | `claude mcp add` per scope |
| 2 | Claude Code JSON format; round trip | `JSON.stringify(d, null, 2)`: 2-space indent, LF, **no trailing newline**, non-ASCII unescaped. Both `.claude.json` and `.mcp.json` re-serialise byte-identically with `json.dumps(d, indent=2, ensure_ascii=False)`. Local-scope project keys use forward slashes (`C:/Users/...`). Entries carry `"type": "stdio"` and `"env": {}`. | inspected output |
| 3 | Does changing a project server's args trigger Claude's approval again? | **Yes** (owner observed). | interactive |
| 4 | Does a running Claude Code overwrite an outside edit of `.claude.json`? | **No, in one trial**: a server added while Claude ran was still present after further use and exit. | interactive |
| 5 | Codex `CODEX_HOME`; trusted project loading | `CODEX_HOME` honoured. A project `.codex/config.toml` is ignored until the user file has `[projects.'<native Windows path>'] trust_level = "trusted"`; then it loads. | `codex mcp add/list` |
| 6 | **Codex merge across layers** | **Field by field.** A project `[mcp_servers.gh]` setting only `command` kept the user layer's `args` and `env`. Contradicts the plan's assumption that entries are whole units per scope. | `codex mcp list` |
| 7 | Codex TOML format | `codex mcp add` writes literal strings for backslashes and quotes, and **drops every comment** (whole-line and inline) when it rewrites the file. `tomlkit` round-trips Codex's output byte-identically. | inspected output |
| 8 | Windows `.cmd` upstream through `run` | **Works** as a full path with spaces, as a bare name on `PATH`, and as `cmd /c <name>` (fixture `benign.py` behind a `.cmd`, tools listed). | SDK client through the proxy |
| 9 | Does `approve` find a proxy started by the client? | **Claude Code: yes** (owner observed). **Codex: not run** (no credentials at the keyboard). From source (`openai/codex` `8b2a4a4`, `rmcp-client/src/utils.rs`, `protocol/src/shell_environment.rs`): on Windows Codex forwards `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`; on POSIX only `HOME`, `PATH`, `USER`, `LANG`, `TERM`, `TMPDIR`, `TZ` and a few others, **no `XDG_*`**, plus `env_vars`/`env` from the entry. | interactive; source |
| 10 | Gemini `settings.json` (source, `google-gemini/gemini-cli` `60f8082`) | Read with `strip-json-comments` (**comments allowed**), written with a format-preserving comment-JSON updater. User file `<GEMINI_CLI_HOME or home>/.gemini/settings.json`. System `GEMINI_CLI_SYSTEM_SETTINGS_PATH`, else `C:\ProgramData\gemini-cli\settings.json`, `/Library/Application Support/GeminiCli/settings.json`, `/etc/gemini-cli/settings.json`; system defaults `GEMINI_CLI_SYSTEM_DEFAULTS_PATH`. `mcpServers` merge strategy `SHALLOW_MERGE`. | source |

Side observation: Codex's background server fails when `CODEX_HOME` is a long path (Unix
socket name over `SUN_LEN`); `--no-daemon` avoids it. Not relevant to the proxy.

## Consequences for the plan

- **D1 (owner, 2026-11-29): list, never wrap.** Row 6: wrapping one layer of a Codex server
  defined in several layers can combine a project `command` with the user layer's wrapped
  `args`. Such entries are `not-supported` with the new reason `merged_layers`.
- **D2 (owner, 2026-11-29): approved as proposed.** Row 9. `approve` is not affected: approval
  endpoint records live under `tempfile.gettempdir()` (`escalation/discovery.py`), and Codex
  forwards `TMPDIR`, `TEMP` and `TMP`. What differs on POSIX with `XDG_STATE_HOME` set is the
  proxy's state directory (events, pins, inspections, intent store): a Codex-started proxy uses
  `~/.local/state/mcp-security-proxy`, the user's shell uses `$XDG_STATE_HOME/...`. The
  owner asked that the proxy detect this on its own, without manual steps. Proposal: `status`
  reads events from both the environment's state directory and the default one under `HOME`
  when they differ, and says which; `protect` keeps changing only `command` and `args`.
  Residual: pins and inspections may be kept twice (two first sightings), which never relaxes
  a decision. The default policy path is already avoided by an absolute `--policy` (plan 4.4).
- **D3 (owner, 2026-11-29): keep.** Row 10: under plan 4.8 (strict JSON), a Gemini file with
  comments is listed as `not_round_trippable` and never written. A comment-preserving editor
  is a follow-up.
- No design change: rows 1, 2, 5 and 8 fit the plan. Locations must honour
  `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME` and the two Gemini system variables, and
  the P5-04a guard must isolate all of them. Row 3 means `protect` must tell the user that
  Claude Code will ask to approve a wrapped project server again; row 7 goes in the docs
  (Codex itself may remove comments later). Row 4 does not remove the "close Claude Code
  first" step or drift detection: one trial is not a guarantee.
- Still open for the G5 manual check: `approve` with a Codex-started proxy, on Windows and on
  Linux with `XDG_STATE_HOME` set (expected to work, from source).
