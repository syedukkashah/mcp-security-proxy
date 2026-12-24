# Phase 5 plan: MCP configuration discovery and consented onboarding (capability F)

> **Status: closed at gate G5, 2026-11-30** (owner: "Check done, G5 approved"). Revision 2, 2026-11-29 (adds Claude Desktop; see
> [revision 2](#revision-2-2026-11-29)). Revision 1, 2026-11-28. `APPROVED: PHASE 5.` was given on
> 2026-11-29 with every section 12 recommendation accepted, and the worker models set per task
> (section 5). Phase 4 closed at gate G4 the same day, so the Q15 condition is met and every
> task may start in the order of section 6.

Base: `fb2a26e` (`main`, Phase 4 pull requests merged through #94). Sources: brief §3 F1-F7,
§2, §7; roadmap Phase 5; [S3](../research/S3-client-capabilities.md) C1-C2, X1-X2, G1-G2, G6;
[PX-01](../research/PX-01-product-ux-proposal.md) (signed off 2026-11-15);
[PX-02](../research/PX-02-detection-quality-proposal.md) R3; [Phase 4 plan](phase-4.md) §9,
§10 and §12 Q4; ADR-0005, -0011, -0012, -0015.

Contents: 1 Objective · 2 Facts · 3 Architecture · 4 Decisions explained · 5 Work and owners ·
6 Execution order · 7 Exit criteria · 8 Risks and residual risk · 9 Out of scope ·
10 Follow-ups · 11 Brief amendments · 12 Owner questions.

## 1. Objective

- **F (onboarding).** Four commands:
  - `discover` is read-only. It lists every MCP server it can see in the supported client
    configurations, with secrets masked.
  - `protect` is the guided flow. It lists servers per client, asks about each one, shows the
    exact change and the starter policy, makes backups, writes, then prints what is protected
    and the command that undoes it.
  - `restore` undoes `protect`.
  - `status` is read-only. It shows what is protected, what has drifted, and what was blocked.
- A configuration file is never written without a per-server "yes" typed in an interactive
  terminal (F7).

Until a person runs `protect`, nothing changes: the proxy behaves exactly as at the end of
Phase 4, and no client configuration is written.

## 2. Verified facts that shape the design

From the repository (checked on `fb2a26e`):

1. `discover`, `protect` and `restore` are stubs that exit 3 (`cli.py`, `_STUB_COMMANDS`;
   `tests/unit/test_cli.py`). `approve` and `mode` show how to keep `cli.py` small: `main()`
   hands them to `escalation/ui.py`, whose `add_parsers` registers them.
2. `run` takes `--server-id`, which must fully match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`
   (`core/identifiers.py`). `--policy` defaults to
   `platformdirs.user_config_path("mcp-security-proxy") / "policy.toml"`. `--mode` defaults to
   `deterministic`. Everything after `--` is the upstream command.
3. Upstreams are stdio only (`transport/upstream.py`, `stdio_connector`). The proxy passes its
   own environment and working directory to the upstream. So an entry that uses `url`,
   `httpUrl` or an HTTP/SSE transport cannot be wrapped, and the client's `env`, `env_vars`
   and `cwd` for the proxy reach the upstream unchanged.
4. Without a policy file, `run` exits 2. With a policy and no matching rule, `unknown_tool`
   defaults to `escalate` (`policy/model.py`). Without `[approval]`, every `ESCALATE` is
   blocked. ADR-0005: "a fresh install blocks everything".
5. `[approval] mode` takes `secure`, `terminal-only` or `in-chat` (`core/models.py`).
   ADR-0015 makes `terminal-only` the supported setup for the tested Claude Code deployment,
   because complete in-chat form display failed there.
6. The architecture test already reserves a `clients` package that may import only `core`
   (`tests/unit/test_architecture.py`). The overview says only `cli` imports `clients`, and
   `clients` does not import `transport`.
7. The atomic-write pattern (temporary file in the same directory, flush, `os.replace`) is
   copied three times: `policy/pinning.py`, `policy/inspections.py`, `intent/store.py`.
   `intent/store.py` also sets user-only permissions on POSIX and uses an `O_EXCL` lock file.
   There is no shared helper.
8. `escalation/console.py` has the terminal check, the `y`/`yes` answer check and output
   escaping. `clients` may not import it (fact 6), so the small pieces it needs are copied.
9. `tomlkit` is only a build constraint in `pyproject.toml`. The runtime dependencies are
   `mcp`, `platformdirs` and `pydantic`. Policies are read with the standard `tomllib`.
10. Security events carry the server ID, tool name, verdict, reason codes and a timestamp,
    never content, under the user state directory (`telemetry/paths.py`). No code reads them
    back yet.
11. CI runs on Ubuntu and Windows, not macOS (`.github/workflows/ci.yml`). Tests have no shared
    home-directory isolation; the only example is `tests/integration/test_phase4_spike.py`.
12. `escalation/discovery.py` already exists and means approval endpoint records. Phase 5
    modules must not reuse the word "discovery".

From S3 and PX-01 (client behaviour; **not re-verified, no client was run**):

13. **Claude Code** has three scopes in two files: local (`~/.claude.json`,
    `projects["<absolute project path>"].mcpServers`, the default for `claude mcp add`),
    project (`.mcp.json` at the project root) and user (top-level `mcpServers` in
    `~/.claude.json`). Precedence is local, project, user, then plugins. Fields are not merged
    across scopes. `${VAR}` is expanded in `command`, `args`, `env`, `url` and `headers`.
    Project servers need a per-server approval in the client. Managed files were not read.
14. **Codex CLI** reads `~/.codex/config.toml` (moved by `CODEX_HOME`) and, for trusted
    projects only, `.codex/config.toml`, under `[mcp_servers.<name>]`. A server gets a
    whitelisted environment plus `env_vars` and `env`. Merge rules across layers are not
    documented.
15. **Gemini CLI** reads user `~/.gemini/settings.json`, project `.gemini/settings.json` and
    system files (`/etc/gemini-cli/...`, `C:\ProgramData\gemini-cli\...`) that environment
    variables can move. `mcpServers` is shallow-merged. Stdio servers are refused in untrusted
    folders. An underscore in a server name breaks Gemini's policies (G6).
16. Servers bundled by Claude plugins, Codex plugins and Gemini extensions are defined outside
    these files (PX-01).
17. `~/.claude.json` is large and Claude Code rewrites it often. How often is not known.

## 3. Architecture

### 3.1 Components and ownership

| Package | New in Phase 5 | Imports |
|---|---|---|
| `clients/` (new) | `model.py` (the contract); `locations.py` (paths from an injected environment mapping, never `Path.home()` directly); `claude_code.py`, `codex.py`, `gemini.py` (read and edit); `edit.py` (wrap, unwrap, path rule, server IDs); `fileio.py` (atomic write, re-read check, lock, link rules); `backup.py`; `state.py`; `display.py` (masking, escaping, diff); `flow.py` and `ui.py` (the guided flows with an injected prompter, `add_parsers`) | `core`; `tomlkit`, `platformdirs` |
| `policy/` | `starter.py`: renders the starter policy text, which `load_policy` then validates | `core` |
| `telemetry/` | `reader.py`: a bounded, read-only summary of event files for `status` | `core` |
| `cli.py` | dispatch of `discover`, `protect`, `restore`, `status` to `clients.ui`; passes in the policy and telemetry callbacks; removes the stubs | all |
| `tests/conftest.py` | a session-wide guard that fails the run if a real client configuration is opened, and environment isolation | - |

`clients/` never imports `policy`, `telemetry`, `escalation` or `transport`. `cli.py` passes
it plain callables (validate a policy file, render the starter policy, summarise events), so
the import rule of fact 6 holds.

### 3.2 The protect flow

```text
locate (from the injected environment) -> read each file (bytes, sha256) -> entries (masked)
  -> per server: show it, ask y/N (default N)
  -> plan: new bytes per file; masked diff; starter policy if none exists
  -> final confirmation
  -> lock -> backup and manifest
  -> per file: re-read; sha256 unchanged? -> atomic replace -> re-read and verify
  -> state record -> print what is protected and the restore command
```

`discover` stops after the first line. `restore` runs the same lock, re-read and verify steps
in reverse (4.9).

### 3.3 Contract changes (task P5-00c; shapes are a sketch until ADR-0016 is accepted)

- `ClientId`: `claude-code`, `codex`, `gemini`; revision 2 adds `claude-desktop`.
- `Scope`: `project`, `local`, `user`, `system`, `managed`, `plugin`.
- `ConfigLocation(client, scope, path, project_root, writable)`. `writable` is false for
  `system`, `managed` and `plugin`.
- `ServerEntry(client, scope, path, locator, name, transport, command, args, env_names,
  settings, effective, state, reason, fingerprint)`:
  - `transport` is `stdio`, `remote` or `unknown`.
  - `env_names` holds variable names only. **No environment value is ever in a
    `ServerEntry`.** `settings` holds only non-secret values: `cwd`, `trust`, timeouts, tool
    filters.
  - `state` is `unprotected`, `protected`, `wrapped-unmanaged` or `not-supported`.
  - `reason` is a fixed code: `remote`, `read_only_scope`, `plugin`, `shadowed`,
    `unparseable`, `not_round_trippable`.
  - `fingerprint` is the SHA-256 of the canonical `[command, *args]`.
- The raw document stays in a `ConfigDocument` that is never printed or logged.
- `ClientAdapter` protocol: `locations(env, project) -> list[ConfigLocation]`,
  `read(location) -> ConfigDocument`, `wrap(document, entry, spec) -> bytes`,
  `unwrap(document, record) -> bytes`.
- `WrapSpec(proxy_command, server_id, policy)`. A wrapped entry has
  `command = <proxy>` and
  `args = ["run", "--server-id", <id>, ("--policy", <absolute path>)?, "--", <original command>, *<original args>]`.
  Every other key stays as it was.
- Backups: `platformdirs.user_data_path("mcp-security-proxy") / "clients" / "backups" /
  "<UTC timestamp>-<random>"`, with a manifest:

  ```json
  {"version": 1, "backup_id": "...", "created_at": "...", "tool_version": "...",
   "files": [{"client": "codex", "scope": "user", "path": "<absolute>", "stored_as": "0.bin",
              "size": 0, "sha256_before": "...", "sha256_after": "...", "posix_mode": "0o600",
              "servers": ["github"]}]}
  ```

- State: `.../clients/protected.json`. One record per protected entry: `server_id`,
  `client`, `scope`, `path`, `locator`, `name`, the exact original entry, the digest of the
  wrapped entry, `backup_id`, `created_at`.
- Backups and state contain environment values, which may be secrets. Directories are created
  `0700` and files `0600` on POSIX. On Windows they rely on the profile directory, as in
  Phase 4. The operator guide says so.

## 4. Decisions explained

### 4.1 Clients and scopes

**Choice.** Read and write: Claude Code project, local and user scopes; Claude Desktop's local
servers (user scope, revision 2); Codex user and
trusted-project files; Gemini user and project files. List but never write: Gemini system
files, Claude managed files, Codex profiles, and plugin or extension servers (one fixed notice
per client; listing them one by one is best effort). Project files are listed first (PX-01).
For a server name defined in more than one scope, `discover` marks which entry is effective
and which are shadowed. Protecting a shadowed entry is allowed after a warning that the client
will not use it.

**Why.** This answers the roadmap's open question: user-level files are **in scope**. Most
Claude Code servers sit in local scope inside `~/.claude.json` (fact 13), so leaving that file
out would protect little. The safeguards in 4.8 exist because of that file.

**Tests.** Fixtures for every client and scope, including a name in all three Claude scopes, a
Codex project that is not trusted, and a Gemini system file that must stay untouched.

### 4.2 Remote entries are listed, never wrapped

**Choice.** An entry with `url`, `httpUrl` or an HTTP/SSE type is shown as
`not-supported (remote)`.

**Why.** Upstreams are stdio only (fact 3). Wrapping a remote entry would break it.

**Tests.** Remote entries in each client's fixture; `protect` never offers them.

### 4.3 How the wrapped entry names the proxy

**Choice.** In user and local files, `command` is the absolute path from
`shutil.which("mcp-security-proxy")`; if that fails, `protect` refuses, and if the path is
inside a project virtual environment it warns. In project files, `command` is the bare name,
so no machine path reaches version control. Everything after `--` is copied verbatim,
including wrappers such as `cmd /c npx ...`.

**Why.** PX-01's rule. Clients started from a desktop or IDE often have a different `PATH`
from the terminal, so an absolute path is the only reliable choice in per-user files.

**Tests.** Windows and POSIX paths with spaces; a project file never contains an absolute
path; arguments with quotes and `--` inside them round-trip exactly.

### 4.4 How the wrapped entry finds the policy

**Choice.** User and local entries pass `--policy <absolute path>`. Project entries pass no
`--policy`. No entry passes `--mode`, so the default `deterministic` applies.

**Why.** Codex does not forward every environment variable (fact 14), so the default policy
path inside a Codex-launched proxy can differ from the one `protect` computed. Project files
must stay free of machine paths, so they rely on the default path; `status` warns when
`XDG_CONFIG_HOME` is set, because that moves the default on Linux.

**Tests.** Generated arguments per scope; `status` warning with `XDG_CONFIG_HOME` set.

### 4.5 Server IDs

**Choice.** Use the client's server name when it is a valid server ID (fact 2). Otherwise
replace invalid characters with `-`, strip leading non-alphanumerics and cut to 64
characters. If the same ID with the same fingerprint already exists in another file, reuse it:
it is the same server, with the same pins and rules. If the fingerprint differs, add
`-claude`, `-codex` or `-gemini`, then `-2`, `-3`. The prompt shows the ID. The client-side
name is never changed, so no `_` is introduced for Gemini (fact 15).

**Tests.** Property test that every derived ID is valid and unique per fingerprint; collision
cases across clients.

### 4.6 Consent and what is shown

**Choice.** Writing needs an interactive terminal on stdin and stdout. Without one, `protect`
and `restore` exit 2 and create or change nothing: no backup, no state, no policy. Each server
gets its own question with "no" as the default. The masked diff and the starter policy follow,
then one final confirmation. `--dry-run` prints the plan and works without a terminal.
`discover` and `status` work anywhere. Everything printed is escaped, because a hostile
repository's `.mcp.json` can carry terminal escape sequences. Every environment value is
masked in full, including in diff context lines, and so is user information in URLs inside
arguments.

**Why.** F3, F5 and F7. Masking and escaping are needed because `discover` is the first thing
a user runs on a configuration they may not have written.

**Tests.** Refusal without a terminal (subprocess); a fixture with escape sequences and
secrets in `env`, `args` and URLs; a diff never contains a secret.

### 4.7 No `--yes` flag

**Choice.** Ship no flag that skips the questions. Tests inject a prompter in-process.
Subprocess tests cover `--dry-run`, refusal without a terminal, and `discover`.

**Why.** The roadmap allowed `--yes` "only for tests". Any flag that exists can be used by an
agent with a shell (brief §2). Per-server consent is a security invariant here, so by
AGENTS.md rule 11 it is not made configurable. This changes the roadmap's exit text (§11).

**Tests.** The parser rejects `--yes`; no code path writes without a prompter answer.

### 4.8 How files are written

**Choice.**
- One lock per run (`O_EXCL` file in the state directory).
- Per file: read the bytes and their SHA-256, plan, back up, then re-read just before
  `os.replace`. If the bytes changed, start the plan again (at most three times); never merge.
  Re-read after the write to verify.
- Keep BOM, newline style, trailing newline, indentation and POSIX mode bits. Write through a
  symbolic link to its target. Refuse a hard-linked or read-only file.
- JSON: parse strictly and reject duplicate keys. If the unchanged document does not
  re-serialise byte-identically, refuse to write that file and say why; `discover` still lists
  it as `not_round_trippable`.
- TOML: edit with `tomlkit`, check the result with `tomllib`, and require `tomlkit`'s
  round-trip of the unchanged file to be byte-identical.
- Before writing `~/.claude.json`, ask the user to close Claude Code. A running client may
  write its own copy over the change; `status` reports that as drift.

**Why.** Fact 17 and F4. A configuration that loses keys or comments is a broken
configuration, and an edit that races a client is a silent loss.

**Tests.** A change injected between read and write is never overwritten; formatting variants
round-trip; TOML comments survive; a symbolic link is followed and a hard link refused.

### 4.9 Restore

**Choice.**
1. If the file's SHA-256 equals the manifest's `sha256_after`, write the backup bytes back.
   The result is byte-identical.
2. If the file changed but the entry is still exactly what `protect` wrote, put the stored
   original back into that entry only, leave the rest of the file alone, show the diff and
   ask.
3. If the user changed the wrapped entry itself, refuse unless `--force`, and even then ask.
4. Putting an old file back over a changed one needs `restore --backup <id> --whole-file`
   and a confirmation that shows what will be lost.

If the state record is missing, the original is rebuilt from the arguments after `--`.
`restore` never deletes the policy file; it says where it is. Running it twice changes nothing
the second time.

**Why.** It reconciles the roadmap ("refuse if the file changed unless forced") with PX-01
("byte-identical when unchanged, otherwise an exact restore of the entry"). The common case,
where the client rewrote other parts of the file, is handled without losing the user's other
changes.

**Tests.** Each branch above; protect then restore is byte-identical; restore after an
unrelated edit restores only the entry.

### 4.10 Already-wrapped entries

**Choice.** An entry whose command is the proxy (bare name, absolute path, `.exe`,
`uvx mcp-security-proxy` or `python -m mcp_security_proxy`) and whose first argument is `run`
is treated as protected. It is never wrapped twice. Without a state record it shows as
`wrapped-unmanaged`.

**Tests.** Each command form; `protect` run twice changes nothing the second time.

### 4.11 The starter policy

**Choice.** Offered only when no policy exists. `protect` never edits an existing policy; it
validates it and lists server IDs that have no rules. The starter policy has `version = 1`,
the default `[defaults]`, one `[[servers]]` entry per protected ID with
`trust = "untrusted"`, **no allow rules**, and `[approval] mode = "terminal-only"`. `protect`
refuses to wrap anything if no valid policy would exist afterwards.

**Why.** Without `[approval]`, every tool of a protected server is blocked (fact 4), which
breaks the server the user just protected. `terminal-only` works for all three clients
(ADR-0015; Gemini has no forms). Allow rules based on tool names are the heuristic ADR-0005
rejects. This answers Phase 4 §12 Q4. In line with rule 11's design principle, the approval
mode is a policy setting the user can change afterwards; the starter only picks the secure
default.

**Tests.** The rendered starter validates; an existing policy is never modified; under the
starter, a fixture tool asks for approval and is not run.

### 4.12 `status`

**Choice.** Read-only. Per known file: protected entries and their state (`ok`,
`drift: unwrapped`, `drift: changed`, `file missing`), `wrapped-unmanaged` entries,
unprotected stdio entries, and remote and plugin entries as not covered. Then the policy path,
whether it is valid, and the approval mode. Then blocks per server over the last 7 days, with
the most common reason codes, read from the event files with size and line caps; malformed
lines are skipped. This includes hidden tools and withheld results (PX-02's Phase 5 line).

**Why.** PX-01 decision 3 and Phase 4 §9. It is the only way to notice that a client has
silently undone a protection (4.8).

**Tests.** Each drift state; event summaries with truncated and malformed files; no content
from events is printed beyond IDs and reason codes.

### 4.13 Releasing a quarantined result (PX-02 R3) stays out

**Choice.** Not in Phase 5.

**Why.** It amends ADR-0009, shows attacker-controlled text to the user, and has nothing to do
with F. It needs its own ADR. The approval endpoint protocol is already versioned, so it can be
added later.

### 4.14 Dependency and records

**Choice.** `tomlkit` becomes a runtime dependency (pure Python, MIT), and `uv.lock` is
updated. A new ADR-0016 records onboarding: scopes, the path rule, the write rules, backups,
restore, consent and the starter policy. ADR-0002 gets a dated note for `tomlkit`; ADR-0005
gets a dated note that the starter policy switches on terminal-only approval.

**Why.** Only `tomlkit` edits TOML while keeping comments and layout (fact 9).

### 4.15 Rejected: writing through the clients' own commands

Calling `claude mcp add` or `codex mcp add` would run client code, depend on client versions,
cannot be tested in CI, and does not exist for every scope or for Gemini.

## 5. Work decomposition and owners

Each task is one pull request of about 1,000 changed lines or less, against `main`, with its
own tests, docs and worklog (`docs/worklogs/phase-5/<task-id>.md`). Workers escalate design
questions; they do not answer them.

Models (owner, 2026-11-29, within AGENTS.md rule 11), all at effort `high`: **Sonnet 5.5** for
P5-04a (test fixtures) and P5-07 (docs); **Opus 5.5** for every other task. A Sonnet task that
is uncertain, fails unexpectedly or returns a result that does not check out is redone on
Opus.

| ID | Owner | Scope and exclusive files | Depends on |
|---|---|---|---|
| P5-00 | Orchestrator (this draft) | this plan | - |
| P5-00s | Orchestrator, owner | kickoff spike in throwaway directories only, never the owner's real configuration: does `CLAUDE_CONFIG_DIR` move `.claude.json`; Claude Code's JSON formatting and whether it round-trips; does editing a project server's command trigger approval again; does a running Claude Code overwrite an outside edit; Codex `CODEX_HOME` and trusted-project loading; a Windows `npx`/`.cmd` upstream through `run`; does `approve` find a proxy started by each client; Gemini comments in `settings.json` (from source). Result in `docs/research/phase-5/` | approval |
| P5-00c | Orchestrator | ADR-0016 and the dated notes on ADR-0002 and ADR-0005; `clients/__init__.py` and `clients/model.py` (3.3); `tomlkit` in `pyproject.toml` and `uv.lock`; architecture-test rules banning `subprocess`, `socket`, `http` and `urllib.request` in `clients`; fakes in `tests/unit/clients/fakes.py` | approval |
| P5-04a | Worker B | first: the session-wide guard in `tests/conftest.py`. It points `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `XDG_*`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME` and the Gemini system-path variables at a temporary root, and an audit hook on `open` **fails the session** if a real client configuration path is opened. Shared fixture builders in `tests/unit/clients/clients_support.py` (named so it cannot clash with `tests/unit/fakes.py` on `sys.path`); a self-test that runs pytest in a subprocess and checks that it fails | P5-00c |
| P5-00s2 | Orchestrator, owner | Claude Desktop spike (revision 2), throwaway profile only: config path per OS, including a Microsoft Store (MSIX) install that may redirect `%APPDATA%`; JSON formatting and round trip; whether the app rewrites the file while running; whether desktop extensions appear in the file or elsewhere; whether `approve` finds a proxy the app started; which elicitation capabilities (form, URL, none) the app advertises in `initialize`. Result in `docs/research/phase-5/` | revision 2 approval |
| P5-01 | Worker A | `clients/locations.py`, the four adapters' readers (Claude Desktop after P5-00s2), `clients/display.py` (masking, escaping); `tests/unit/clients/test_read_*.py` | P5-00c, P5-04a |
| P5-02 | Worker A | `clients/edit.py` (wrap, unwrap, path rule, server IDs, already-wrapped detection), the adapters' editors (Claude Desktop after P5-00s2), `clients/fileio.py`; tests including Windows paths | P5-01; P5-00s for formats |
| P5-03 | Worker B | `clients/backup.py` (store, manifest, checksums, the restore planner of 4.9), `clients/state.py`, masked diff; tests | P5-00c; the entry-level part after P5-02 |
| P5-05 | Worker C | `policy/starter.py`; `clients/flow.py` and `clients/ui.py` (`discover`, `protect`, `restore`); `cli.py` dispatch (sole writer), stub removal, `tests/unit/test_cli.py` updates | P5-02, P5-03 (`starter.py` may start after P5-00c) |
| P5-06 | Worker C | `telemetry/reader.py` and `status`; its `cli.py` lines after P5-05 | P5-05 |
| P5-04b | Worker B | end-to-end tests: protect, then a fixture server through the wrapped entry and the real proxy process, then restore, byte-identical, for each client on Windows and Linux; subprocess tests for refusal without a terminal and for `--dry-run`; property tests for wrap and unwrap | P5-05 |
| P5-07 | Worker A | `docs/onboarding.md` with PowerShell equivalents; overview, traceability, README and roadmap text | P5-04b, P5-06 |
| P5-05b | Worker C | follow-up: `protect` and `restore` say why a file is never written; restore keeps records of a file that does not parse | P5-04b |
| P5-08a/b/c | Workers | review fixes: restore over-restoring, project entries with proxy options (ADR-0016 note 2026-11-30), project-file notices, restore race test, shared lookup (a); argument masking (b); Codex CRLF insert and Windows platformdirs isolation in the test guard (c) | P5-08 review |
| P5-08 | Fresh read-only review session, orchestrator, owner | whole-phase review, fixes, manual check, gate G5 | all |

`cli.py` has one writer at a time: P5-05, then P5-06.

## 6. Execution order

P5-00c and P5-00s first, in parallel. Then P5-04a, so no later test can touch a real file.
Then two lanes: editing (P5-01, P5-02) and backups (P5-03), with `starter.py` alongside. P5-05
joins them. P5-06 and P5-04b run in parallel. P5-07 and P5-08 close the phase. At most three
writers. A spike result that contradicts facts 13-17 returns to a design call before P5-02.

## 7. Exit criteria

In CI, with no real client and no model:

1. `discover` lists the stdio entries of every client and scope in the fixtures, with
   environment values masked and control characters escaped. Remote, plugin, system and
   managed entries are shown as not protected. Every fixture file is byte-identical
   afterwards.
2. Nothing is written without a per-server "yes" and the final confirmation. Without a
   terminal, `protect` and `restore` exit 2 and create or change nothing. `--dry-run` writes
   nothing. No `--yes` exists.
3. Wrapping changes only `command` and `args`. Unknown keys, key order, `env`, `env_vars`,
   `cwd`, `trust`, timeouts and TOML comments are kept. The rest of the file is
   byte-identical.
4. A wrapped entry starts a fixture server through the real proxy. Under the starter policy,
   an unruled tool waits for approval and is not run.
5. Restore of an unchanged file is byte-identical (SHA-256). Restore of a changed file restores
   the entry exactly. A wrapped entry the user changed is refused without `--force` and a
   confirmation.
6. A change injected between read and write is never overwritten. No entry is wrapped twice.
   Running `protect` or `restore` twice changes nothing the second time.
7. The guard's self-test fails the session when a real client configuration path is opened.
8. No configuration content appears in any event or log line. Backups and state are
   user-only on POSIX.
9. Format, Ruff, mypy and the full test matrix pass; the architecture test covers the
   `clients` rules. While GitHub Actions cannot run (owner, 2026-11-30), the matrix runs with
   `scripts/ci_local.py` (`docs/development/testing.md`), and its summary for the commit
   under review is recorded in the gate worklog.

Manual, by the owner, like the Phase 3 smoke run and the Phase 4 check: in a throwaway root
with every environment override from P5-04a, a throwaway project and fixture servers only. Run
`discover`; run `protect`, answering yes to one server and no to another; start Claude Code in
that project and check that the wrapped server connects, the starter policy asks, and
`approve` works; check that `status` shows the server protected and the block; run `restore`
and check the file is byte-identical. Codex too when the owner can run it. Gemini CLI is
covered by CI only, because it is not installed. No real client configuration is read or
modified.

## 8. Risks and residual risk

| Risk | Handling | What remains |
|---|---|---|
| A running Claude Code overwrites the edit | ask the user to close it; re-read check; verify after write; `status` drift | a short window, and an unprotected server until `status` is run |
| JSON formatting churn | byte round-trip check, otherwise refuse that file | some files cannot be protected automatically |
| Backups and state hold secrets | user-only permissions; stored outside any repository; documented | Windows ACLs are not set, as in Phase 4 |
| A shared, tracked `.mcp.json` breaks teammates who do not have the proxy | warning that the file may be shared; bare command name only | the owner decides (Q6) |
| Prompt fatigue under a policy with no allow rules | terminal-only approval, the prompt cap, docs on writing rules | a rule-suggestion command is a follow-up |
| Codex environment and `XDG_*` differences | absolute `--policy`; environment carried over unchanged; `status` warning | events and pins may land in the default state directory |
| A hostile configuration prints escape sequences | all output escaped | - |
| An agent with a shell runs `protect` or `restore` | interactive terminal required; no `--yes` | brief §2: a same-user process is not stopped |
| Client behaviour differs from S3 | kickoff spike before P5-02 | Gemini CLI is never run live |
| macOS is not in CI | paths through `platformdirs` and the environment | checked by hand only |

## 9. Out of scope for Phase 5

Remote upstreams; writing system, managed, plugin, extension or profile configurations;
editing an existing policy file; generating allow rules; releasing a quarantined result
(PX-02 R3); installing hooks or plugins (a Phase 7 stretch, PX-01 decision 10); running client
CLIs; pruning old backups; macOS CI; intent for Codex.

## 10. Follow-ups from Phase 4, PX-01 and PX-02

| Item | Recommendation |
|---|---|
| PX-01 §3.4 and §4 Phase 5 items: guided `protect`, starter policy, `status`, the plugin and extension gap, the path rule, the restore rule | **In** (4.1-4.12) |
| Phase 4 §12 Q4: the starter policy switches on `[approval]` | **In**, as `terminal-only` (4.11) |
| PX-02: `status` lists hidden tools and withheld results | **In** (4.12) |
| PX-02 R3, releasing a quarantined result through `approve` | **Leave** for a later phase with its own ADR (4.13) |
| A `policy suggest` command built from the pin store | **Leave** for Phase 7 |
| One shared atomic-write helper for the three copies (fact 7) | **Leave** for the Phase 7 backlog; `clients/fileio.py` does not replace them |
| Backup pruning | **Leave** |

## Revision 2 (2026-11-29)

Owner decisions of 2026-11-29, after the kickoff spike and a product review:

- **Claude Desktop becomes a fourth client**, limited to config path discovery and rewriting of
  local stdio servers in `claude_desktop_config.json`, on the same JSON entry shape as Claude
  Code. It is a single user-scope file. Remote entries and desktop extensions are listed as not
  covered. Expected locations, **all unverified until P5-00s2**: `%APPDATA%\Claude\` on
  Windows (possibly redirected under `%LOCALAPPDATA%\Packages\` for a Store install) and
  `~/Library/Application Support/Claude/` on macOS; there is no supported Linux build, and CI has
  no macOS. If P5-00s2 shows that the file is not plain JSON with the Claude Code entry shape,
  Claude Desktop returns to a design call instead of entering P5-01.
- Contract: `ClientId.CLAUDE_DESKTOP = "claude-desktop"` (orchestrator, after P5-00c merges).
  The P5-04a guard also protects the real Claude Desktop paths and isolates `GEMINI_CLI_HOME`,
  `GEMINI_CLI_SYSTEM_SETTINGS_PATH` and `GEMINI_CLI_SYSTEM_DEFAULTS_PATH` (kickoff spike).
- **Boundary notice.** `discover` and `status` end with a fixed notice that only MCP traffic
  routed through the proxy is protected, and that connectors hosted by an agent's vendor are
  not covered (P5-05, P5-06; [product vision](../../product-vision.md)).
- Spike decisions D1-D3 ([spike note](../research/phase-5/P5-00s-client-spike.md)): merged Codex
  layers are listed, never wrapped (`merged_layers`); `status` reads events from both state
  directories when Codex's environment differs (D2); commented Gemini files are not written.
- Not in Phase 5: remote (Streamable HTTP) upstreams and cross-server taint go to Phase 8+
  ([ADR-0017](../../decisions/0017-streamable-http-upstreams.md),
  [ADR-0018](../../decisions/0018-cross-server-taint.md)); approval UX and per-server example
  policies go to Phase 7 ([roadmap](phase-roadmap-2026-11-06.md)).
- Brief: Claude Desktop is added to the target clients, and vendor-hosted connectors are named
  as outside what a local proxy can see (this revision's pull request).

## 11. Proposed brief amendments

None is required. Three points are interpretations to confirm: F2's "relevant settings" means
scope, effective or shadowed, environment variable names (not values), `cwd`, `trust`,
timeouts and tool filters; F5's consent means a per-server answer plus a final confirmation in
an interactive terminal; F6 is met by the restore rule in 4.9.

Roadmap text to change on approval: drop `--yes` (4.7); replace the restore rule with 4.9;
split P5-04 into P5-04a and P5-04b, with the guard first; add `status`.

## 12. Owner questions

Each needs a decision; my recommendation is in bold.

**Design**

1. Include user-level and local files (`~/.claude.json`, `~/.codex/config.toml`,
   `~/.gemini/settings.json`), with the safeguards of 4.8 (4.1)? **Yes.**
2. List remote, plugin, system and managed entries as not protected, and never write them
   (4.1, 4.2)? **Yes.**
3. Absolute proxy path in user and local files on every OS, bare name in project files
   (4.3)? **Yes.**
4. Absolute `--policy` in user and local entries, none in project files, never `--mode`
   (4.4)? **Yes.**
5. Server IDs from client names, reused for identical commands, otherwise suffixed (4.5)?
   **Yes.**
6. A shared, tracked `.mcp.json`: edit it in place after a "this file may be shared" warning,
   rather than shadowing the entry in local scope? **Edit in place with the warning;**
   shadowing becomes a follow-up.
7. No `--yes` flag at all, with tests injecting the prompter, which changes the roadmap's exit
   text (4.7)? **Yes.**
8. Refuse to write a file that does not round-trip byte-identically (4.8)? **Yes.**
9. The restore rule of 4.9: byte-identical, then entry only, then refuse unless `--force` and
   a confirmation? **Yes.**
10. Starter policy with no allow rules and `[approval] mode = "terminal-only"`, and `protect`
    refuses to wrap without a valid policy (4.11)? **Yes.**
11. `status` as in 4.12, including block counts read from the event files? **Yes.**
12. Leave PX-02 R3 out of Phase 5 (4.13)? **Yes.**
13. `tomlkit` as a runtime dependency, recorded in ADR-0016 with a dated note on ADR-0002
    (4.14)? **Yes.**
14. Run the kickoff spike (P5-00s) with Claude Code now and Codex when possible, before
    P5-02? **Yes.** It needs the owner at the keyboard.

**Process**

15. Approve the plan now, but start the code tasks only after Phase 4's G4 closes, so the two
    phases do not both change `cli.py`; P5-00c and P5-00s may start on approval. **Yes.**
16. One pull request per task against `main`, the owner merges, no integration branch,
    worklogs per task, and a fresh read-only Opus 5.5 review before G5, as in Phase 4.
    **Yes.**
17. New code comments and docstrings point at ADRs and docs, not task IDs or plan sections,
    as in Phase 4. **Yes.**

## Approval record and status

- 2026-11-28: revision 1 drafted (P5-00) by the orchestrator, from `fb2a26e`.
- 2026-11-29: **`APPROVED: PHASE 5.`** by the owner. Section 12: Q1-Q17, the recommendation,
  as written. Code tasks wait for Phase 4's G4 (Q15); P5-00c and P5-00s may start. Worker
  models: Sonnet 5.5 high for P5-04a and P5-07, Opus 5.5 high for the rest (section 5).
- 2026-11-29: Phase 4 closed at gate G4 (owner). Q15's condition is met; code tasks may start.
- 2026-11-29: P5-00c (#96) and P5-00s (#97) delivered; spike decisions D1-D3 by the owner.
- 2026-11-29: **revision 2** approved by the owner in conversation, recorded by this revision's
  pull request: Claude Desktop as a fourth client (gated on P5-00s2); remote upstreams and
  cross-server taint to Phase 8+; approval UX and example policies to Phase 7.
- 2026-11-29: **standing merge permission for Phase 5** (owner, in conversation), a scoped
  exception to AGENTS.md rule 4: the orchestrator may merge Phase 5 pull requests it has
  reviewed and whose CI is green, with merge commits and without deleting branches. Excluded,
  still merged by the owner: pull requests that change the brief, an ADR's decision or this
  plan, and gate G5. Ends when Phase 5 closes.
- 2026-11-29: Claude Desktop on the owner's machine is an MSIX package (a folder
  `Claude_<id>` under `%LOCALAPPDATA%\Packages`, no `%APPDATA%\Claude`; folder names only,
  nothing opened). P5-00s2 must establish where the packaged app reads its configuration and
  whether outside edits are visible to it.
- 2026-11-30: delivered and merged: P5-00s2 (#103), P5-01 (#105), P5-03 (#104), P5-02
  (#106), P5-05 (#107), P5-06 (#108), P5-04b (#109), P5-07 (#110), P5-05b (#111); revision 2
  (#98) merged by the owner. GitHub Actions could not start jobs (account billing) from #107
  on; the owner allowed merging on local test runs (Windows) meanwhile. Exit criterion 9 still
  needs the CI matrix before G5. P5-08 review found 4 important and 4 minor issues; the owner
  decided F3 (ADR-0016 note 2026-11-30); fixes run as P5-08a/b/c.
- 2026-11-30: P5-08 review fixes merged (#113, #114, #115) and the ADR-0016 note with local CI
  (#112). The full matrix passed locally on the final tree (`docs/worklogs/phase-5/G5.md`).
  Remaining for G5: the owner's manual check and approval.
- 2026-11-30: **gate G5 passed.** The owner, answering the orchestrator: "Check done, G5
  approved". Phase 5 is closed; the open items of the G5 worklog are accepted as listed there.
- Not verified, to be settled by P5-00s or the owner: every Gemini CLI fact (not installed);
  whether `CLAUDE_CONFIG_DIR` moves `.claude.json`; how often and how Claude Code rewrites it;
  whether a rewritten project server needs approval again; Codex trust storage and profile
  paths; how a Windows `.cmd` upstream starts through `run`; plugin and extension directory
  layouts.
