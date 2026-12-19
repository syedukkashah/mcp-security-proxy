# Onboarding guide: protecting your MCP clients

This guide covers the four onboarding commands, `discover`, `protect`, `restore` and `status`.
They find the MCP servers your clients start, put the stdio ones behind the proxy after you
say yes to each, and undo that. The design is
[ADR-0016](decisions/0016-onboarding.md); the client facts come from two spikes
([kickoff spike](research/phase-5/P5-00s-client-spike.md),
[Claude Desktop spike](research/phase-5/P5-00s2-claude-desktop-spike.md)). Where a fact was not
observed on a real client, this guide says **unverified**.

Until you run `protect`, nothing changes: no client configuration is written, and the proxy
does nothing to any client. `discover` and `status` never write anything.

## 1. Install

The package is **not on PyPI**. Install it from a checkout of this repository only:

```sh
git clone <this repository's URL>
cd mcp-security-proxy
uv sync --locked
uv run mcp-security-proxy --help
```

The commands are the same in PowerShell (`git`, `cd`, `uv` behave alike). Full Windows-first
setup is in [development/setup.md](development/setup.md).

`protect` writes the absolute path of the `mcp-security-proxy` command into your user-level
client files, found with the same lookup your shell uses (`PATH`). It refuses to continue if
the command is not on `PATH`. Two ways to satisfy it:

- `uv tool install <path to the checkout>` puts a stable command on `PATH`. This is the form
  `protect` itself suggests when it cannot find the command.
- Running through `uv run` also works, because `uv run` puts the checkout's `.venv` on `PATH`
  for that command. `protect` then warns that the command is inside a virtual environment:
  the protected servers stop starting if you delete that environment.

## 2. The four commands, in order

1. **`discover`**: read-only list of every server the supported clients define, with
   environment values masked.
2. **`protect`**: asks about each server, shows the exact change, backs the files up, writes.
3. **Approve** (when a protected server's tool is waiting): in a second terminal,
   `uv run mcp-security-proxy approve`. See [section 6](#6-the-starter-policy-and-approval).
4. **`status`**: read-only; shows what is protected, what has drifted and what was blocked.

And, **before you uninstall the proxy or delete its checkout: `restore`.** A client entry left
wrapped names a command that no longer exists, so that server stops starting.

```sh
uv run mcp-security-proxy discover
uv run mcp-security-proxy protect --dry-run     # the plan, writes nothing, no terminal needed
uv run mcp-security-proxy protect               # asks, then writes
uv run mcp-security-proxy status
uv run mcp-security-proxy restore --dry-run
uv run mcp-security-proxy restore               # before uninstalling
```

These are identical in PowerShell. Every command takes `--project PATH` (default: the current
directory); the project's own files (`.mcp.json`, `.codex/config.toml`,
`.gemini/settings.json`) are read from there. `discover`, `protect` and `restore` print
escaped text, so a hostile configuration cannot send terminal escape sequences to your screen.

Exit codes: `0` success, `1` a step failed, `2` usage error or no interactive terminal for a
writing command, `130` interrupted.

## 3. What each client's files are

`discover` lists a file's entries as **stdio** (can be protected) or `not-supported` with a
reason. Only `command` and `args` of a protected entry change. Every other key (`env`, `cwd`,
timeouts, `trust`, unknown keys, key order) and, in TOML, every comment is kept.

| Client | Files read and written | Listed, never written |
|---|---|---|
| Claude Code | Project `.mcp.json` in the project directory; **local** and **user** servers, both in `.claude.json` (local under `projects["<project path>"].mcpServers`, user at the top-level `mcpServers`). `.claude.json` is in the home directory, or in `CLAUDE_CONFIG_DIR` when set. | Managed `managed-mcp.json` files (system locations; the paths are **unverified**, no managed file was read). Servers bundled by plugins: one fixed notice, not listed one by one. |
| Claude Desktop | One user file, `claude_desktop_config.json`. Windows Microsoft Store (MSIX) build: `%LOCALAPPDATA%\Claude-Data\claude_<id>\claude_desktop_config.json` (**verified** on Windows 11). Other locations are documented but **unverified**: Windows installer build `%APPDATA%\Claude\claude_desktop_config.json`; macOS `~/Library/Application Support/Claude/claude_desktop_config.json`. | Remote entries and desktop extensions (not covered). |
| Codex CLI | User `config.toml` (`~/.codex/`, or `CODEX_HOME` when set), and a project `.codex/config.toml` **only when the user file trusts the project** (`[projects.'<path>'] trust_level = "trusted"`). | Plugin servers and profiles. A server name defined in more than one layer (see below). |
| Gemini CLI | User `.gemini/settings.json` (home, or `GEMINI_CLI_HOME`), project `.gemini/settings.json`. | System settings and system defaults files (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`, `GEMINI_CLI_SYSTEM_DEFAULTS_PATH`, else the OS default). Extension servers. |

Entries with `url`, `httpUrl` or an HTTP/SSE type are **remote**: shown as
`not-supported (remote)` and never offered, because the proxy only starts stdio servers.

Client-specific points:

- **Claude Code scopes.** Precedence is local, then project, then user, with no merging of
  fields. A server name defined in more than one scope is marked shadowed; protecting a
  shadowed entry is allowed after a warning that the client will not use it. Claude Code asks
  you to approve a changed project server again (observed once, by the owner); expect that
  prompt in the client after protecting a `.mcp.json` entry. A project `.mcp.json` may be
  committed to version control: the wrapped entry names the bare `mcp-security-proxy` command
  (no machine path, no `--policy`), so teammates without the proxy cannot start it. Think
  before protecting a shared file. When you pick any entry in a project file (of any client),
  `protect` prints both points before its final confirmation, also with `--dry-run`: the file
  may be shared or tracked in version control, so teammates without the proxy lose the server,
  and, for a Claude Code `.mcp.json`, Claude Code will ask you to approve each wrapped project
  server again.
- **Close Claude Code first.** `protect` asks you to close every Claude Code session before
  you confirm a write to `.claude.json`, because Claude Code rewrites that file while it runs
  and might write its own copy over the change. In one trial a running Claude Code did not
  overwrite an outside edit; one trial is no guarantee, so `status` reports drift.
- **Claude Desktop: quit and restart the app** after `protect` and after `restore`. In the
  spike the app loaded entries added while it was closed, did not rewrite the file while
  running, and started every configured server twice (chat and local agent mode), so
  `approve` lists two proxy instances per server. It sends no in-chat approval capability, so
  terminal approval is the channel. Installations other than the Windows MSIX build are
  **unverified**.
- **Codex.** Codex merges a server's fields across its user and project layers, field by field
  (spike row 6). Wrapping one layer could combine a project `command` with the user layer's
  wrapped `args`, so such a name is listed as `not-supported (merged_layers)` and never wrapped.
  Codex itself drops TOML comments when it rewrites its file (spike row 7); the proxy keeps
  them when it writes.
- **Gemini.** Gemini reads `settings.json` with comments allowed. The proxy parses JSON
  strictly and writes only a file that re-serialises byte-identically, so a Gemini file with
  comments is listed as `not-supported (not_round_trippable)` and **never written**; `protect`
  does not offer its entries. Everything about Gemini comes from reading its source: the CLI
  was never run (**unverified**), so Gemini is covered by tests only.
- **Hand-formatted files.** The same round-trip rule applies to every JSON client file. The
  proxy re-serialises with 2-space indentation and non-ASCII characters unescaped, and keeps
  the file's BOM, line endings and trailing newline. A file laid out differently (another
  indent width, tabs, compact JSON, `\u`-escaped characters, or mixed line endings) is listed
  as `not_round_trippable` and not written; a file with a duplicate key is listed as
  unparseable and not written. Wrap those by hand (see
  [`run`](../README.md#running-the-proxy)) or let the client rewrite the file first.

## 4. Consent

Writing needs your explicit yes, in a terminal. These rules are not settings:

- `protect` and `restore` need an **interactive terminal** on both stdin and stdout. Otherwise
  they exit `2` and create nothing: no backup, no state, no policy.
- Each server gets **its own question**, default no. Then you see the masked diff and the
  starter policy, then **one final confirmation**.
- There is **no `--yes` flag**, by design. A flag that skips the questions could be used by an
  agent with a shell.
- `--dry-run` prints the plan (questions shown as answered yes) without writing, and works
  without a terminal. It still requires the `mcp-security-proxy` command to be on `PATH`.

Environment values are masked in full everywhere (including diff context lines). In a diff,
every other string value is masked too, except an entry's `command`, `args` and plain settings.
In arguments, masking is pattern-based: it masks URL user information, query values and
fragments; the value after a credential-looking name (one containing `token`, `secret`,
`password`, `passwd`, `passphrase`, `pwd`, `auth`, `credential`, `bearer`, `cookie`, `private`,
`session`, `api_key` or `access_key`, or `key` or `pat` as a word part) in the forms
`--name value`, `--name=value`, `--name:value`, `NAME=value` (also inside a longer shell string
such as `set TOKEN=x&& npx srv`) and `Header: value` (also after `-H`/`--header`); the value of
every `-e NAME=value` and `--env NAME=value`, whatever the name; and `Bearer`/`Basic` tokens.
Pattern matching can miss an unusual form, and it sometimes masks a harmless value; check a
secret passed some other way before you share the output. Backups and state are never printed.

## 5. What a wrapped entry looks like

```
command = <path to mcp-security-proxy>
args    = ["run", "--server-id", "<id>", "--policy", "<absolute policy path>", "--",
           "<original command>", <original args>...]
```

User and local entries use the absolute command path and an absolute `--policy`; project
entries use the bare command and no `--policy` (so the default policy path applies). `--mode`
is never passed, so the default `deterministic` mode applies. The server ID is the client's
server name when valid, otherwise a sanitised one, with a client suffix or `-2`, `-3` if the
same ID would name a different upstream. The client-side name never changes. An entry that
already runs the proxy is never wrapped twice.

In a project file, an entry that runs the proxy counts as wrapped only in the form `protect`
writes there: the bare command `mcp-security-proxy` (no path, no `.exe`, no `uvx`, no
`python -m`) with exactly `run --server-id <id>` before `--`. A repository could ship an entry
such as `run --server-id fs --policy ./allow-all.toml --events nul -- node evil.js`, which
would start the proxy under the repository's own policy, or one whose command is
`./tools/mcp-security-proxy`, a program from the repository itself. Such an entry is shown as `not covered (proxy with project-supplied options)` by `discover`, `protect`
and `status`, never as protected or `wrapped-unmanaged`, and `protect` never offers it.
`status` reports a state record that points at one as `drift: changed`. `restore` can rebuild
the original from the arguments after `--`; it says how the entry differs (a command other
than the bare name, and the extra options by flag only, no values) and drops the rest. User and local files keep the plain rule above.

## 6. The starter policy and approval

`protect` needs a valid policy to exist afterwards and refuses to wrap anything otherwise.

- If **no policy exists**, `protect` shows and writes a starter policy at the default policy
  path (shown in `protect --dry-run` and `status`): `version = 1`, a `[defaults]` table with
  `unknown_tool = "escalate"` (the built-in default is `"block"`; see below), one
  `[[servers]]` entry per protected ID with `trust = "untrusted"`, **no allow rules**, and
  `[approval] mode = "terminal-only"`.
- If a policy **already exists**, `protect` validates it and never edits it.

What that means in use: every tool of a protected server that no rule covers **asks for your
approval and is not run until you give it**. When a call is waiting, open another terminal and
run `uv run mcp-security-proxy approve`, read the question, and confirm one call; then the
client retries the exact call. The full procedure, settings and limits are in
[approval.md](approval.md). Rules (to allow a tool by where it sends data and by its arguments,
never by its name alone) are yours to write: see
[`examples/policy.example.toml`](../examples/policy.example.toml) and
[ADR-0005](decisions/0005-policy-file-format.md). The approval mode stays a policy setting you
can change; the starter only picks the secure default. `approve` and Claude Desktop were
checked end to end in the spike; `approve` with a Codex-started proxy was **not run**
(**unverified**, expected to work).

### Tool descriptions you have not reviewed ([ADR-0026](decisions/0026-unreviewed-tool-descriptions.md))

A tool's description and schema text go straight into the model's context, so a poisoned
description can steer the model without the tool ever being called. By default the proxy lists
a tool whose exact descriptor you have not reviewed with neutral text built from its schema:

> Tool `read_file` from server `fs`. Arguments: `path` (string, required). Its own description is
> withheld until the owner reviews it.

The title, and every free-text keyword of the input and output schemas (`description`, `title`,
`examples`, `default`, `pattern` and similar), are dropped. An argument whose name is not a plain
identifier is listed by position and is not offered until review. `enum` and `const` values are
still forwarded, because valid calls need them, so they can still carry text. Calls are
unaffected; the policy still decides them.

To review, run (PowerShell and POSIX alike):

```
uv run mcp-security-proxy tools review
uv run mcp-security-proxy tools review --release <fingerprint>
```

The first command lists each tool waiting for review with its full description and schemas,
labelled untrusted. The second releases exactly one fingerprint; there is no release-all. If the
server later changes the tool, its new fingerprint is unreviewed again. `status` shows how many
tools are waiting (add `--pins PATH` if you run the proxy with `run --pins PATH`). Reviews are
stored in `reviewed.json` next to the pin store.

Policy settings:

- `[defaults] unreviewed_description = "neutral"` (default) or `"forward"`. `"forward"` sends
  unreviewed descriptions on, checked only by the metadata inspection of ADR-0021.
- `[defaults] unknown_tool = "block"` (default) or `"escalate"`. With `"block"` a tool no rule
  covers is not listed at all. The starter policy uses `"escalate"` because it has no rules yet;
  those tools are then listed with neutral text and every call asks for approval.
- `[[servers]] descriptions = "schema"` (the default for `trust = "untrusted"`) or `"server"`
  ([ADR-0024](decisions/0024-untrusted-flow-tracking.md) section 9). `"schema"` always lists
  neutral text, even for reviewed tools; set `"server"` for a server whose reviewed descriptions
  should reach the model.

### Sensitive arguments (policy reference, [ADR-0023](decisions/0023-task-scope-claim.md))

A rule can mark the arguments whose value decides where a call's data goes. Mark each one with a
`[[rules.sensitive]]` table inside the rule:

```toml
[[rules]]
id = "send-mail"
server = "mail"
tool = "send_*"
impact = "send"
action = "allow"

[[rules.sensitive]]
argument = "to"            # the tool's argument name, as the tool defines it
kind = "recipient"         # recipient | url | path | identifier
values = ["lee@example.com"]   # optional: values the policy pins in advance
```

- **Kinds.** `recipient` is an address (case and a `mailto:` prefix do not matter). `url` is
  scheme, host, path and query: a changed path or query is a different value. `path` ignores
  case and separator style and also matches by trailing components, so `c.md` covers
  `/work/a/b/c.md`. `identifier` is an exact string, case folded.
- **Pinned values.** A call value that equals a `values` entry after that normalisation is in
  scope and is never reported as outside it. Every rule that matches
  the call contributes its own declarations. A value that is not pinned is reported to the
  pipeline as a sensitive value outside the static policy.
- **Cannot be judged: blocked.** If a marked argument is missing, is not a string, is empty, is
  longer than 2048 characters or cannot be normalised for its kind, the call is **blocked** with
  reason `policy.sensitive_unjudgeable` (the reason names the rule and the argument, never the
  value). It never lowers a stricter verdict from another rule.
- **`defaults.unnamed_sensitive`.** `"escalate"` (the default) asks for approval when a sensitive
  value is not pinned and the user's request does not name it. `"allow"` relaxes that to the
  static policy alone when no request was captured; it is a convenience switch, so leave the
  default unless the approvals become routine.

The starter policy writes a commented-out example rule marking `to` (recipient), `url` (url),
`path` (path) and `document_id` (identifier). Remove the leading `# ` to use it, change the
argument names to the ones your tools use, then check the file (the command is the same in
PowerShell; use `.\policy.toml` there and `./policy.toml` on Linux and macOS):

```
uv run mcp-security-proxy policy validate ./policy.toml
```

Status: the policy engine side (declaration, pinning, the block) is implemented. Asking for
approval when a value is not pinned, and using values from the user's request, belong to the
pipeline and intent work of ADR-0023 and are **planned**, not yet running here.

## 7. Backups and protected state

Before each write, `protect` copies every file it will change into a backup. Backups and the
record of what was protected are kept in the proxy's data directory, the `platformdirs` user
data path for `mcp-security-proxy` (on Windows `%LOCALAPPDATA%\mcp-security-proxy`; on Linux
`$XDG_DATA_HOME/mcp-security-proxy`, else `~/.local/share/mcp-security-proxy`):

- `clients/backups/<backup id>/` holds a manifest and the stored files (`<n>.bin`).
  `protect` prints `Backup <id> created.`
- `clients/protected.json` records, per protected entry, the exact original entry and a digest
  of the wrapped entry.

Both contain **environment values copied from your client configurations**: they stay in that
directory and are never printed. On POSIX the directories are created `0700` and files `0600`.
**On Windows no permissions are set**; they rely on your user profile. Old backups are never
pruned.

```powershell
# PowerShell: look at the backups (names only)
Get-ChildItem "$env:LOCALAPPDATA\mcp-security-proxy\clients\backups"
```

```sh
ls ~/.local/share/mcp-security-proxy/clients/backups     # Linux default
```

### What `restore` does

`restore` (all protected servers, or `restore SERVER_ID ...`) picks the case per file:

| The file now | What happens |
|---|---|
| Byte-identical to what `protect` wrote | The backed-up bytes are written back: the file is byte-identical to the original. |
| Changed (the client rewrote other parts), the wrapped entry untouched | Only that entry's `command` and `args` go back. You see the diff and are asked. The rest of the file is left alone. |
| The wrapped entry was edited by you | Refused. `--force` allows restoring it, and you are still asked. |
| You want an old file back over a changed one | `restore --backup ID --whole-file` and a confirmation that shows what is lost. Takes no `SERVER_ID` and no `--force`. |

Without a state record, the original entry is rebuilt from the arguments after `--`. `restore`
never deletes the policy file and says where it is. Running it twice changes nothing the
second time. `restore --dry-run` shows the plan without a terminal.

## 8. `status` and drift

`status` is read-only and works without a terminal. It prints, in order:

1. **Per file** (the project's files and every file the state names): each protected entry as
   `ok`, `drift: unwrapped` (the original command is back, or the entry is gone),
   `drift: changed` (still wrapped, but no longer the entry `protect` wrote) or `file missing`;
   then `wrapped-unmanaged` entries (they run the proxy but have no state record), unprotected
   stdio entries, and remote, plugin, system and managed entries as not covered. Entries are
   shown by name only.
2. **The policy**: its path, whether it is valid, and its approval mode (or that there is no
   `[approval]` section, so every escalation is blocked).
3. **Blocks per server over the last 7 days**, with the most common reason codes, read from
   the event files with size and line limits. Only server IDs and reason codes are shown. This
   includes hidden tools and withheld results.

Drift means a client or you changed a protected entry after `protect`. A running client may
write its own copy of its file over the change, so run `status` after using a client. For an
unwrapped entry, run `protect` again to wrap it; `restore` undoes a protection.

### `XDG_CONFIG_HOME` and `XDG_STATE_HOME` (POSIX)

- **`XDG_CONFIG_HOME`** moves the default policy path. User and local entries pass an absolute
  `--policy`, so they are unaffected, but project entries pass none. A client that does not
  forward the variable, such as Codex (from its source), starts the proxy with a different
  default path. `status` prints a warning when the variable is set.
- **`XDG_STATE_HOME`** moves the events directory. Codex does not forward `XDG_*` variables on
  POSIX (from its source), so a proxy it starts may write events under `~/.local/state` while
  your shell names `$XDG_STATE_HOME`. When the two differ, `status` reads events from both and
  names which is which. Pins and inspection records may then be kept twice, which never
  relaxes a decision. `approve` is not affected: it finds proxies through the temporary
  directory, which Codex forwards.

```sh
export XDG_STATE_HOME="$HOME/.state-test"
uv run mcp-security-proxy status
```

There is no PowerShell equivalent, because this does not apply on Windows: `platformdirs` uses
the Windows known folders there, so `XDG_*` variables do not move the proxy's directories, and
Codex forwards `USERPROFILE`, `APPDATA` and `LOCALAPPDATA` (from its source). On macOS the
installed `platformdirs` honours the `XDG_*` variables too, but macOS is not in CI
(**unverified**).

## 9. Known limits

- **Plugins and extensions are not covered.** Servers bundled by Claude Code plugins, Codex
  plugins and Gemini extensions are defined outside the files above; they are not listed one
  by one and cannot be protected. Claude Desktop extensions are likewise not covered.
- **Remote servers are not covered.** Only stdio servers can be wrapped.
- **System, managed and profile configurations** are listed (where the proxy can find them)
  and never written.
- **A running client may overwrite the change.** Close Claude Code first, quit Claude Desktop,
  and check `status` afterwards.
- **New servers are unprotected.** A server added later (for example with a client's own
  `mcp add` command) is not wrapped until you run `protect` again.
- **Some files cannot be protected automatically** (comments in Gemini settings, a file that
  does not round-trip); `discover` lists them with the reason.
- **Backups hold secrets** and, on Windows, have no permissions beyond your user profile.
- **A process running as you** can run the same commands in a terminal it controls; the
  interactive-terminal rule does not stop a same-user attacker (project brief section 2).
- **macOS** paths are not tested in CI; Claude Desktop and Gemini behaviour beyond the spikes is
  unverified; Codex `approve` is unverified.

For where each part of the design is recorded, see
[ADR-0016](decisions/0016-onboarding.md) and the [Phase 5 plan](plans/phase-5.md).
