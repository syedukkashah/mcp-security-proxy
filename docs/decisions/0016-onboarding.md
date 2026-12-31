# ADR-0016: Client configuration discovery and consented onboarding

- **Status:** Accepted by the owner (2026-11-29). The choices below were approved with the
  Phase 5 plan (section 12, Q1-Q13, 2026-11-29); this record and the contract shapes in
  `clients/model.py` were accepted the same day.
- **Deciders:** project owner; orchestrator
- **Related:** [brief F1-F7](../project-brief.md), [Phase 5 plan](../archive/plans/phase-5.md),
  [S3](../archive/research/S3-client-capabilities.md), [PX-01](../archive/research/PX-01-product-ux-proposal.md),
  [ADR-0002](0002-python-tooling-stack.md), [ADR-0005](0005-policy-file-format.md),
  [ADR-0006](0006-mcp-transport-surface.md), [ADR-0015](0015-form-display-compatibility.md),
  [kickoff spike](../archive/research/phase-5/P5-00s-client-spike.md)

## Context

Until Phase 5 a user wires the proxy into each MCP client by hand. The brief (F) asks for
four commands: `discover` (read-only listing), `protect` (guided wrapping with backups),
`restore` (undo) and `status` (read-only health), and forbids writing any configuration
without explicit consent (F7).

Facts that constrain the design (Phase 5 plan section 2; client facts come from S3 and PX-01
and are **unverified** until the kickoff spike):

- Upstreams are stdio only (`transport/upstream.py`). Entries using `url`, `httpUrl` or an
  HTTP/SSE type cannot be wrapped.
- `run --server-id` accepts `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (`core/identifiers.py`); without
  a policy file `run` exits 2; with a policy and no `[approval]`, every escalation is blocked.
- Claude Code keeps local and user servers in `~/.claude.json`, a large file it rewrites
  itself; project servers are in `.mcp.json`. Codex uses TOML (`~/.codex/config.toml`,
  trusted `.codex/config.toml`). Gemini uses `settings.json` at user, project and system
  level. Plugin and extension servers live elsewhere.
- Only `tomlkit` edits TOML while keeping comments and layout; the standard library only
  reads it.

## Decision

We will add a `clients` package, imported only by `cli`, that may import nothing in the
package except `core`, and may not import `subprocess`, `socket`, `http` or `urllib.request`
nor call the process-starting `os` functions (enforced in `tests/unit/test_architecture.py`).
It never runs a client: writing through `claude mcp add` and similar commands is rejected,
because it depends on client versions, cannot be tested in CI and does not cover every scope.

1. **Scopes.** Read and write Claude Code project, local and user scopes; Codex user and
   trusted-project files; Gemini user and project files. List but never write system, managed
   and plugin scopes (`READ_ONLY_SCOPES`). Remote entries are listed as
   `not-supported (remote)`. A shadowed entry may be protected after a warning. Codex merges
   a server's fields across its user and project files (kickoff spike, 2026-11-29), so a Codex
   server name defined in more than one layer is listed as `not-supported (merged_layers)` and
   never wrapped (owner decision D1).
2. **Paths come from an injected environment.** Adapters compute locations from an
   environment mapping passed in, never from `Path.home()` or `os.environ`, so tests can never
   reach a real configuration. A session-wide test guard enforces this.
3. **The wrapped entry.** Only `command` and `args` change:
   `command = <proxy>`, `args = ["run", "--server-id", <id>, ("--policy", <absolute path>)?,
   "--", <original command>, *<original args>]` (`wrapped_invocation`). In user and local
   files the proxy is the absolute path from `shutil.which` (refuse if absent) and `--policy` is
   absolute; in project files the proxy is the bare `mcp-security-proxy` and no `--policy` is
   passed, so no machine path reaches version control. `--mode` is never passed.
4. **Server IDs** are the client's name when valid, otherwise sanitised; an ID with the same
   `fingerprint` (SHA-256 of canonical `[command, *args]`) is reused, a different one gets a
   client suffix, then `-2`, `-3`. The client-side name never changes.
5. **Consent is a security invariant, not a setting.** Writing needs an interactive terminal
   on stdin and stdout; otherwise `protect` and `restore` exit 2 and create nothing. Each
   server has its own question, default no, then the masked diff and starter policy, then a
   final confirmation. There is **no `--yes` flag**; tests inject a `Prompter`. `--dry-run`
   prints the plan without a terminal.
6. **Display.** Everything printed is escaped. Environment values are never placed in a
   `ServerEntry` (names only; `settings` accepts only `SETTING_KEYS`), and display masks
   credentials in arguments and URLs, including in diff context lines. The raw file stays in a
   `ConfigDocument`, whose `repr` omits it.
7. **Writes.** One `O_EXCL` lock per run. Per file: read bytes and SHA-256, plan, back up,
   re-read just before an atomic `os.replace` (restart the plan at most three times if the file
   changed; never merge), verify after. Keep BOM, newline style, trailing newline, indentation
   and POSIX mode; write through a symbolic link to its target; refuse hard-linked or read-only
   files. JSON is parsed strictly (duplicate keys rejected) and a file whose unchanged document
   does not re-serialise byte-identically is never written (`not_round_trippable`). TOML is
   edited with `tomlkit`, checked with `tomllib`, and needs a byte-identical `tomlkit` round
   trip. Before writing `~/.claude.json` the user is asked to close Claude Code.
8. **Backups and state.** Backups go to
   `platformdirs.user_data_path("mcp-security-proxy")/clients/backups/<backup id>/` with a
   versioned `manifest.json` (`BackupManifest`); stored files are named `<n>.bin` so a manifest
   cannot point outside its directory. Protected entries are recorded in
   `clients/protected.json` (`ProtectedState`) with the exact original entry and the digest of
   the wrapped entry. Both contain environment values: directories are created `0700` and
   files `0600` on POSIX; on Windows they rely on the user profile, as in Phase 4.
9. **Restore.** If the file's SHA-256 equals `sha256_after`, write the backup bytes back
   (byte-identical). If the file changed but the wrapped entry is unchanged
   (`wrapped_digest`), restore that entry's `command` and `args` only, show the diff and ask. If
   the user edited the wrapped entry, refuse unless `--force`, and still ask. Putting a whole old
   file back over a changed one needs `--backup <id> --whole-file` and a confirmation showing
   what is lost. Without a state record, the original is rebuilt from the arguments after `--`.
   `restore` never deletes the policy and is idempotent.
10. **Already wrapped.** An entry whose command is the proxy (bare name, absolute path,
    `.exe`, `uvx mcp-security-proxy`, `python -m mcp_security_proxy`) with first argument
    `run` is never wrapped again; without a state record it is `wrapped-unmanaged`.
11. **Starter policy.** Offered only when no policy exists; an existing policy is validated,
    never edited. It has `version = 1`, default `[defaults]`, one `[[servers]]` entry per
    protected ID with `trust = "untrusted"`, **no allow rules**, and
    `[approval] mode = "terminal-only"`. `protect` refuses to wrap anything if no valid policy
    would exist afterwards. The approval mode stays a user-editable policy setting.
12. **`status`** is read-only: per file, protected entries and drift (`ok`,
    `drift: unwrapped`, `drift: changed`, `file missing`), unmanaged and unprotected entries,
    the policy's validity and approval mode, and blocks per server over 7 days from bounded
    reads of the event files (IDs and reason codes only). Codex does not forward `XDG_*`
    variables on POSIX, so a proxy it starts may use the default state directory under `HOME`
    while the user's shell uses `XDG_STATE_HOME`: when the two differ, `status` reads events
    from both and says which (owner decision D2, 2026-11-29). Approval discovery is not
    affected; it uses the temporary directory, which Codex forwards.
13. **Dependency.** `tomlkit` becomes a runtime dependency (pure Python, MIT).

Out of scope: releasing quarantined results (PX-02 R3), Codex profiles as writable targets,
shadowing a shared `.mcp.json` entry in local scope instead of editing it (a follow-up), and
macOS-specific paths beyond what `platformdirs` provides (CI has no macOS).

## Consequences

- Most Claude Code servers sit in `~/.claude.json`, so onboarding covers them, at the cost of
  editing a file the client rewrites. A running client may overwrite the change; `status`
  reports it as drift, and the operator guide says to close the client first.
- Refusing non-round-trippable files may leave some configurations unprotectable by `protect`;
  they remain listed with the reason, and manual wrapping stays possible.
- Backups and the state file hold secrets copied from client configurations. They never leave
  the user data directory and are never printed.
- Protected servers start under a policy that asks in the terminal for every tool call until
  the user writes rules. That is deliberate (ADR-0005: no name-based allow heuristics).
- **Revisit when:** the kickoff spike contradicts a client fact above; a client changes its
  configuration format; remote upstreams are supported; or a client offers a stable,
  testable configuration API.

## Note 2026-11-29 (Phase 5 revision 2, Claude Desktop)

The owner added Claude Desktop as a fourth client, limited to discovering and rewriting the
local stdio servers in `claude_desktop_config.json` with the same rules as Claude Code's user
file (absolute proxy path, absolute `--policy`, strict JSON round trip). It is a single
user-scope file; remote entries and desktop extensions are listed as not covered. Adapters for
it start only after the P5-00s2 spike confirms the location and format; if the spike
contradicts this, it returns to a design call. The contract gains `ClientId.CLAUDE_DESKTOP`.

## Note 2026-11-30 (Phase 5 review, project entries that already start the proxy)

Amends decision 10 for project scope (owner decision, 2026-11-30). A repository's
`.mcp.json` can ship an entry that already starts the proxy with options `protect` never
writes into a project file, such as a project-supplied `--policy`, `--events` or `--mode`.
Shown as wrapped, it would read as protected while it runs under the repository's own rules.
In project scope, an entry counts as wrapped only in the exact form `protect` writes there: the
bare command `mcp-security-proxy` and, before the first `--`, exactly `run --server-id <id>`. Any
other entry that starts the proxy there (a project-supplied `--policy` or other option, a path
such as `./tools/mcp-security-proxy` to a file the repository ships, `uvx` or `python -m`) is
therefore `not-supported` with reason
`project_proxy_options`, shown as not covered in `discover`, `protect` and `status`, never
offered by `protect` and never counted as protected. `restore` can still rebuild the original
command from the arguments after `--`, naming the extra options by flag only. User and local
scopes keep decision 10 as written. The contract gains `EntryReason.PROJECT_PROXY_OPTIONS`.

The same review added two notices `protect` shows before writing a project file (it may be
shared, and Claude Code asks to approve a changed project server again), and the contract
additions approved by the orchestrator during implementation are recorded here for the owner:
`ClientAdapter.resolve` (precedence and merged layers across one client's documents) and
`ClientAdapter.parse` (a document from bytes, so restore can plan in memory).
