# Optional intent hook guide

Destination provenance is a separate optional defense, independent of weak intent. A matching
intent record cannot suppress its approval requirement. It observes supported destinations in
represented tool metadata and results within one proxy session; it cannot observe other proxies
or native/unproxied tools, establish authorship, or prove influence. Restart clears its in-memory
history. See [ADR-0014](decisions/0014-destination-provenance.md).

To enable it, add `[provenance]` to the proxy's policy. `capacity` defaults to 4096 and
accepts integers from 1 through 16384; it never evicts observations. On incomplete source
coverage, a protected call with a nonexempt recognized destination requires approval.
`raise_on` must include `send` and `high_impact`; `read` and `write` may be added. An optional
`[[provenance.exemptions]]` entry names an exact `server_id`, `tool_name`, `kind` (`host` or
`email`) and `value`. Exemptions affect only provenance; they do not override policy, intent,
guard or approval. With no approval channel, a required escalation blocks.

Matching uses exact supported email addresses and HTTP(S) host names, including mailto
recipients, with the extractor's canonicalization. Bare prose hosts, IP literals, unsupported
schemes, split or encoded destinations, binary content and unrepresented metadata are coverage
gaps. The ledger stores guessable destination digests and bounded source references in memory,
not source prose or prompt text; it does not provide guaranteed erasure from operating-system
dumps or swap. Source references identify only the first local observation, even if the content
was subsequently hidden or withheld.

Hook capture and proxy consumption are separate. The installed `UserPromptSubmit` hook invokes
`mcp-security-proxy hook user-prompt --client claude-code` and records bounded destination
digests independently of the policy loaded by `run`; removing that hook stops future captures.
The `[intent]` section enables the proxy to read and use those records. Without it, the proxy
does not read intent records or add intent-based decisions. Intent can raise escalation and
route a mismatched result to inspection; it never authorizes a call, lowers a verdict, skips a
guard, or replaces deterministic policy. See [ADR-0013](decisions/0013-intent.md).

## Enable the policy explicitly

In an isolated copy of the policy, add:

```toml
[intent]
ttl_s = 43200
scope = "latest_prompt"
host_match = "exact"
raise_on = ["send", "high_impact"]
```

`latest_prompt`, exact host matching, and raising on `send` and `high_impact` are the accepted
defaults. The options have separate effects:

- `scope = "session"` includes earlier unexpired mentions from this exact session. A previously
  mentioned destination can therefore match even when it is absent from the latest prompt,
  suppressing an intent mismatch question.
- `host_match = "subdomains"` lets a mentioned host cover its subdomains. This broadens matches
  and can reduce mismatch sensitivity or suppress an extra question.
- Adding `read` or `write` to `raise_on` expands the impact classes that can receive an
  intent-based escalation; it does not broaden destination matching.
- `ttl_s` must be greater than zero and at most 604800; it determines snapshot freshness and
  eligibility as described below.

Intent must preserve the baseline invariant: the same policy without a usable intent record
has the same decisions as it would without intent enabled. Any record may only add protection
relative to that no-record baseline; matching is not permission. Without `[intent]`, the proxy
does not read records and contributes no intent-based escalation or routing signal.

## Configure a Claude Code hook by hand

The proxy supports the `UserPromptSubmit` hook for Claude Code. It accepts hook JSON on stdin,
reads the prompt and session fields, and stores a latest-prompt snapshot of destination and scope digests.
It prints nothing and always exits 0, so it does not block prompt submission. Use only an
explicit, isolated project-scoped Claude Code hook configuration while evaluating it. Do not
point these examples at a real client configuration or paste credentials into them.

POSIX example for an isolated test project's `.claude/settings.json`:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "uv run mcp-security-proxy hook user-prompt --client claude-code"
          }
        ]
      }
    ]
  }
}
```

PowerShell example uses the same JSON in the isolated project's
`.claude/settings.json`; create that test file explicitly, then launch Claude Code with that
project as the working directory. The command string is also valid in PowerShell when run
directly:

```powershell
uv run mcp-security-proxy hook user-prompt --client claude-code
```

```sh
uv run mcp-security-proxy hook user-prompt --client claude-code
```

Use the hook command shown above exactly and keep the event configuration at the project's
scope. Remove the test hook after the isolated check. The hook is not installed automatically.
No live Codex hook or intent compatibility is claimed.

## Session taint marker and the `PostToolUse` hook (ADR-0024)

Each wrapped server runs its own proxy, so a proxy cannot see what another proxy, or a built-in
client tool, delivered to the same session. A **taint marker** links them. It is one empty file in
the intent state directory, named from the same versioned digest as the intent record plus a
`.taint` suffix, so the client name and session ID are not readable from it. A proxy creates it
when it delivers an untrusted source (ADR-0024 section 1) in a session linked as in ADR-0013
section 4 (`CLAUDE_CODE_SESSION_ID` for Claude Code). Without a session link a proxy tracks taint
in its own memory only.

- **Exclusive create.** Creation uses exclusive create, so two proxies marking at once leave one
  file and neither fails. A proxy never rewrites or removes a marker. Markers use the same
  private-file rules as the intent records and age out with the intent retention (seven days).
  They hold no bytes: no server, tool, URL or result text.
- **How a proxy reads it.** If this proxy marked the session, it reports `local`. Otherwise it
  reports `session` when the marker exists and `clean` when it does not. Any other error, such as
  an unreadable marker, a non-private directory or a symlink, reports `unknown`, which counts as
  tainted. Only `clean` means untainted. Each proxy also keeps the newest eight sources (server,
  tool, time) in memory for its escalation reasons; these are never written to disk.
- **The hook.** `mcp-security-proxy hook post-tool --client claude-code` handles Claude Code's
  `PostToolUse` event. It reads only `tool_name` and `session_id` from stdin, within the same
  input bounds as `user-prompt`. If the tool is in `defaults.hook_taint_tools` it creates the
  marker. The default list is `["WebFetch", "WebSearch"]`; add `Bash` or `Read` only if their
  output should count as untrusted in your setup. An empty list turns the hook off. The hook
  reads that one key from the policy given with `--policy PATH`, else from the user policy file.
  If it cannot read the key it uses the default list, which can only taint more. It prints
  nothing and always exits 0.

Add this next to the `UserPromptSubmit` entry in the same isolated project's
`.claude/settings.json`. The JSON is the same on POSIX and Windows:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "WebFetch|WebSearch",
        "hooks": [
          {
            "type": "command",
            "command": "uv run mcp-security-proxy hook post-tool --client claude-code"
          }
        ]
      }
    ]
  }
}
```

Keep `matcher` in step with `hook_taint_tools`. The hook checks the list itself, so a wider
matcher is safe but runs the command more often. To test by hand, pipe a sample event in:

```sh
echo '{"session_id":"test-session","tool_name":"WebFetch"}' | uv run mcp-security-proxy hook post-tool --client claude-code
```

```powershell
'{"session_id":"test-session","tool_name":"WebFetch"}' | uv run mcp-security-proxy hook post-tool --client claude-code
```

Use a throwaway session ID. The test leaves one empty `.taint` file in the intent state
directory; it expires on its own.

**Gap for clients without hooks.** Only Claude Code has this hook. A client without one, such as
Codex, gets per-proxy tracking only: a proxy sees untrusted results it delivered itself, but not
those from another server or from a built-in tool. A client with no session link also gets no
cross-proxy marker. With the hook installed, built-in tools outside `hook_taint_tools` stay
unseen. These gaps are not claimed as covered.

## What is stored and how it is linked

The hook extracts supported email addresses and HTTP(S) authority hosts from the latest prompt.
It stores versioned SHA-256 destination and scope digests, timestamps and bounded snapshots; it never
stores prompt text, raw destinations, URLs, transcript paths or prompt IDs. Digests are
guessable pseudonyms, not encryption. On POSIX, the store uses `0700` directories and `0600`
files and checks ownership and access modes; it rejects symlinks and non-regular records. On
Windows it relies on the per-user profile's default ACLs for these digest records. The store
does not independently enforce or verify that Windows ACL, so this is not a confidentiality
guarantee and is weaker than the explicit user-only DACL protecting approval credentials.

`ttl_s` controls freshness and whether snapshots are eligible for matching; it does not set a
guaranteed deletion time. The writer keeps bounded history for a fixed maximum of seven days,
independent of a proxy's configured TTL, with at most 128 snapshots and 4,096 digest entries
per record. Cleanup is best-effort: expired snapshots are ignored for matching, but their bytes
may remain until a later cleanup succeeds. Do not treat TTL expiry as secure erasure.

### Request-derived scope (ADR-0023)

Besides destinations, the hook records the sensitive values the prompt names, so the policy
can tell a value the user asked for from one a tool result or injected text introduced. It is a
deterministic local scan; no model reads the prompt. Per kind it extracts:

- recipients (email and `mailto:` addresses) and URLs (`http`/`https`, path and query kept);
- paths: tokens with a `/` or `\`, a `~`, `.` or drive prefix, or a bare file name with an
  extension (Windows and POSIX), and quoted file names;
- identifiers: tokens containing a digit or one of `- _ . : / #` (`#123` also gives `123`;
  `Close issue 8` gives `8`), and quoted literals.

- resource names: a plain word directly before or after a resource noun (`repository`, `repo`,
  `document`, `doc`, `file`, `folder`, `directory`, `channel`, `project`, `branch`, `ticket`,
  `page`, `table`, `database`, `bucket`, `workspace`, `team`, `board`, `list`, `issue`) is an
  identifier unless it is a determiner (`the`, `a`, `an`, `this`, `that`, `my`, `our`, `your`,
  `their`, `its`, `new`, `same`, `each`, `every`, `any`, `some`, `other`, `all`). `list the app
  repository` names `app`; `create a new document` names nothing.

Other plain dictionary words are not recorded, so the record is not a copy of the prose. For each
value the hook stores one SHA-256 digest of its canonical form (`core.scope.canonical`), tagged
with its kind. A call value is named when that digest is among the digests of the call value's
own forms; the forms of two values are never compared. A request naming `todo.md` covers
`/work/notes/todo.md`, but one naming `/work/notes/todo.md` does not cover `/etc/todo.md`.
Digests are guessable pseudonyms, as above, and share the snapshot, TTL and size bounds.

The record version is 3. A version 2 record still serves destination matching but gives no scope
information, so every sensitive value reads as not recorded until the next prompt replaces it
(the replacement drops the older snapshots). A prompt too large to scan whole removes the
record. A value written by someone other than the user (pasted text, a file the user quoted)
counts as named when it appears in the prompt: that residual is the same as for destinations.

Derived scope (amendment 2026-12-16): the values in the result of a call that was dispatched with
its scope settled (every sensitive value named or pinned, or the call approved) count as named for
the rest of the proxy session, so a resource a task just created can be used in the next call
without a prompt. Only a call whose impact is not `read` counts: read results carry the untrusted
content attacks hide in, so they never widen scope. A quarantined or withheld result adds
nothing. The values come from the result text through the same extractor as the request, live in
memory only (never on disk), hold at most 4096 digests and end with the proxy session.

At proxy startup, the intent source captures `CLAUDE_CODE_SESSION_ID` once and reads only the
record keyed by that exact client and session ID. It does not choose the newest record across
sessions. A missing, expired, malformed, unreadable, future-dated or mismatched-session record
behaves as absent intent. On POSIX, records with a foreign owner or permissive modes are also
ignored. Windows uses the default profile ACL assumption above and does not independently
verify foreign ownership. Session drift (including `/clear`) can leave the old
proxy linked to the old session until expiry; an absent read is not proof the user named no
destination. Codex session linking is unverified and unsupported by this guide; Gemini is not
supported for intent capture.

If a destination is not mentioned, or the complete set cannot be confirmed, configured impacts
may gain a fixed escalation reason. The proxy reassesses at approval dispatch, and a changed
basis makes an older approval stale. If an admitted call had an intent mismatch, that fact
travels with the call to its result inspection. Intent never disables the independently opt-in
destination provenance checks implemented under [ADR-0014](decisions/0014-destination-provenance.md).
