# Optional intent hook guide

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
reads the prompt and session fields, and stores a latest-prompt snapshot of destination digests.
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

## What is stored and how it is linked

The hook extracts supported email addresses and HTTP(S) authority hosts from the latest prompt.
It stores versioned SHA-256 destination digests, timestamps and bounded snapshots; it never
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
travels with the call to its result inspection. Intent never disables planned destination
provenance checks. Provenance is planned and requires a separately approved design.
