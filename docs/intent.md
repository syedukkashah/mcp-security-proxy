# Optional intent hook guide

Intent capture is off unless the policy loaded by `run` contains `[intent]`. Without that
section the proxy does not read intent records. The feature adds escalation reasons and can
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
defaults. Optional broader settings are `scope = "session"`, `host_match = "subdomains"`, and
adding `read` or `write` to `raise_on`. `ttl_s` must be greater than zero and at most 604800.
These choices can increase mismatches and questions; they cannot make a call safer or permitted.
Without `[intent]`, all intent behavior remains unchanged and no record is read.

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
guessable pseudonyms, not encryption. Local files and directory permissions follow ADR-0013;
retention is bounded and governed by `ttl_s`.

At proxy startup, the intent source captures `CLAUDE_CODE_SESSION_ID` once and reads only the
record keyed by that exact client and session ID. It does not choose the newest record across
sessions. A missing, expired, malformed, unreadable, foreign, future-dated or mismatched
session record behaves as absent intent. Session drift (including `/clear`) can leave the old
proxy linked to the old session until expiry; an absent read is not proof the user named no
destination. Codex session linking is unverified and unsupported by this guide; Gemini is not
supported for intent capture.

If a destination is not mentioned, or the complete set cannot be confirmed, configured impacts
may gain a fixed escalation reason. The proxy reassesses at approval dispatch, and a changed
basis makes an older approval stale. If an admitted call had an intent mismatch, that fact
travels with the call to its result inspection. Intent never disables planned destination
provenance checks. Provenance is planned and requires a separately approved design.
