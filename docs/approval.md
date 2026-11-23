# Approval operator guide

When destination provenance is enabled, a question can show the complete bounded first local
observation references for matching destinations. These identify a server, tool, surface and
proxy-generated event; they do not establish authorship or influence. The references are bound
to the approval and checked again before dispatch. If evidence changes, consent is stale.
Oversize questions use the configured terminal or deny behavior; they are never truncated.

Approval is optional. Without an `[approval]` section in the policy loaded by `run`, no
approver is created and every `ESCALATE` blocks with `escalation.unavailable`. The sample
policy does not opt in. Review [ADR-0011](decisions/0011-approval.md) and
[ADR-0012](decisions/0012-terminal-approval.md) before enabling approval.

## Opt in with policy

Start from a copy of `examples/policy.example.toml` in an isolated project directory. Add an
`[approval]` section and point `run --policy` at that copy:

This fully explicit example overrides the secure preset fields below. If you want a mode preset
to supply its defaults, omit the individual fields you want the preset to control.

```toml
[approval]
mode = "secure"
in_chat = true
terminal = true
terminal_only = ["send", "high_impact"]
oversize = "terminal"
timeout_s = 120
max_prompts = 20
runtime_downgrade = "deny"
mode_lease_s = 300
```

Validate and run the proxy using the same commands in PowerShell and POSIX shells:

```powershell
uv run mcp-security-proxy policy validate .\policy.toml
uv run mcp-security-proxy run --server-id example --policy .\policy.toml -- python -m fixture_server
```

```sh
uv run mcp-security-proxy policy validate ./policy.toml
uv run mcp-security-proxy run --server-id example --policy ./policy.toml -- python -m fixture_server
```

Replace `fixture_server` with the upstream command for a disposable test server. Do not edit
real client configuration to install it. The MCP client must already launch the proxy command
for the connection being tested.

The default `secure` mode allows a typed in-chat form when the request advertises elicitation,
while `send`, `high_impact` and unknown-impact calls require the terminal. The form contains a
look-alike-resistant code bound to the displayed call. Client automation, including a hook or
form reviewer, can type that code; the code proves the exact form was answered, not that a
human authenticated. A form is unavailable if it cannot show the full subject within its
limits. `oversize = "terminal"` routes eligible calls to the terminal; `"deny"` blocks them.

The policy also supports `mode = "terminal-only"` and `mode = "in-chat"`. Existing explicit
approval fields override their mode preset. Inspect effective settings with:

```powershell
uv run mcp-security-proxy policy validate .\policy.toml
```

```sh
uv run mcp-security-proxy policy validate ./policy.toml
```

Validation reports preset versus explicit values and which runtime transitions are available.
The prompt budget is per proxy session and shared across channels; `max_prompts` defaults to 20
and does not reset when the approval mode changes. Pending forms and terminal requests expire
after `timeout_s` (120 seconds by default); terminal grants also have a bounded lifetime. Late, declined,
cancelled, malformed, stale or unsupported answers block. A single approval covers one exact
call subject and is consumed once. Before dispatch the proxy rechecks policy, intent, pinning,
taint and the approval basis; a changed basis blocks as stale. No approval can override a
policy block or failed audit.

## Approve from a terminal

When a call requires terminal approval, the client receives a fixed pending notice. In another
terminal, run:

```powershell
uv run mcp-security-proxy approve
```

```sh
uv run mcp-security-proxy approve
```

The foreground menu displays the selected instance, effective mode and pending call summary.
Choose the displayed entry and explicitly approve or decline. It shows complete arguments in
bounded pages; navigation keys are interpreted only while paging. Text is escaped for terminal
control characters so displayed arguments cannot issue terminal control sequences. The UI
drains queued keys before a confirmation; repeated keys cannot confirm an action. Decline,
`q`, EOF or interrupt does not approve anything. Full subject display is required; oversized
subjects fail closed. The full arguments can remain in terminal scrollback or terminal capture;
that retention is outside the proxy's control. The proxy does not export an approval transcript.

Terminal approval grants one matching retry; it does not dispatch the blocked call. Return to
the client and have it repeat the exact server, tool and arguments in the same proxy session
before the grant expires (`timeout_s`, 120 seconds by default). Only that matching retry
consumes the grant once, after the proxy's fresh policy, intent, pinning, taint and basis checks.
A changed subject, expired grant or failed recheck does not dispatch the call.

If several eligible proxy instances are reachable, select one explicitly. `--instance` accepts
the full opaque instance ID. The CLI auto-selects only when exactly one reachable eligible
instance exists. A noninteractive mode change requires that exact ID; it never guesses or
redirects to a different process if the selected instance disappears.

```powershell
uv run mcp-security-proxy mode --list
uv run mcp-security-proxy mode --instance FULL_INSTANCE_ID
```

```sh
uv run mcp-security-proxy mode --list
uv run mcp-security-proxy mode --instance FULL_INSTANCE_ID
```

`approve` stays open after a decision; press `q` to leave or `m` to open that same instance's
mode menu. `mode` without a target opens the interactive menu. Secure (`1`), terminal-only
(`2`) and in-chat (`3`) choices change approval channels only; changing a mode never approves
a pending call. A stronger mode applies immediately. Weakening is denied by default. Only with
startup `runtime_downgrade = "confirm"` can a weaker mode be selected, and then only with a
TTY, a display of the exact effective differences and expiry, and a fresh default-no
confirmation. The weaker setting gets one monotonic 30–900 second lease (300 seconds by
default) and returns to the stronger configuration that preceded the lease. Repeating the
current mode does not renew it; confirmation cannot extend an active lease. Expiry is enforced
at control and dispatch checks as well as by a timer.

The downgrade option accepts the same-user risk: a process running as the same OS user may be
able to read endpoint credentials or imitate terminal input. TTY checks and typed codes do not
authenticate a human against same-user automation. Keep `runtime_downgrade = "deny"` unless
the operator accepts that limitation.

There is no `--all` target and no shell or environment default. Do not share endpoint tokens or
instance credentials. The terminal endpoint is enabled only when `[approval]` is present and
`terminal = true`; a missing endpoint, failed authentication, timeout, expired request or
incompatible protocol blocks. See the [Phase 4 traceability status](traceability.md) for
verification and remaining gates.
