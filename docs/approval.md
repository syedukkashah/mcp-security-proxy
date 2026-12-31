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

## Tested Claude deployment: temporary terminal-only support

The observed Claude Code 2.1.330 deployment clips the form's server-owned disclosure.
Complete in-chat form display **failed**; Ctrl+O shows tool arguments, which do not replace
the proxy's reasons, impact, fingerprint or provenance evidence. On 2026-11-23 the owner
approved [temporary terminal-only compatibility](decisions/0015-form-display-compatibility.md).
Use these existing settings in your isolated policy copy:

```toml
[approval]
mode = "terminal-only"
in_chat = false
terminal = true
runtime_downgrade = "deny"
```

Keep `in_chat = false` explicit: explicit fields are reapplied to preset choices. Validate the
copy with `uv run mcp-security-proxy policy validate PATH_TO_POLICY`. When the client reports
a pending approval, run `uv run mcp-security-proxy approve` in another terminal, select the
entry, read every page through the end, and confirm one call. Then repeat the exact call in
the same client/proxy session before expiry. Read server, tool, impact, all fixed reasons,
fingerprint, complete arguments and any first-observation evidence, not just the entry summary.
If the terminal or complete display is unavailable, or approval expires, the action is denied;
there is no clipped-form alternative. Leave approval off if a secure terminal path is unavailable.
These commands and settings work in both PowerShell and POSIX shells; they install no client
configuration and do not opt the repository's example policy into approval.

The extra terminal and retry are a current convenience cost, not the intended final UX.
Ease of use, convenience and security together should guide smooth desktop-agent/LLM
integration for programmers new to proxies. Revisit after complete rendering is safely
verified or separately approved UI work; no desktop integration is implemented or promised here.
Other deployments may use source form support only after actual complete rendering is verified.
A newer binary or advertised form capability alone is insufficient, and no `clientInfo`
version guard is provided. See the [compatibility worklog](archive/worklogs/phase-4/P4-display-compatibility.md)
for the original display failure and the [completed revised owner smoke](archive/research/phase-4/P4-00s-closeout.md#revised-required-owner-smoke-complete-2026-11-23)
for the subsequent terminal disclosure and acceptance evidence, with its native, scripted and CI limits.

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

The default `secure` mode selects a typed in-chat form when the request advertises elicitation,
while `send`, `high_impact` and unknown-impact calls require the terminal. The form contains a
look-alike-resistant code bound to the displayed call. Client automation, including a hook or
form reviewer, can type that code; the code proves the exact form was answered, not that a
human authenticated or read the disclosure. The message-size limits bound serialized text;
they do not attest to complete UI rendering. The support restriction above applies even to
messages within those limits. `oversize = "terminal"` routes eligible oversized messages to
the terminal; `"deny"` blocks them. This setting does not detect client UI clipping.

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

## Sensitive values outside your request (ADR-0023)

A rule can mark arguments as sensitive (`[[rules.sensitive]]`, for example a recipient). When the
call carries such a value that your request or the policy does not name, the call escalates and
the question lists one `Out of scope: <argument>` line per argument. Nothing else about the
text varies: the value itself appears only in the arguments section.

- **Terminal only.** An agent client can answer an in-chat form, so this question is never
  shown there, whatever `in_chat` says. Approve it with `mcp-security-proxy approve`. With the
  terminal off, or no `[approval]` section, the call blocks.
- **No captured request.** Without the hook, an unsupported client or an expired capture, every
  sensitive value is out of scope when `defaults.unnamed_sensitive = "escalate"` (the default).
  `"allow"` is a convenience switch that skips the check in that case only.
- **Unchanged rules.** The check only raises a verdict. A call already blocked, or run in mode
  `none`, is not checked, and the fresh re-check before dispatch repeats it.
- **Validation.** `policy validate` warns when a rule declares sensitive arguments and there
  is no `[approval]` section, because every such escalation then blocks.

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
instance exists, including for a noninteractive strengthening command. With multiple reachable
candidates, a noninteractive mode change requires the full exact `--instance` ID. An explicit
missing ID or a disappearing selected instance is an error; the CLI never retargets another
process. Use explicit IDs in scripts for stable targeting. Weakening still requires the
configured opt-in and TTY confirmation described below.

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
