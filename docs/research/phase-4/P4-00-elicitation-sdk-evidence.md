# P4-00: elicitation in the installed MCP SDK (evidence for the Phase 4 plan)

Claude Fable 5.2 design session, 2026-11-16 (AGENTS.md rule 11). Evidence only; the decisions
are in [the Phase 4 plan](../../plans/phase-4.md) and take effect only with the owner's
sign-off. Nothing was implemented and no client was run.

**What was checked.** The installed packages of the locked environment (`uv sync --locked`):
`mcp` 2.3.0 with `mcp_types`, and `cryptography` 50.0.2. Paths below are relative to the
environment's `site-packages`. Every line reference was read on 2026-11-16. Two throwaway
scripts (not committed) ran a low-level `Server` against the SDK's own `Client` in-process, in
both protocol eras; their output is quoted in section 4.

**What was not checked.** No real client (Claude Code, Codex CLI, Gemini CLI). Everything about
client behaviour comes from [S3](../S3-client-capabilities.md) and
[PX-01](../PX-01-product-ux-proposal.md) and is repeated here only where the plan depends on it.

## 1. Two eras, two ways to ask the client for input

The client's first request picks the era for the whole connection
(`mcp/server/runner.py:602` `serve_dual_era_loop`, then `_serve_legacy_stream` at `:717` or
`_serve_modern_stream` at `:755`).

| | Handshake era (2024-11-05 to 2025-11-25) | Modern era (2026-07-28) |
|---|---|---|
| Client capability | declared once at `initialize`; `ServerSession.client_capabilities` (`mcp/server/session.py:70`) | declared in the `_meta` envelope of **every** request; a `Connection` is built per request (`runner.py:781`, `mcp/server/connection.py:260` `from_envelope`) |
| Server-to-client request | allowed: `ServerSession.elicit_form(message, requested_schema, related_request_id)` (`session.py:351`) sends `elicitation/create` and awaits `ElicitResult` | **forbidden**: the request context has no back-channel (`runner.py:552` `_NoServerRequestsDispatchContext`, `connection.py:156` `NotifyOnlyOutbound`); `elicit_form` raises `NoBackChannelError` |
| How a tool call asks for input | awaits the elicitation inside the `tools/call` handler | the handler returns `InputRequiredResult(input_requests, request_state)` (`mcp_types/_types.py:2074`); the client answers by sending `tools/call` **again** with `input_responses` and the echoed `request_state` (`_types.py:871`, `:1449`) |
| JSON-RPC requests per approval | one `tools/call` | two `tools/call` requests with different IDs (`mcp/client/_input_required.py`: at most 10 rounds by default, `:23`) |

Supporting facts:

- The low-level `Server` accepts both return types from `on_call_tool`
  (`mcp/server/lowlevel/server.py:153`), and the serializer has a carve-out for
  `input_required` results (`runner.py:341`, `:356`; `mcp_types/methods.py:428`, `:438`).
- Request handlers run as tasks; only methods named `inline_methods` are awaited in the read
  loop (`mcp/shared/jsonrpc_dispatcher.py:609`, `:705`). Awaiting an elicitation inside
  `tools/call` therefore does not block the connection (confirmed by the probe).
- An abandoned outbound request is cancelled towards the peer
  (`jsonrpc_dispatcher.py:448`, `:848`), so a proxy-side timeout also withdraws the form.
- `Connection.check_capability` treats a missing `elicitation` capability as unsupported
  (`connection.py:453`, `:475`). The capability has two optional members, `form` and `url`
  (`_types.py:310-318`).
- The SDK's own client declares both `form` and `url` when an elicitation callback is set and
  nothing otherwise (`mcp/client/session.py:634-638`); useful for tests without a real client.

## 2. What a form can require

- `ElicitRequestFormParams(mode="form", message, requested_schema)` (`_types.py:1950`);
  `ElicitResult.action` is `accept`, `decline` or `cancel`, with optional `content`
  (`_types.py:2012`).
- A string field can carry `minLength`, `maxLength` and a `format` of `date`, `date-time`,
  `email` or `uri`; there is **no `pattern`**
  (`mcp_types/_v2025_11_25/__init__.py:1155-1163`). A form cannot make the client check a
  secret; the proxy must compare the answer itself.
- The SDK says in so many words that the answer may not come from a person: "If the client is
  an agent, it might decide how to handle the elicitation -- either by asking the user or
  automatically generating a response" (`mcp/server/elicitation.py:103-115`).

## 3. `requestState` is client-controlled

The modern-era retry is a new request that the client builds. The SDK ships
`RequestStateBoundary` (`mcp/server/request_state.py`): it seals outbound state and verifies
inbound state, bound to the method, the tool name, a digest of the arguments, an expiry and an
audience (`:255-282`), and rejects a bad one with "Invalid or expired requestState" (`:266`).
Low-level `Server` users must add it themselves (`server.py:451` `self.middleware`);
`RequestStateSecurity.ephemeral()` makes a per-process key (`request_state.py:140-149`).

The probe shows what the boundary does **not** do: a sealed state replayed with the same
arguments is accepted again until it expires. Single use has to be enforced by the server.

## 4. Probe output

Server: one tool; in the handshake era the handler awaits `elicit_form`; in the modern era it
returns `InputRequiredResult` with `request_state="approval-id-1"` on the first round and reads
`input_responses` on the second. Client: `mcp.Client(server, mode=..., elicitation_callback=...)`,
then `client.session.call_tool(..., allow_input_required=True)` to drive retries by hand.
Output is trimmed to the relevant lines.

Handshake era, client with an elicitation callback:

```text
era=2025-11-25 caps.elicitation=ElicitationCapability(form=..., url=...) can_send_request=True
client callback: mode=form message='Type ABC123'
legacy elicit result: action=accept content={'code': 'ABC123'}
final: 'ran after {"code": "ABC123"}' isError=False
```

Modern era, same client, with `RequestStateBoundary(RequestStateSecurity.ephemeral(ttl=120))`:

```text
era=2026-07-28 caps.elicitation=ElicitationCapability(form=..., url=...) can_send_request=False
modern elicit_form -> NoBackChannelError(Cannot send 'elicitation/create': this transport
  context has no back-channel for server-initiated requests.)
round 1: request_state=None
client callback: mode=form message='Type ABC123'
round 2: handler sees request_state='approval-id-1' answer=ElicitResult(action='accept', ...)
wire request_state (sealed) = v1.EpkkBZgDpU6KJ4YghrEEQ... len=243
retry [changed arguments] -> MCPError: Invalid or expired requestState
retry [forged state] -> MCPError: Invalid or expired requestState
retry [replayed state, same arguments] -> accepted: CallToolResult
retry [replayed again] -> accepted: CallToolResult
```

Edge cases (second script, no boundary):

```text
modern, no boundary, callback: wire request_state = 'plain-id'; handler sees state='plain-id'
modern, no boundary, no callback -> FAILED MCPError: Elicitation not supported
legacy, no callback (server elicits anyway) -> elicit raised MCPError: Elicitation not supported
legacy, server returns InputRequiredResult -> FAILED MCPError: Handler returned an invalid result
```

In both eras a client without the capability reported `caps.elicitation=None` to the handler
before anything was sent.

## 5. Conclusions the plan relies on

1. One approver needs **two delivery paths**. A design that only awaits `elicitation/create`
   cannot prompt on a modern-era connection at all. PX-01 reports that Claude Code negotiates
   2026-07-28 by default (not re-verified here), which makes the retry path the main one.
2. The capability must be read **per request**, not "at `initialize`": a modern connection has
   no `initialize`.
3. `InputRequiredResult` must never be returned on a handshake-era connection (the SDK rejects
   it as an invalid result), and `elicit_form` must never be called on a modern one.
4. An approval must be **single use and bound to the call** by the proxy's own state. The
   SDK's sealing rejects forged state and changed arguments but not a replay.
5. With an opaque random approval ID that is looked up in proxy memory, nothing else in
   `requestState` is trusted, so sealing adds no property the lookup lacks.
6. The comparison of the typed answer happens in the proxy; the schema can only require a
   non-empty string of a fixed length.
7. Both paths can be tested in CI with the SDK's in-process client and an elicitation
   callback; no real client is needed.

## 6. Open items for the kickoff spike (need a real client, isolated configuration)

- Which era current Claude Code and Codex CLI negotiate with a stdio server, and whether each
  renders a modern-era `input_requests` form the same way as `elicitation/create`.
- Whether the form's message is ever placed in the model's context, and exactly what a Claude
  Code `Elicitation` hook receives (PX-01 section 7 lists both as unverified).
- Codex: `_meta.sessionId` on `tools/call` and the form behaviour in the current release (S3
  inspected 0.163.0).
- Whether the client retries a modern-era call by itself after the form, or surfaces the
  intermediate result to the model.
