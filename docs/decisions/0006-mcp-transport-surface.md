# ADR-0006: MCP transport surface for the stdio proxy

- **Status:** Accepted (2026-11-13)
- **Deciders:** project owner; orchestrator
- **Related:** [`../project-brief.md`](../project-brief.md) capability A (A1–A6), B3, E3, H1–H2;
  [ADR-0003](0003-mcp-foundation.md); [ADR-0004](0004-decision-model.md);
  [ADR-0007](0007-content-marking.md); [`../plans/phase-2.md`](../archive/plans/phase-2.md);
  [`../research/S4-mcp-proxy-foundation.md`](../archive/research/S4-mcp-proxy-foundation.md)

## Context

ADR-0003 chose the `mcp` 2.x low-level `Server` (facing the client) plus a client session
(facing the upstream server), forwarding an explicit allowlist of methods. Spike S4 (2026-11-13,
Windows only, `mcp` 2.3.0) built a throwaway proxy on that design and observed:

- `Server.run` serves both protocol eras: the handshake era (`initialize`, revisions
  2024-11-05 to 2025-11-25) and the modern era (2026-07-28, per-request `_meta` envelope,
  `server/discover`). The client's first request decides the era of the connection.
- The upstream era is negotiated independently, by API choice. All eight combinations of client
  era and upstream era forwarded `tools/list` and `tools/call`. Forcing `discover()` against a
  handshake-only upstream fails.
- Unregistered methods return `-32601`; capabilities follow the registered handlers.
- Modern-era `list_changed` travels only on `subscriptions/listen` streams, on both legs.
- Cancellation propagates to the upstream without proxy code.
- The SDK starts the upstream with a 12-variable environment allowlist unless `env` is passed.
- A 2026-era upstream stamps its own `serverInfo` into result `_meta`; forwarding results
  unchanged leaks the upstream identity to the client.
- `stdio_server()` cannot end while the client holds stdin open, so the proxy cannot exit on its
  own after an upstream crash. Output written before `stdio_server()` is entered reaches stdout.
- `fastmcp` proxying is fail-open by default (it mirrors resources, prompts, sampling,
  elicitation and request `_meta`). S4 recommends keeping the low-level design.

Linux behaviour and real clients were not exercised; they are covered by P2-05 (CI) and P2-08.

## Decision

We will keep the low-level design of ADR-0003 and implement it in `src/mcp_security_proxy/transport/`,
the only package that imports `mcp` or `mcp_types`.

### 1. Method allowlist (both eras, client-facing)

Only these handlers are registered. Everything else returns `-32601` and is not advertised.

| Direction | Methods |
|---|---|
| Requests from the client | `initialize` and `ping` (handshake era; registered by the SDK), `server/discover` (modern era; registered by the SDK), `tools/list`, `tools/call`, `subscriptions/listen` (modern era, `tools` changes only) |
| Notifications from the client | `notifications/initialized`, `notifications/cancelled` |
| Notifications to the client | `notifications/tools/list_changed` (handshake era, standalone channel; modern era, on listen streams with the SDK's acknowledgement) |

Resources, resource templates, prompts, completion, logging, sampling, roots and elicitation are
**not** proxied in Phase 2: passing them through would bypass inspection. A unit test asserts that
the server's registered request methods equal this allowlist, so a new SDK default handler fails
the build instead of silently widening the surface.

### 2. Upstream session

- Use `ClientSession` over `stdio_client`. Negotiate **handshake first** (`initialize()`); if the
  upstream answers that request with an MCP error, retry once with `discover()` on the same
  connection. Never force `discover()` first: most deployed servers are handshake-only, and a
  non-SDK server may misbehave on an unexpected `server/discover`.
- When the upstream negotiated 2026-07-28, hold one `subscriptions/listen` stream for
  `tools_list_changed`, drain it, and treat its failure as an upstream failure (§6) without
  cancelling responses still being written.
- `tools/list` follows `nextCursor` upstream and returns one complete, unpaginated list to the
  client, bounded at 50 pages and 1,000 tools; exceeding a bound is an upstream failure.
- Environment: pass `env=dict(os.environ)`. The client already gives the proxy the environment
  intended for the server (its config entry's `env`), so inheritance gives the upstream exactly
  what it would have had without the proxy; the SDK allowlist would break servers that read
  credentials from the environment. Working directory: inherited (`cwd=None`).
- The upstream's stderr goes to the proxy's stderr.

### 3. Startup order and stdout

1. Parse arguments; load the policy and open the pin store (`deterministic` mode). A missing or
   invalid policy prints one line to stderr and exits 2 **before** anything else starts.
2. Configure logging to stderr. Nothing is ever written to stdout except MCP frames.
3. Enter `stdio_server()`, then start the upstream session in the background. `initialize` is
   answered immediately (handshake capabilities are static). `tools/*` handlers wait for
   "upstream ready" for at most 30 s; a timeout or start failure is an upstream failure.

### 4. Tool listing

- Every upstream `Tool` is translated to a `ToolDescriptor`. Its name is validated with
  `core.validate_tool_name`; invalid names, and names listed more than once, are dropped and
  recorded with `record_transport_block(INVALID_TOOL_NAME | DUPLICATE_TOOL_NAME,
  TOOLS_CHECKED, ...)` (with `tool_name=None` for invalid names).
- The rest go through `pipeline.check_tools(..., complete_for=server_id)`, which also prunes
  descriptors the server stopped listing.
- **`BLOCK` → hidden; `ALLOW` and `ESCALATE` → listed.** An escalated tool stays visible so that
  Phase 4 approval can work; its calls are blocked until then (E3).
- The client receives a **sanitized** `Tool` rebuilt from the descriptor: `name`, `title`,
  `description`, `inputSchema`, `outputSchema` and the four annotation hints. `_meta`, `icons`,
  `execution`, annotation `title` and anything else are dropped.
- *Amended 2026-11-13 (P2-08 finding F1).* In `deterministic` mode the client-facing `Tool` also
  **omits `outputSchema`**, so the client does not expect structured results (§5). The pin
  fingerprint still covers the upstream's real `outputSchema`. Mode `none` forwards it.
- *Known limit (P2-09 m6).* In Phase 2, tool names, titles, descriptions and input schemas
  (including property descriptions) reach the agent unmarked and uninspected. Pinning detects
  later changes, not a description that is poisoned from the first listing. Inspecting them is
  Phase 3 work (guard).

### 5. Tool calls and results

- The proxy generates a fresh `call_id` per call and the session ID (`uuid4().hex`) once per
  process; neither comes from the client.
- The tool name is validated first. An invalid name is a block
  (`record_transport_block(INVALID_TOOL_NAME, CALL_CHECKED, ..., tool_name=None)`).
- `pipeline.check_call`. On anything but `ALLOW`, the upstream is **not** called and the client
  gets `CallToolResult(isError=True)` with one text item:
  `Blocked by mcp-security-proxy policy (<reason codes>). The tool was not run.`
  No arguments, tool output or rule text appear in it.
- On `ALLOW`, call the upstream, translate the result to a `ToolResult`, and run
  `pipeline.check_result`. On anything but `ALLOW`, the client gets
  `CallToolResult(isError=True)`: `Blocked by mcp-security-proxy policy (<reason codes>). The tool result was withheld.`
- On `ALLOW`, in `deterministic` mode, apply the injected `ResultMarker` (ADR-0007). Then
  **rebuild** the client result from `content`, `structuredContent` and `isError` only; upstream
  result `_meta` is dropped.
- *Amended 2026-11-13 (P2-06 review).* The client's content comes from the `ToolResult` the
  marker returned, never from the original upstream blocks, or marking would be lost. Upstream
  content block *i* is translated to `ToolResult.items[i]` (one item per block, same order). An
  embedded text resource becomes `ContentItem(kind="resource", text=..., uri=..., mime_type=...)`.
  On rebuild, a `text` item becomes a new `TextContent` with the item's text; a `resource` item
  whose upstream block was an embedded text resource becomes a new embedded `TextResourceContents`
  with the item's text and the original `uri` and `mimeType`; every other block (image, audio,
  blob resource, resource link) is passed through as a sanitized copy without `_meta`.
- *Amended 2026-11-13 (P2-08 finding F1: Claude Code shows `structuredContent` to the model,
  bypassing marking).* In `deterministic` mode, after `check_result` allowed the result and
  before the marker runs, structured output becomes text: the `ToolResult` passed to the marker
  has `structured=None`, and if it has no item of kind `text`, one is appended with
  `json.dumps(structured, ensure_ascii=False, sort_keys=True)` (only when `structured` is not
  `None`). The client result then carries **no `structuredContent`**. On rebuild, items beyond
  the upstream block count are synthesized text items and become new `TextContent`. Mode `none`
  forwards `structuredContent` unchanged.
- *Amended 2026-11-13 (F1 refinement, owner-approved; supersedes the "no item of kind `text`"
  condition above).* Dropping the structured part whenever a text item exists lost data that
  servers sent only in `structuredContent` (for example, when the text is a short summary). The
  rule applies in every mode where `core.marks_results(mode)` is true (today `deterministic`;
  every new mode must be classified there, and a unit test fails otherwise).
  1. **Duplicate check.** The structured part is a duplicate if some item of kind `text` parses
     as JSON whose `core.canonical_json` equals `canonical_json(structured)`. Parsing rejects
     NaN and Infinity, skips text over 1 MiB, and treats `ValueError` and `RecursionError` as
     "no match". The check is slightly over-strict (`1` and `1.0` differ) and always fails
     toward appending, which costs size but loses nothing. Only `text` items are searched,
     not embedded text resources; that too only fails toward appending.
  2. **Append.** If no text item is a duplicate (including when there is no text item), one
     synthesized `text` item is appended with `canonical_json(structured)`, or with
     `core.lenient_json(structured)` if the strict form fails (NaN, Infinity). Note
     `STRUCTURED_APPENDED`; otherwise note `STRUCTURED_DUPLICATE_DROPPED`.
  3. **Cap.** An appended item longer than 50,000 characters is cut to 50,000 characters,
     followed by `\n[structured output truncated: <shown> of <total> characters]`. Note
     `STRUCTURED_TRUNCATED`. The cap applies to the appended item only.
  4. **Collision check** on the exact result that will be sent: if
     `marker.would_withhold(converted)`, note `MARKING_COLLISION_WITHHELD`.
  5. `pipeline.check_result(call, upstream_result, ctx, notes=...)` with the **upstream result
     as received** (so the `content` and `structured_content` digests identify what the server
     sent) and the notes as `core.ResultNote` members, never strings.
  6. On `ALLOW`, mark the converted result and rebuild; the client result has no
     `structuredContent`.
- *Known limits (F1 refinement).* Summary text plus up to 50,000 characters of appended JSON can
  exceed a client's display limit (Claude Code saves results over 50,000 characters to a file;
  Codex falls back to 10,000 bytes; S3). The markers survive in Claude Code's file, so this is
  not a marking bypass, but the client may truncate. Output grows only when the server did not
  already repeat the structured data in its text.
- *Known limit (non-finite numbers).* The SDK's stdio server writes messages with
  `model_dump_json`, and Pydantic serializes NaN and Infinity as `null`
  (`mcp/server/stdio.py:203`). In mode `none`, "forwarded unchanged" therefore does not hold
  literally for non-finite numbers in `structuredContent`: the client receives `null`. The
  event's `structured_content` digest still covers the upstream value. In `deterministic` mode
  the values reach the client as text (the lenient JSON form). Accepted for the baseline mode;
  pinned by `test_mode_none_sends_non_finite_numbers_as_null`.
- *Amended 2026-11-13 (P2-09 M1: untrusted free text in non-text blocks reached the client
  unmarked).* In every mode where `marks_results(mode)` is true, every string an upstream
  controls in a result block is either marked, bounded or dropped:
  1. **Resource links** become text. Mapping renders a `resource_link` block's `name`, `title`,
     `description`, `uri` and `mimeType` (lines `resource link`, then `name: ...`, and so on for
     the fields that are present) into the item's `text`, in every mode, so the event's content
     digest covers them. In marking modes the item is marked like a text item and rebuilt as a
     `TextContent` at the same position; the link block, its `icons` and `annotations` are not
     forwarded. Mode `none` forwards the original block.
  2. **Text blobs** become text resources. An embedded blob resource whose MIME type is
     `text/*` and whose blob decodes as UTF-8 (strict) is mapped like an embedded text resource
     (its decoded text is digested, and marked and rebuilt as `TextResourceContents` in marking
     modes). Other blobs pass as blobs.
  3. **MIME types** on every forwarded block (image, audio, embedded resources) keep only a
     `type/subtype` matching `[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}`;
     parameters are dropped, and any other value becomes `application/octet-stream`.
  4. **URIs** of forwarded embedded resources must be 1 to 2,048 printable ASCII characters
     with no whitespace (`0x21`-`0x7E`); any other URI is replaced with
     `urn:mcp-security-proxy:withheld-uri`.
  5. `annotations` are dropped from forwarded blocks.

  The synthesized text takes part in the collision check. *Known limit:* a valid URI is still
  attacker-chosen text (bounded to 2,048 non-space ASCII characters), and image and audio data
  is forwarded as given.
- *Amended 2026-11-13 (P2-09 m4: one event per result).* The order of §5's F1 refinement steps
  4 to 6 changes: after the collision check, the transport **marks and rebuilds first**, then
  calls `check_result(call, upstream_result, ctx, notes=...)` and sends the prebuilt result only
  on `ALLOW`. If marking or rebuilding raises anything, the transport records
  `record_transport_block(MARKING_FAILURE, RESULT_CHECKED, ...)` and does not call
  `check_result`, so every result has exactly one `result_checked` event, and the client gets
  the fixed withheld error.
- *Amended 2026-11-13 (P2-09 m1, m3).* `ProxyServer` raises `ValueError` at construction when
  `marks_results(mode)` is true and no marker is given, so a marking mode can never run
  unmarked. The pure result conversion (structured output and the M1 rules that need no SDK
  types) lives in `marking.py`, which imports only `core`, so Phase 6 evaluation can reuse the
  exact deterministic result path; `transport` keeps only the SDK-specific mapping and rebuild.
- An upstream result with `isError=True` is an ordinary result: checked, marked and forwarded.
- A cancelled call has a `CALL_CHECKED` event and no result event. Phase 2 records no separate
  cancellation event.

### 6. Upstream failure

An upstream crash, a closed connection, a protocol or validation error, an `InputRequiredResult`
or a startup timeout:

- the in-flight request gets an MCP error `-32603` with the fixed message
  `Upstream MCP server failed; the tool did not return a result.`;
- one event: `record_transport_block(UPSTREAM_FAILURE, RESULT_CHECKED | TOOLS_CHECKED, ...)`;
- if the upstream process is gone, the proxy enters **degraded serving**: every later `tools/*`
  request gets the same fixed error, until the client closes stdin, and then the proxy exits
  with code 1. Background-task failures must never cancel the server before pending responses
  are flushed.

Degraded serving was observed to exit cleanly in S4. A forced exit (`os._exit` after flushing)
was not verified, so it is not adopted.

### 7. Modes

- `deterministic` (default): policy, pinning and content marking.
- `none`: the evaluation baseline. The pipeline allows everything (`pipeline.defense_disabled`)
  and records events; no policy file is needed and the pin store is not touched; no marking.
  Transport integrity checks (§4–§6) still apply in every mode.

### 8. Not in scope

Streamable HTTP and other transports (the `transport/` package boundary is the A6 extension
point), resources and prompts, progress forwarding, approvals and elicitation (Phase 4).

*Amended 2026-11-19 (Phase 4, [ADR-0011](0011-approval.md), accepted 2026-11-20):* the proxy's own approval
questions are in scope. The client-facing method allowlist (§1) is unchanged. In the handshake
era the proxy may send `elicitation/create` while it handles a `tools/call`. In the 2026-07-28
era a `tools/call` result may be `InputRequiredResult`, and the retry is checked from the start.
Relaying an upstream server's own elicitation or `InputRequiredResult` stays out of scope and
is still an upstream failure (§6).

## Consequences

- The proxy's surface is small and fails closed by construction, and the allowlist test catches
  SDK drift.
- Clients that rely on resources or prompts from a proxied server lose them in Phase 2. That is
  documented in the README. An upstream's `InitializeResult.instructions` are not forwarded
  either (untrusted text; the proxy sends none of its own) (P2-09 O5).
- Tool pins are checked at listing time only. An upstream that changes behaviour without
  re-advertising its tools cannot be detected (P2-09 O4).
- Hiding blocked tools can confuse users; the event log records why, and `policy validate` helps.
- Full environment inheritance means the proxy does not narrow what the upstream sees. Narrowing
  it is a possible later hardening step, not a Phase 2 goal.
- After an upstream crash the client sees a server that answers every tool request with an error
  until it restarts the proxy. Revisit if real clients handle this poorly (P2-08).
- Revisit the upstream negotiation order if modern-only servers become common.
