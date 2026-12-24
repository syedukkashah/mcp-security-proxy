# S4: MCP proxy foundation on the installed `mcp` 2.3.0 SDK

- **Task:** P2-01, spike S4 ([phase-2 plan](../plans/phase-2.md) §4). Informs the P2-02 contract
  (ADR-0006) and P2-03 (transport).
- **Checked:** 2026-11-13, on Windows 11 (10.0.26300), CPython 3.12.6, `mcp` 2.3.0 and
  `mcp-types` 2.3.0 from the worktree's `.venv` (`python -m uv sync --locked`).
- **Status:** research only. A throwaway prototype (about 740 lines in five files) lived in a
  session temp directory **outside the repository** and was run with
  `python -m uv run python <file>`. **It is not committed.** No file under `src/`, `tests/`,
  `pyproject.toml` or `uv.lock` was changed. No real MCP client configuration was read, and no MCP
  client application was launched; the SDK client drove every test.
- **Linux was not exercised.** Every observation below is from Windows.

Citation convention: `mcp/...` and `mcp_types/...` paths are relative to the venv's
`site-packages` and refer to the installed 2.3.0 sources. Machine-specific paths in command output
are shortened to `%TEMP%\...`.

## Summary

The handler-level design of ADR-0003 and phase-2 plan §3 works on `mcp` 2.3.0, in both client
eras and against upstream servers of either era. Nothing found requires a new dependency or a
change of direction. Several details of plan §2–§3 need correcting before the contract freezes.
They are listed under [Recommendations for ADR-0006](#recommendations-for-adr-0006-and-deviations-from-phase-2md-23).

### What worked (observed)

| Area | Result |
|---|---|
| Client eras | An SDK client connected to a low-level `Server` run by `Server.run` with `initialize()` (2025-11-25) **and** with `discover()` (2026-07-28). |
| Upstream eras | `ClientSession` over `stdio_client` negotiated either era by API choice. Every combination of client era × upstream era forwarded `tools/list` and `tools/call` (8 of 8). |
| Fail-closed refusal | A blocked call returned the proxy's own `CallToolResult(isError=True)`, and the upstream log shows it was never invoked. `resources/list`, `prompts/list`, `completion/complete`, `logging/setLevel`, `resources/subscribe` and an unknown `vendor/custom` all returned `-32601 Method not found`. Only `tools` was advertised. |
| Descriptor sanitizing | Rebuilding `Tool` from an explicit field list dropped `_meta`, `icons`, `execution` and `annotations.title`. |
| `list_changed` | Propagated upstream → proxy → client in all four era combinations, once the proxy holds a `subscriptions/listen` stream on modern upstreams and serves `subscriptions/listen` to modern clients. |
| Cancellation | A client cancel interrupted the proxy handler, which cancelled the upstream request automatically, in all four era combinations. The connection stayed usable. |
| Windows lifecycle | Stdin close: the proxy exited in about 0.25 s and the upstream exited **gracefully**. Hard-killing the proxy, either the venv launcher or the real interpreter, killed the upstream within 0.2 s. `Get-Process python` found no orphans after any test. |
| Upstream crash | The pending `call_tool` raised `MCPError(-32000, 'Connection closed')` about as soon as the child died, and the proxy mapped it to a fixed `-32603` error for the client. |
| stdout hygiene | While `stdio_server()` is active, stray `print()` output goes to stderr. Raw-frame tests found 0 non-JSON-RPC lines on the proxy's stdout in either era. |

### What did not work, or needs design work (observed)

1. **`discover()` against a handshake-only upstream fails** with `MCPError: Method not found`.
   The upstream side must use the SDK's `auto` negotiation, not a forced era.
2. **Modern-era `list_changed` is invisible unless subscribed.** On a 2026-07-28 connection the
   SDK drops bare change notifications. The proxy must serve `subscriptions/listen` (client side)
   and open one itself (upstream side). Without that, the modern upstream → proxy leg failed.
3. **Upstream results leak the upstream's identity.** A modern upstream stamps
   `_meta["io.modelcontextprotocol/serverInfo"]` on results. Passed through unchanged, the client
   saw `s4-upstream` instead of the proxy, even on a handshake-era client wire. Rebuilding the
   result fixes this.
4. **The upstream does not inherit the proxy's environment by default.** `stdio_client` passes
   only a 12-variable allowlist. This contradicts plan §3 ("inherited from the proxy process")
   unless the transport passes `env=dict(os.environ)`.
5. **The proxy cannot exit on its own while the client keeps stdin open.** `stdio_server()` waits
   for stdin EOF. After an upstream crash the prototype logged "shutting down" but stayed alive
   for the full 10 s window, and exited only when the client closed stdin.
6. **Output before `stdio_server()` is entered corrupts the wire.** A `print()` between upstream
   negotiation and `stdio_server()` reached the client's stdout.
7. The first version of the prototype let the upstream `listen` task's failure crash the task
   group **before** the `tools/call` error response was written, so the client hung until its own
   15 s timeout. This was fixed in the prototype. P2-03 must handle `SubscriptionLost` and
   `MCPError` from the listen stream (both were observed).

## Method

Prototype files (temp directory, not committed):

| File | Role |
|---|---|
| `upstream.py` | Low-level `Server` fixture with tools `echo` (rich descriptor: `title`, `outputSchema`, `annotations`, `icons`, `execution`, `_meta`), `danger`, `slow` (10 s sleep, logs cancellation), `crash` (`os._exit(3)` mid-call), `mutate` (adds a tool and sends `list_changed` in both eras) and `env`. Mode `dual` uses `Server.run`; mode `handshake` uses `serve_loop` (handshake-only); mode `noisy` writes junk to stdout first. Every event goes to a JSONL log. |
| `proxy.py` | The handler-level proxy: low-level `Server` facing the client, `ClientSession` + `stdio_client` facing the upstream. `--upstream-era legacy|modern|auto`, `--inherit-env`, `--rebuild-results`, `--stray-print`. |
| `driver.py` | SDK `ClientSession` driver. Scenarios `matrix`, `listchanged`, `cancel`, `crash`, `env`, `rebuild`. |
| `lifecycle.py` | Raw JSON lines over `subprocess.Popen`, so PIDs are observable. Scenarios `stdin-close`, `kill-proxy`, `kill-real`, `crash-idle`, `hygiene`, `stray`. |
| `client_modes.py` | Public `mcp.client.Client(StdioServerParameters, mode=...)` against the fixture. |

Commands were run from the worktree root as
`python -m uv run python <tempdir>/<file> <scenario> [era]`. Output excerpts below are verbatim
apart from shortened paths and trimmed lines.

---

## Q1. Server side, both eras

**Answer: yes, both eras work with one `Server.run` call, and the client picks the era.**

- `Server(name, on_list_tools=..., on_call_tool=..., ...)`: handlers are constructor arguments
  (`mcp/server/lowlevel/server.py:129-207`), stored in a method → handler table
  (`server.py:458-474`). `ping` and **`server/discover`** are always registered
  (`server.py:459-460`). The modern discovery method is `server/discover`, not `discover`.
- `Server.run` → `serve_dual_era_loop` (`server.py:703-730`, `mcp/server/runner.py:602-646`). The
  first request decides the era for the whole connection: a non-`initialize` request whose
  `params._meta` contains `io.modelcontextprotocol/protocolVersion` opens a modern connection,
  and anything else opens a handshake one (`runner.py:627-644`, `_has_modern_envelope` at
  `runner.py:504-517`). Afterwards, an enveloped request on a handshake connection gets
  `INVALID_REQUEST` (`runner.py:741-746`), and `initialize` on a modern connection gets
  `UNSUPPORTED_PROTOCOL_VERSION` (`runner.py:772-777`).
- `initialize` negotiates one of `2024-11-05 … 2025-11-25`, falling back to `2025-11-25`
  (`runner.py:420-426`, `mcp_types/version.py`). The modern era is `2026-07-28` only.
- **How the client chooses:**
  - `ClientSession.initialize()` (`mcp/client/session.py:651-673`) gives the handshake era;
    `ClientSession.discover()` (`session.py:757-793`) gives the modern era.
  - The public high-level `mcp.client.Client` takes `mode="legacy" | "auto" | "<modern version>"`
    (`mcp/client/client.py:79-81`, `335-342`, `462-467`). `auto` runs `negotiate_auto`
    (`mcp/client/_probe.py:52-92`): probe `server/discover`, fall back to `initialize`.
- **Capabilities differ by era.** The handshake era answers `initialize` from
  `create_initialization_options(...)` (`runner.py:428-444`). The modern stream never uses those
  options (`runner.py:755-812`). `server/discover` derives capabilities live from the registered
  handlers, with `listChanged` true **only if `subscriptions/listen` is served**
  (`server.py:567-637`, especially `596-598`, and `672-687`).

Evidence (`driver.py matrix`, two of ten cells):
```
=== client=legacy  upstream=dual/legacy ===
client-side protocol: 2025-11-25
proxy capabilities: {'tools': {'listChanged': True}}
...
=== client=modern  upstream=dual/modern ===
client-side protocol: 2026-07-28
proxy capabilities: {'tools': {'listChanged': True}}
```

## Q2. Upstream side

**Answer: `stdio_client` + `ClientSession` works. The era is chosen by API call. Use `auto`.**

```python
params = StdioServerParameters(
    command=cmd[0], args=cmd[1:], env=dict(os.environ) if a.inherit_env else None
)
async with stdio_client(params) as (ur, uw):
    async with ClientSession(ur, uw, message_handler=on_upstream_message) as up:
        if a.upstream_era == "legacy":
            await up.initialize()
        elif a.upstream_era == "modern":
            await up.discover()
        else:
            await negotiate_auto(up)  # mcp.client._probe (private)
```

- The upstream era is independent of the client-facing era (plan §2 fact 5 confirmed). All eight
  working cells of the matrix forwarded correctly, for example a modern client with a handshake
  upstream:
  ```
  === client=modern  upstream=handshake/auto ===
  client-side protocol: 2026-07-28
  upstream saw calls: [('echo', '2025-11-25')] | danger invoked: False
  proxy stderr: [proxy] upstream negotiated: 2025-11-25 | [proxy] client era 2026-07-28 call echo | ...
  ```
  and a handshake client with a modern upstream:
  ```
  === client=legacy  upstream=dual/modern ===
  client-side protocol: 2025-11-25
  upstream saw calls: [('echo', '2026-07-28')] | danger invoked: False
  ```
- `auto` against an SDK 2.3 dual-era upstream picks 2026-07-28. Against a handshake-only upstream
  (`serve_loop`) it falls back to 2025-11-25. **Forcing `discover()` against a handshake-only
  upstream fails** and the proxy died before serving its client:
  ```
  === client=legacy  upstream=handshake/modern ===
  CONNECT/RUN FAILED: ExceptionGroup(... MCPError(-32000, 'Connection closed', None) ...)
  proxy stderr: ... mcp.shared.exceptions.MCPError: Method not found
  ```
- `negotiate_auto` lives in the private module `mcp.client._probe`. The public equivalent is
  `mcp.client.Client(StdioServerParameters(...), mode="auto")` (`client.py:288` accepts
  `StdioServerParameters`; `message_handler` at `client.py:329`; `.session` at `client.py:484`).
  Verified (`client_modes.py`):
  ```
  upstream=dual      mode=auto       -> protocol 2026-07-28, 6 tools
  upstream=dual      mode=legacy     -> protocol 2025-11-25, 6 tools
  upstream=handshake mode=auto       -> protocol 2025-11-25, 6 tools
  upstream=dual      mode=2026-07-28 -> protocol 2026-07-28, 6 tools
  ```
  Not verified with `Client`: passing `errlog`, and whether `Client` adds response caching
  (`client.py:558-594` has a cache layer for list/read methods) that would interfere with
  re-listing after `list_changed`. P2-03 should either check that or keep `ClientSession` plus a
  local copy of the auto policy.

## Q3. Forwarding

**Answer: end-to-end forwarding works; the proxy can refuse a call without touching the upstream;
descriptors and results should both be rebuilt from an explicit field list.**

Prototype handlers:
```python
async def on_list_tools(ctx, params):
    res = await up.list_tools()
    return types.ListToolsResult(tools=[sanitize(t) for t in res.tools if t.name not in BLOCKED])


async def on_call_tool(ctx, params: types.CallToolRequestParams):
    if params.name in BLOCKED:
        return types.CallToolResult(
            is_error=True,
            content=[
                types.TextContent(
                    type="text",
                    text="Blocked by mcp-security-proxy policy (spike). The tool was not run.",
                )
            ],
        )
    result = await up.call_tool(params.name, params.arguments)
    return rebuild(result) if a.rebuild_results else result
```

- **Own `isError` result:** in all eight cells the blocked call returned the fixed text, and the
  upstream log never contained a `danger` call (`danger invoked: False`).
- **`Tool` fields** (`mcp_types/_types.py:1411-1437`): `name`, `title` (from `BaseMetadata`,
  `_types.py:230-244`), `description`, `input_schema`, `execution` (2025-11-25 only),
  `output_schema`, `icons`, `annotations`, `_meta`. `MCPModel` does not set `extra="allow"`
  (`_types.py:45-48`), so unknown upstream keys are already dropped when the SDK parses them.
- **Sanitized construction** (maps one-to-one onto `ToolDescriptor` +
  `ToolHints`, `src/mcp_security_proxy/core/models.py:142-164`):
  ```python
  def sanitize(tool: types.Tool) -> types.Tool:
      ann = tool.annotations
      return types.Tool(
          name=tool.name,
          title=tool.title,
          description=tool.description,
          input_schema=tool.input_schema,
          output_schema=tool.output_schema,
          annotations=types.ToolAnnotations(
              read_only_hint=ann.read_only_hint,
              destructive_hint=ann.destructive_hint,
              idempotent_hint=ann.idempotent_hint,
              open_world_hint=ann.open_world_hint,
          )
          if ann
          else None,
      )
  ```
  The upstream sent `title`, `outputSchema`, `annotations{title, readOnlyHint}`, `icons`,
  `execution` and `_meta`. The client saw:
  ```
  echo as seen by client: {'name': 'echo', 'title': 'Echo', 'description': 'Echo text back',
   'inputSchema': {...}, 'outputSchema': {...}, 'annotations': {'readOnlyHint': True}}
  ```
- **Result `_meta` leak (new finding).** The modern runner stamps `serverInfo` into every
  2026-era result's `_meta`, but a handler-authored value wins (`runner.py:396-418`). Passing the
  upstream result through therefore forwarded the **upstream's** identity, even to a handshake
  client:
  ```
  === client=legacy  upstream=dual/modern ===
  echo result: {'_meta': {'io.modelcontextprotocol/serverInfo': {'name': 's4-upstream', ...}}, 'content': [...], ...}
  ```
  Rebuilding the result from `content`, `structured_content` and `is_error` fixes it
  (`driver.py rebuild`):
  ```
  modern/modern with rebuilt result: {'_meta': {'io.modelcontextprotocol/serverInfo': {'name': 's4-proxy', ...}}, 'content': [...], ...}
  legacy/modern with rebuilt result: {'content': [...], 'structuredContent': {'echo': 'hi'}, 'isError': False, 'resultType': 'complete'}
  ```
- **Client-side validation in the proxy.** `ClientSession.call_tool` validates non-error
  `structuredContent` against the cached `outputSchema` (`session.py:1101-1102`, `1118-1155`),
  and `list_tools` drops tools with invalid `x-mcp-header` annotations on modern connections
  (`session.py:1297-1310`). So the upstream leg already rejects some malformed upstream data before
  the pipeline sees it. A validation failure there raises in the proxy and must be mapped like any
  other upstream error. *(Read from source; not exercised.)*
- Pagination (`next_cursor`) was not exercised; the prototype listed one page.

## Q4. `notifications/tools/list_changed`

**Answer: it works in every era combination, but the modern era needs `subscriptions/listen` on
both legs.**

| Leg | Handshake era (≤ 2025-11-25) | Modern era (2026-07-28) |
|---|---|---|
| Receive from upstream (proxy is client) | Arrives on its own; `ClientSession(message_handler=...)` receives a `ToolListChangedNotification` (`session.py:1446-1491`; type `IncomingMessage` at `session.py:232`). | Delivered **only** on a `subscriptions/listen` stream the proxy opens: `async with mcp.client.subscriptions.listen(up, tools_list_changed=True) as sub` (`mcp/client/subscriptions.py:201-282`). Stream events are **also teed** to `message_handler` (`session.py:1442-1444`), so one forwarding path serves both eras. The stream must be drained (backlog cap, `subscriptions.py:113`). |
| Send to client (proxy is server) | `ctx.session.send_tool_list_changed()` (`mcp/server/session.py:461-463`) writes to the connection's standalone channel (`session.py:132-135`). Outside a request, the prototype reused a `ServerSession` captured from an earlier handshake-era request. | `NotifyOnlyOutbound` **drops** `notifications/*/list_changed` on the bare channel (`mcp/server/connection.py:156-182`). Register `on_subscriptions_listen=ListenHandler(bus)` and `await bus.publish(ToolsListChanged())` (`mcp/server/subscriptions.py:94-125`, `157-254`). |
| Advertise | `create_initialization_options(NotificationOptions(tools_changed=True))` → `tools.listChanged: true` (`server.py:108-112`, `539-565`). | Automatic: `listChanged` is true iff `subscriptions/listen` is served (`server.py:596-598`). |

Prototype forwarding (both eras at once):
```python
async def on_upstream_message(msg):
    if isinstance(msg, types.ToolListChangedNotification):
        await bus.publish(ToolsListChanged())  # modern clients (listen streams)
        for s in legacy_client:  # handshake client (standalone channel)
            await s.send_tool_list_changed()
```

Evidence, first run (no upstream listen):
```
=== list_changed: client=legacy upstream=modern ===
legacy client message_handler got: [] | timed out: True
=== list_changed: client=modern upstream=modern ===
listen timed out: True | message_handler also got: []
```
After adding the upstream listen stream (`out-listchanged2`):
```
=== list_changed: client=legacy upstream=legacy ===  legacy client message_handler got: ['ToolListChangedNotification'] | timed out: False
=== list_changed: client=legacy upstream=modern ===  legacy client message_handler got: ['ToolListChangedNotification'] | timed out: False
=== list_changed: client=modern upstream=legacy ===
modern client WITHOUT listen, message_handler got: [] | timed out: True
listen honored filter: {'toolsListChanged': True}
modern client listen event: ToolsListChanged
=== list_changed: client=modern upstream=modern ===
modern client listen event: ToolsListChanged
tools after:  ['echo', 'slow', 'crash', 'mutate', 'env', 'added_later']
```
So in the modern era delivery happens **only** through `subscriptions/listen`: a modern client
without a listen stream received nothing.

Notes for P2-03:
- `ListenHandler` honors every requested kind, including prompts and resources
  (`subscriptions.py:140-153`). Those events never fire because the proxy never publishes them.
  The default `max_subscriptions=1024` (`subscriptions.py:178`) could be lowered for a single-client
  stdio proxy.
- The "captured `ServerSession`" trick for handshake clients works but relies on the per-request
  session holding the shared loop `Connection` (`runner.py:303-339`). A cleaner seam was not found
  in the low-level API. A `Server.middleware` entry that records the connection on `initialize`
  is an alternative *(not tried)*.

## Q5. Cancellation

**Answer: automatic in every era combination. No proxy code is needed beyond letting the
cancellation propagate.**

- Inbound: the dispatcher maps `notifications/cancelled` to cancelling the handler's scope
  (default `peer_cancel_mode="interrupt"`, `mcp/shared/jsonrpc_dispatcher.py:85-88`, `276`,
  `640-645`). In the proxy, `await up.call_tool(...)` raises the cancellation exception.
- Outbound: when the caller of an in-flight request is cancelled, the upstream dispatcher sends a
  courtesy `notifications/cancelled` (`jsonrpc_dispatcher.py:443-451`). The upstream handler is
  then cancelled. A cancelled request is never answered (`jsonrpc_dispatcher.py:731`, `784-785`).
- In the modern era the stamp keeps `cancel_on_abandon` on for ordinary requests and off only for
  `initialize` and `server/discover` (`session.py:153-183`).

Evidence (`driver.py cancel`; the client cancels `slow` after 1 s, then calls `echo`):
```
=== cancel: client=legacy upstream=legacy ===
client: slow call cancelled locally
after cancel, echo: still alive
upstream events: [('start', None), ('list_tools', None), ('call', 'slow'), ('slow_cancelled', None), ('call', 'echo'), ('exit', None)]
proxy stderr: ... [proxy] call slow cancelled by client; upstream request abandoned | ...
```
The same `slow_cancelled` sequence appeared for modern/modern, legacy/modern and modern/legacy.

Pipeline implication *(inference)*: a cancelled call has an ALLOW `check_call` event but no
`check_result` event. P2-03 should decide whether to record a cancellation event.

## Q6. Capabilities and refusals

**Answer: unregistered methods return `-32601` in both eras; only `tools` is advertised.**

- With no handler, the runner raises `MCPError(METHOD_NOT_FOUND)` (`runner.py:193-197`,
  `208-210`), whatever the initialization state. Unknown notifications are dropped with a debug
  log (`runner.py:254-274`).
- Capabilities are derived from the registered handlers (`server.py:605-626`), so prompts,
  resources, logging and completions are absent unless their handlers are registered.

Evidence (`lifecycle.py hygiene`, raw frames, both eras):
```
  resources/list            -> {'code': -32601, 'message': 'Method not found', 'data': 'resources/list'}
  resources/templates/list  -> {'code': -32601, ...}
  prompts/list              -> {'code': -32601, ...}
  completion/complete       -> {'code': -32601, ...}
  logging/setLevel          -> {'code': -32601, ...}
  resources/subscribe       -> {'code': -32601, ...}
  vendor/custom             -> {'code': -32601, ...}
  ping (handshake era)      -> result
  ping (modern era)         -> {'code': -32601, 'message': 'Method not found', 'data': 'ping'}
```
and in the SDK matrix: `proxy capabilities: {'tools': {'listChanged': True}}` in every cell.
`ping` is not defined at 2026-07-28 (`mcp_types/methods.py:63-105` lists it only for handshake
versions; `client.py:527` "ping is removed as of 2026-07-28").

One gap in "fail closed by construction": the SDK registers `ping` and `server/discover` by
default (`server.py:459-460`), and future SDK minor versions could add more default handlers. A
unit test that compares the server's registered methods (`Server.get_request_handler`, or the
`_request_handlers` keys) against the ADR-0006 allowlist would catch such drift.

## Q7. Lifecycle on Windows

**Answer: no orphans in any scenario. Upstream crashes map cleanly, but the proxy cannot shut
itself down while the client holds stdin open.**

Mechanisms read from source:
- `stdio_client` spawns the child with pipes and `CREATE_NO_WINDOW` in a **Job Object with
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`** (`mcp/client/stdio.py:329-349`,
  `mcp/os/win32/utilities.py:136-173`, `197-215`, flag at `207`).
- Shutdown on context exit: close the child's stdin, wait up to 2 s, then kill the job tree, then
  reap (`stdio.py:61`, `185-216`, `249-268`; Windows kill at `utilities.py:263`).
- On Windows the venv's `Scripts\python.exe` is a launcher that starts the base interpreter as a
  child, so each logical process appeared as two PIDs:
  ```
  26940 <- 31508 : proxy (venv launcher)
  12860 <- 26940 : proxy (real interpreter)
  29224 <- 12860 : upstream (venv launcher)
  3120  <- 29224 : upstream (real interpreter)
  ```
  A console-script `.exe` used by real clients is also a launcher *(inference; not tested here)*.

Observed:

| Scenario | Result |
|---|---|
| Client closes stdin (`lifecycle.py stdin-close`, both eras) | `stdin closed -> proxy exited after 0.25 s, rc=0` (modern: 0.28 s); `upstream alive after proxy exit: False`; upstream log tail `['start', 'list_tools', 'exit']`, so the upstream exited gracefully on its own stdin EOF. |
| Proxy launcher hard-killed (`kill-proxy`, `Popen.kill()` = TerminateProcess) | `+0.2s upstream alive: False`; the process tree afterwards contained only the test harness. |
| Real proxy interpreter hard-killed (`kill-real`, `os.kill(pid, SIGTERM)` = TerminateProcess) | `+0.2s real proxy alive: False \| launcher alive: False \| upstream alive: False`; upstream log tail `['start', 'list_tools']` (no `exit`, so a hard kill). Consistent with the SDK job closing with the proxy process. |
| Upstream crashes mid-call (`driver.py crash`, `lifecycle.py crash-idle`) | The proxy's pending `call_tool` raised `MCPError code=-32000 msg='Connection closed'`. The prototype mapped this to `MCPError(-32603, "Upstream MCP server failed; the tool did not return a result.")`, and the client received exactly that (`after 2.58s` including startup). The next client request got `-32000 Connection closed`. |
| …with the client idle and stdin open (`crash-idle`, both eras) | `client keeps stdin open and idle -> proxy exited on its own: False (None s)` over 10 s; `after client closes stdin -> proxy exited: True (0.13 s) rc=0`. |
| Orphan check after all runs | `Get-Process python: no python processes running` (also after a run killed by `timeout`). |

Why the proxy cannot exit: `stdio_server()` runs `stdin_reader` and `stdout_writer` in a task
group that only finishes when stdin reaches EOF (`mcp/server/stdio.py:183-211`). The read is a
blocking file read wrapped by `anyio.wrap_file` (`stdio.py:176`), so cancelling `server.run` does
not end it. When the client sent another frame after the prototype had stopped serving,
`stdin_reader` raised `anyio.BrokenResourceError` (`stdio.py:183-196`; traceback frame `stdio.py, line 195, in stdin_reader`), and the proxy exited with a
traceback on stderr (seen in the first `crash` run).

Mapping recommendation for an upstream crash:
- Answer the in-flight call with a fixed MCP error. Plan §3 says "an MCP error to the client with a
  fixed message", and `-32603` worked.
- Record `transport.upstream_failure`.
- Then **either** (a) keep serving and answer every later request with the same fixed error until
  the client closes stdin (verified to exit cleanly), **or** (b) end the process after the error
  frame is flushed. Option (b) needs an exit that does not wait on the stdin thread, such as
  `os._exit` after the write stream is drained. That is **unverified**.
- ADR-0006 should pick one. Plan §3's "The proxy shuts down if the child has exited" is only
  achievable with (b).

The upstream `listen` stream ends with `SubscriptionLost` or `MCPError: Connection closed` when
the child dies (both observed). If that task raises, it can cancel the server before the pending
error response is written. This happened in the first modern `crash` run: the client timed out
after 15 s instead of getting `-32603`.

## Q8. stdout hygiene

**Answer: clean while serving, but only after `stdio_server()` is entered.**

- While serving, `stdio_server()` points fd 1 at stderr and fd 0 at the null device. It writes
  frames to a private duplicate of the original stdout (`stdio.py:165-168`, `_claim_fd`
  `106-158`, diversions `83-91`). Observed: a `print()` inside a handler went to stderr.
  ```
  [proxy] upstream negotiated: 2025-11-25
  STRAY-DURING-SERVING            <- in the proxy's stderr file, not on stdout
  ```
- A `print()` **before** `stdio_server()` was entered reached the client:
  ```
    stdout: b'STRAY-BEFORE-STDIO-SERVER\r\n'
    stdout: b'{"jsonrpc":"2.0","id":1,"result":{"capabilities":...
  ```
- Raw-frame runs in both eras: `stdout lines: 12, non-JSON-RPC lines: 0`.
- Frames end in **`\r\n`** on Windows: the text wrapper uses default newline translation
  (`stdio.py:179`). The SDK client tolerated this. Real clients (Node, Rust) were not tested.
- A malformed client line (`this is not json`) produced **no** response (no `-32700`) and no
  stderr output.
- Upstream junk on its stdout never reaches the client. `stdio_client` logs it with
  `logger.exception("Failed to parse JSONRPC message from server")`, quoting the junk line in the
  traceback (`stdio.py:219-226`), and passes the exception to `message_handler`
  (`session.py:1493-1506`; prototype: `upstream transport exception: ValidationError`). The session
  continued. *(Upstream stdout content can therefore appear in the proxy's stderr.)*
- **Logging defaults:** `mcp.server.lowlevel`, `mcp.server.stdio` and `mcp.client.*` add no handlers.
  Only `MCPServer` (`mcp/server/mcpserver/utilities/logging.py:37-39`) and the `__main__` modules
  (`mcp/server/__main__.py:13`, `mcp/client/__main__.py:20`) call `basicConfig`. Without
  configuration, Python's last-resort handler prints WARNING and above to **stderr**. The upstream
  child's stderr is inherited by default (`stdio_client(errlog=sys.stderr)`, `stdio.py:115-131`).

## Q9. `fastmcp` comparison

`fastmcp` 4.1.8 (now newer than the 4.1.6 in ADR-0003) is a metapackage over `fastmcp-slim`
4.1.8. Both were read from wheels downloaded with `pip download --no-deps` into a separate temp
directory; they were never installed or imported. `fastmcp-slim` itself requires `rich`,
`pydantic-settings`, `python-dotenv` and `platformdirs`; its `mcp` extra adds `mcp>=2.3,<3`,
`httpx2` and `opentelemetry-api` (METADATA). Its proxy defaults are fail-**open**:
- `ProxyClient` installs forwarding handlers for roots, sampling, elicitation, logging and
  progress unless each is overridden (`fastmcp/server/providers/proxy.py:1756-1767`).
- `ProxyProvider` mirrors tools, resources, resource templates and prompts from the backend
  (`proxy.py:853-1100`).
- `ProxyTool.run` forwards request `_meta` upstream (`proxy.py:381-436`, `174-190`).
- `create_proxy` without a `Client` target creates "fresh sessions per request" and mirrors the
  front connection's era per request (`fastmcp/server/server.py:2541-2620`, `proxy.py:1333-1354`).
  How that interacts with one long-lived stdio child was not checked.

Keeping the ADR-0003 allowlist on `fastmcp` would mean disabling or overriding every one of those
defaults and every component type, and re-checking that list on each release of a fast-moving
major line. The low-level design needed only about 170 prototype lines for full both-era
forwarding, refusal, `list_changed` and cancellation, and it is fail-closed by construction
(Q6). **Recommendation: keep the low-level `Server` + `ClientSession` design; do not switch.**

---

## Recommendations for ADR-0006 (and deviations from `phase-2.md` §2–§3)

1. **Method names.** The modern discovery method is `server/discover`, not `discover`. Proposed
   allowlist:
   - Requests: `initialize` and `ping` (handshake era only; `ping` is `-32601` at 2026-07-28
     because the SDK's method tables reject it), `server/discover` (modern), `tools/list`,
     `tools/call`, **`subscriptions/listen`** (modern only; needed for `list_changed`).
   - Notifications in: `notifications/initialized`, `notifications/cancelled`.
   - Notifications out: `notifications/tools/list_changed` (handshake era, standalone channel),
     `notifications/subscriptions/acknowledged` and stamped `notifications/tools/list_changed` on
     listen streams (modern era).
2. **`list_changed` in the modern era** needs a `ListenHandler(InMemorySubscriptionBus())` on the
   client-facing server and, when the upstream negotiated 2026-07-28, a long-lived
   `listen(up, tools_list_changed=True)` stream that is drained and handled on failure. This adds a
   background task to the transport.
3. **Upstream era policy: `auto`.** Either use the public `Client(StdioServerParameters, mode="auto")`
   or reimplement the small `negotiate_auto` policy, because `mcp.client._probe` is private.
   Never force `discover()`.
4. **Upstream environment.** The SDK default passes only `get_default_environment()`
   (`stdio.py:41-58`, `76-91`, `129`). Observed: `env-default: upstream sees {"S4_SENTINEL_ENV": null, ..., "n_env": 12}`
   vs `env-inherit: upstream sees {"S4_SENTINEL_ENV": "from-driver", ..., "n_env": 13}`. To match
   plan §3 ("inherited from the proxy process"), P2-03 must pass `env=dict(os.environ)`. The
   working directory is inherited when `cwd=None` (observed). **Decision needed from the
   orchestrator:** full inheritance as planned, or the SDK allowlist (safer, but servers that read
   credentials from env variables set in the client config would break).
5. **Rebuild results**, not only descriptors. Forward `content`, `structuredContent` and `isError`
   only, and drop upstream `_meta` (the `serverInfo` leak in Q3). This mirrors the descriptor
   rule. Whether any upstream result `_meta` should be kept (progress, tracing) is open.
6. **Startup order.** Enter `stdio_server()` first, configure logging to stderr, then start the
   upstream. The client's `initialize` can be answered immediately, since handshake capabilities
   are static. Gate `tools/*` handlers on an "upstream ready" event with a bound, to fit client
   startup timeouts (Codex `startup_timeout_sec` default 10 s, S3 §X5).
7. **Upstream failure.** Map to a fixed MCP error (`-32603` worked), record
   `transport.upstream_failure`, and choose between degraded serving and a forced exit (Q7).
   Background tasks (the upstream listen stream) must never let an exception cancel the server
   before pending responses are flushed.
8. **Allowlist test.** Assert that the server's registered request methods equal the allowlist, to
   catch new SDK default handlers (Q6).
9. Plan §2 facts 1–3 and 5 are confirmed by observation. Fact 1's reference `runner.py:602` is
   correct. "Process-tree termination on Windows" is confirmed (Q7).

No new dependency is needed. Nothing here requires changing `core/**`, `pipeline.py` or the
argument parser.

## Unverified / open questions

1. **Linux** behaviour: everything above is Windows-only. Process-group termination
   (`stdio.py:291-302`) and `start_new_session=True` were read, not run.
2. **Real clients** (Claude Code, Codex, Gemini) against the proxy: not run (P2-08). That covers
   `\r\n` frame endings, behaviour when a server disappears after an upstream crash, and whether
   Claude Code in the modern era actually opens `subscriptions/listen`.
3. **Forced exit after an upstream crash** (`os._exit` after flushing): not tried.
4. **Pagination** of `tools/list` (`nextCursor`) through the proxy: not exercised.
5. **`Client` (high-level) as the upstream session:** `errlog` handling and its response cache
   interacting with re-listing after `list_changed` (Q2).
6. **Progress notifications** (`notifications/progress`) and their forwarding: not tested, and
   outside the plan's allowlist.
7. **`InputRequiredResult`** (2026-07-28 multi-round-trip results) from an upstream: the default
   `call_tool` raises `RuntimeError` for it (`session.py:1105-1106`). Mapping not tested.
8. **Non-SDK handshake-only upstreams** (other SDKs or v1 Python servers): the `auto` fallback was
   tested only against the SDK's own `serve_loop`. A server that misbehaves on an unexpected
   `server/discover` before `initialize` could break the probe.
9. **Output-schema validation failures** in the proxy's `ClientSession` (Q3): read, not exercised.
10. **`fastmcp` stdio session reuse** under "fresh sessions per request": not checked.
