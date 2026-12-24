# ADR-0003: MCP foundation

- **Status:** Accepted (2026-11-06)
- **Related:** [`../project-brief.md`](../project-brief.md) capability A; [`../plans/phase-0.md`](../archive/plans/phase-0.md) section A (spike S0)

## Context

The proxy must act as an MCP server to the client and as an MCP client to the upstream
server (capability A), and the brief requires SDK choices to rest on verified documentation.
Spike S0 inspected the published wheels on 2026-11-06 without installing them.

**Official `mcp` 2.3.0** (Python >=3.10) is a **breaking major version**:

- `mcp.server.fastmcp` was removed; `FastMCP` is now `mcp.server.mcpserver.MCPServer`.
- The low-level `mcp.server.lowlevel.Server` takes its handlers as constructor arguments
  (`on_list_tools`, `on_call_tool`, `on_list_resources`, `on_read_resource`,
  `on_list_prompts`, `on_get_prompt`, `on_completion`, `on_ping`, ...), not decorators.
- New pieces include `ServerMiddleware` (`(ctx, call_next)`, wrapping every inbound request),
  the `mcp.server.elicitation` module, the client-side `ClientSession` and `mcp.client.stdio`,
  and a "dual-era" protocol runner.
- Dependencies include starlette, uvicorn, sse-starlette, pyjwt[crypto], opentelemetry-api,
  httpx2, and `pywin32` on Windows.

Most tutorials and example code online target the v1 API and are unreliable for this project.

**Standalone `fastmcp` 4.1.6** is a metapackage over `fastmcp-slim`, built on `mcp>=2.3,<3`.
It provides `create_proxy(...)`, a `ProxyProvider`, middleware hooks (`on_call_tool`,
`on_list_tools`, `on_request`) and elicitation relaying. It would mean much less code for us,
but it adds a large dependency set (rich, pydantic-settings, authlib, py-key-value-aio and
others), has a fast major-version cadence, and by default forwards every MCP feature. For a
security proxy that default fails **open**.

## Decision

We will build the proxy on the **official `mcp` 2.x low-level `Server`** (facing the client)
plus **`ClientSession`** (facing the upstream server), wired together by our own `transport`
package.

- The transport forwards only MCP methods on an **explicit allowlist** and refuses everything
  else, so unsupported or new protocol features fail **closed**.
- `transport/` is the only package that imports `mcp`
  (see [the architecture overview](../architecture/overview.md)).
- Phase 0 declares `mcp>=2.3,<3` and writes no forwarding code.
- Standalone `fastmcp` 4.x is the documented **fallback**. At the start of Phase 2 we will
  re-evaluate, time-boxed, whether hand-written forwarding is becoming too expensive; switching
  would need a new ADR that explains how fail-closed forwarding is preserved.
- Anyone implementing MCP code must check the **installed** SDK source and its current
  documentation, not v1-era examples or memory, and cite what they checked.

## Consequences

- We write and test more forwarding code ourselves, in exchange for fail-closed behavior and a
  single upstream dependency maintained by the MCP project.
- Supported MCP methods must be listed and tested explicitly. Anything else (for example,
  resources or prompts until a later ADR decides) is refused or declared unsupported rather than
  silently passed through.
- SDK 2.x is new, so API assumptions are a known risk for Phase 2; this ADR records the
  verified facts to reduce it.
