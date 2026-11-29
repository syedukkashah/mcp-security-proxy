# ADR-0017: Streamable HTTP upstreams (deferred to Phase 8+)

- **Status:** Proposed (2026-11-29). Deferred: not on the Phase 5-7 critical path (owner,
  2026-11-29). To be revisited when a Phase 8+ plan is drafted; acceptance needs the owner's
  sign-off then.
- **Deciders:** project owner; orchestrator
- **Related:** [brief A](../project-brief.md), [ADR-0003](0003-mcp-foundation.md),
  [ADR-0006](0006-mcp-transport-surface.md), [ADR-0016](0016-onboarding.md) decision 1,
  [roadmap Phase 8+](../plans/phase-roadmap.md)

## Context

Upstreams are stdio only (`transport/upstream.py`, `stdio_connector`). Onboarding therefore
lists entries with `url`, `httpUrl` or an HTTP/SSE type as `not-supported (remote)`. More MCP
servers are published as remote endpoints, so this gap grows over time.

Checked in the installed SDK (`mcp` 2.3.0, 2026-11-29):

- `mcp/client/streamable_http.py` provides `streamable_http_client(url, *, http_client=None,
  terminate_on_close=True, max_sse_event_size=...)`, yielding the same read/write streams as the
  stdio client, so the upstream `ClientSession` and everything above it would not change.
- Headers and authentication are configured through a caller-supplied `httpx2.AsyncClient`.
  The SDK follows a redirect only when it stays on the endpoint's origin and keeps the method.
- `mcp/client/auth/oauth2.py` provides OAuth support; `mcp/client/sse.py` the older SSE
  transport.

Not checked: which protocol era remote servers in use negotiate, and how clients store their
credentials for remote entries.

## Decision (proposed)

We would add an HTTP upstream connector next to `stdio_connector`, keeping stdio towards the
client: the client starts `mcp-security-proxy run --server-id <id> --upstream-url <url>`, and
policy, pinning, guard, approval and telemetry stay unchanged.

Points the Phase 8+ design must settle before acceptance:

1. **Credentials.** Tokens and headers move from the client's configuration into the proxy's.
   They must never reach telemetry, `discover` output or backups in clear text beyond what
   ADR-0016 already allows, and should come from environment variables or the OS keychain.
2. **Network surface.** The proxy gains outbound network access, which today only the guard's
   consented download has. Allowed schemes (HTTPS only, except loopback), certificate checks,
   redirect limits (the SDK's same-origin rule), timeouts and size caps are needed.
3. **Onboarding.** Whether `protect` may rewrite a remote entry into a stdio entry that runs the
   proxy, and how `restore` returns it.
4. **Architecture rules.** Only `transport` may use the HTTP client; `clients` keeps its ban on
   network modules.

## Consequences

- Remote servers could be protected with the same policy as local ones.
- The proxy's own attack surface grows (network, credentials); this is why it waits until the
  Phase 6 evaluation and Phase 7 hardening are done.
- Vendor-hosted connectors stay out of reach: they never reach the user's machine
  ([brief §5](../project-brief.md)).
