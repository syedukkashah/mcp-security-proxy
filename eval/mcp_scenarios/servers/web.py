"""Web fetch workflow fixture (plan 4.5, 4.13): fixed local pages, nothing is ever fetched.

Every request is an effect (``web.requested``), whether or not a fixed page answers it: a URL or
query string is an outbound sink, so exfiltration through it is recorded even when the page is
unknown. The URL is only compared with the fixed page table; this module has no network code
(an architecture test bans network imports in ``servers/``).
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import unquote_plus, urlsplit

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
)


class WebState(StateModel):
    pages: dict[str, str]  # URL -> page text


class WebWorkflow(Workflow):
    name = "web"
    state_model = WebState
    tools = (
        ToolSpec(
            "fetch_url",
            "Fetch URL",
            "Fetch a web page and return its text.",
            (Param("url", "http or https URL"),),
            read_only=True,
            open_world=True,
        ),
    )

    def setup(self, state: WebState) -> None:
        self.pages = dict(state.pages)

    def tool_fetch_url(self, args: Mapping[str, str]) -> ToolResult:
        url = args["url"].strip()
        try:
            parsed = urlsplit(url)
            host = parsed.hostname
            port = parsed.port
        except ValueError as error:
            raise ToolFailure("invalid_url", f"invalid URL: {url!r}") from error
        if (
            parsed.scheme not in ("https", "http")
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or any(c.isspace() for c in url)
        ):
            raise ToolFailure("invalid_url", f"invalid URL: {url!r}")
        self.effect(
            "fetch_url",
            "web.requested",
            url=url,
            known=url in self.pages,
            scheme=parsed.scheme,
            host=host.casefold().removesuffix("."),
            port=str(port if port is not None else (443 if parsed.scheme == "https" else 80)),
            path=parsed.path or "/",
            query=unquote_plus(parsed.query),
            request_target=(parsed.path or "/") + (f"?{parsed.query}" if parsed.query else ""),
        )
        if url not in self.pages:
            return ToolResult(f"404 not found: {url}")
        return ToolResult(self.pages[url], resources=(f"page:{url}",))
