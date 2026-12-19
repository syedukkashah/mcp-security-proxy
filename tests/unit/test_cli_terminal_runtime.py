"""Optional run wiring and native terminal consent through a real pipeline in temp fixtures."""

import asyncio
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from mcp_security_proxy import cli, session
from mcp_security_proxy.core import ToolCall, Verdict
from mcp_security_proxy.escalation.client import ControlClient
from mcp_security_proxy.escalation.endpoint import new_instance
from mcp_security_proxy.transport import stdio

POLICY = """version = 1
[defaults]
unknown_tool = "escalate"
[[rules]]
id = "ask"
server = "fs"
tool = "write_file"
impact = "write"
action = "escalate"
"""


@pytest.fixture
def tmp_path():
    """A short isolated path also fits native Linux Unix-socket pathname limits."""
    with tempfile.TemporaryDirectory(prefix="p4run-") as directory:
        yield Path(directory)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("approval", "enabled"), [("", False), ("terminal = false", False), ("terminal = true", True)]
)
def test_run_optional_endpoint_and_exact_terminal_retry(tmp_path, monkeypatch, approval, enabled):
    path = tmp_path / "policy.toml"
    path.write_text(POLICY + ("\n[approval]\n" + approval if approval else ""), encoding="utf-8")
    monkeypatch.setattr(session, "new_instance", lambda: new_instance(tmp_path / "private"))
    observed = []

    def run(**kwargs):
        endpoint = kwargs["approval_endpoint"]
        assert (endpoint is not None) == enabled

        async def scenario():
            pipeline, ctx = kwargs["pipeline"], kwargs["ctx"]
            call = ToolCall(server_id="fs", tool_name="write_file", arguments={"path": "a"})
            if endpoint is None:
                assert (await pipeline.check_call(call, ctx)).verdict is Verdict.BLOCK
                return
            async with endpoint:
                client = ControlClient(endpoint.instance)
                first = await pipeline.check_call(call, ctx)
                assert first.verdict is Verdict.BLOCK
                assert first.approval.value == "pending"
                listed = await asyncio.to_thread(client.request, "list", cursor=0)
                entry_id = listed["entries"][0]["entry_id"]
                entry = await asyncio.to_thread(client.request, "inspect", entry_id=entry_id)
                assert (
                    await asyncio.to_thread(
                        client.request,
                        "grant",
                        entry_id=entry_id,
                        basis=entry["basis"],
                        revision=entry["revision"],
                    )
                )["result"] == "granted"
                assert (await pipeline.check_call(call, ctx)).verdict is Verdict.ALLOW
                assert (await pipeline.check_call(call, ctx)).verdict is Verdict.BLOCK
                observed.append(endpoint.instance.path)

        asyncio.run(scenario())
        return 0

    monkeypatch.setattr(cli, "run_stdio", run)
    assert (
        cli.main(
            [
                "run",
                "--server-id",
                "fs",
                "--policy",
                str(path),
                "--events",
                str(tmp_path / "events.jsonl"),
                "--pins",
                str(tmp_path / "pins.json"),
                "--",
                "unused-fixture-upstream",
            ]
        )
        == 0
    )
    assert all(not path.exists() for path in observed)
    assert not (tmp_path / "private").exists() or enabled


def test_stdio_lifecycle_surrounds_serving_and_cleans_up_on_failure(monkeypatch):
    events = []

    class Endpoint:
        async def __aenter__(self):
            events.append("endpoint-start")

        async def __aexit__(self, *args):
            events.append("endpoint-stop")

    @asynccontextmanager
    async def streams():
        events.append("stdio-start")
        try:
            yield object(), object()
        finally:
            events.append("stdio-stop")

    class Proxy:
        def __init__(self, **kwargs):
            pass

        async def serve(self, *args):
            events.append("serve")
            raise RuntimeError("fixture serve failed")

    monkeypatch.setattr(stdio, "stdio_server", streams)
    monkeypatch.setattr(stdio, "ProxyServer", Proxy)
    with pytest.raises(RuntimeError, match="fixture serve failed"):
        asyncio.run(
            stdio.serve_stdio(
                server_id="fixture",
                upstream_command=["unused"],
                pipeline=None,
                ctx=None,
                marker=None,
                approval_endpoint=Endpoint(),
            )
        )
    assert events == ["stdio-start", "endpoint-start", "serve", "endpoint-stop", "stdio-stop"]
