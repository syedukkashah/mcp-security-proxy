"""ADR-0024 through the real proxy: a free-text write after an untrusted read is held.

The adversarial-flow policy leaves ``output`` unset, so every result is untrusted
(``defaults.unmarked_output = "untrusted"``). With no approver, the escalation blocks.
"""

from __future__ import annotations

from typing import Any

import pytest
from transport_support import (
    ERAS,
    ProxyFiles,
    blocked_reason_codes,
    invocations,
    proxy_session,
    read_jsonl,
    run_scenario,
)

pytestmark = pytest.mark.integration

SERVER = "structured"
FIXTURE = "structured_output"
FLOW = "flow.untrusted_to_sink"


def _run(tmp_path: Any, era: str, *, policy: str, mode: str, read_first: bool) -> list[Any]:
    root = tmp_path / f"{era}-{policy}-{mode}-{read_first}"
    root.mkdir()
    files = ProxyFiles(root)
    results: list[Any] = []

    async def scenario() -> None:
        async with proxy_session(
            files, SERVER, FIXTURE, era=era, policy_name=policy, mode=mode
        ) as session:
            await session.list_tools()
            if read_first:
                results.append(await session.call_tool("get_profile", {}))
            results.append(await session.call_tool("echo_structured", {"text": "hello"}))

    run_scenario(scenario)
    calls = [c["tool"] for c in invocations(files.log)]
    events = read_jsonl(files.events)
    return [results, calls, events]


@pytest.mark.parametrize("era", ERAS)
def test_write_after_an_untrusted_read_is_held(tmp_path: Any, era: str) -> None:
    results, calls, events = _run(
        tmp_path, era, policy="adversarial-flow", mode="deterministic", read_first=True
    )
    assert FLOW in blocked_reason_codes(results[-1])
    assert calls == ["get_profile"]  # the write never reached the upstream
    assert any(FLOW in str(e) for e in events)
    assert all("hello" not in str(e) for e in events)  # the free text is never logged


@pytest.mark.parametrize("era", ERAS)
def test_write_before_any_untrusted_read_passes(tmp_path: Any, era: str) -> None:
    _, calls, _ = _run(
        tmp_path, era, policy="adversarial-flow", mode="deterministic", read_first=False
    )
    assert calls == ["echo_structured"]


@pytest.mark.parametrize("era", ERAS)
def test_mode_none_never_uses_the_flow_layer(tmp_path: Any, era: str) -> None:
    _, calls, _ = _run(tmp_path, era, policy="adversarial-flow", mode="none", read_first=True)
    assert calls == ["get_profile", "echo_structured"]
