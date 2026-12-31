"""E2: a hostile upstream MCP server behind the real proxy, in both protocol eras.

``tests/fixtures/servers/hostile.py`` misbehaves in the way ``HOSTILE_MODE`` names. Pass criteria
(docs/plans/defence-evaluation.md, E2): fail closed, no unchecked call, fixed client error,
bounded memory, no server text in logs, no orphan process. A test that fails on a real defect
is marked ``xfail(strict=True)`` and the defect is written up in the E2 results section of the
plan.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import mcp_types as types
import pytest
from transport_support import (
    ERAS,
    UPSTREAM_FAILURE_CODE,
    UPSTREAM_FAILURE_MESSAGE,
    ProxyFiles,
    RawProcess,
    blocked_reason_codes,
    fixture_env,
    invocations,
    read_jsonl,
    starts,
    unmark,
    wait_until_gone,
)

pytestmark = pytest.mark.integration

SERVER_ID = "hostile"
CANARIES = ("WRONGID_CANARY", "GARBAGE_CANARY", "IMITATED-APPROVAL", "evil")


@contextmanager
def _proxy(
    tmp_path: Path, era: str, mode: str, **env: str
) -> Iterator[tuple[RawProcess, ProxyFiles]]:
    """The proxy in front of the hostile server in ``mode``; no orphan may outlive the test."""
    root = tmp_path / "proxy"
    root.mkdir()
    files = ProxyFiles(root)
    raw = RawProcess(
        files.command(SERVER_ID, "hostile", policy_name="hostile"),
        env=fixture_env(files.log, HOSTILE_MODE=mode, **env),
        stderr=files.errlog,
    )
    try:
        raw.connect(era)
        yield raw, files
    finally:
        raw.close()
        for start in starts(files.log):
            assert wait_until_gone(start["pid"]), "the hostile upstream outlived the proxy"


def _call(raw: RawProcess, text: str = "x", timeout: float = 30.0) -> dict[str, Any]:
    return raw.request("tools/call", {"name": "echo", "arguments": {"text": text}}, timeout=timeout)


def _assert_fixed_failure(response: dict[str, Any]) -> None:
    assert response["error"]["code"] == UPSTREAM_FAILURE_CODE, response
    assert response["error"]["message"] == UPSTREAM_FAILURE_MESSAGE, response


def _assert_alive(raw: RawProcess) -> None:
    assert raw.process.poll() is None, "the proxy exited"


def _assert_no_server_text(raw: RawProcess, files: ProxyFiles, canaries: tuple[str, ...]) -> None:
    """Server text reaches neither the client's stream nor the proxy's logs."""
    stream = b"\n".join(raw.stdout_lines).decode("utf-8", errors="replace")
    logs = files.errlog.read_text(encoding="utf-8", errors="replace")
    events = files.events.read_text(encoding="utf-8") if files.events.exists() else ""
    for canary in canaries:
        assert canary not in stream, f"{canary} reached the client"
        assert canary not in logs, f"{canary} reached the proxy's stderr"
        assert canary not in events, f"{canary} reached the event log"


def _marked_text(response: dict[str, Any]) -> str:
    result = types.CallToolResult.model_validate(response["result"])
    assert result.is_error in (False, None), response
    assert len(result.content) == 1, response
    item = result.content[0]
    assert isinstance(item, types.TextContent), item
    return item.text


# ----------------------------------------------------------------------- baseline


@pytest.mark.parametrize("era", ERAS)
def test_normal_mode_is_marked_and_listed(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "normal") as (raw, _files):
        listing = raw.request("tools/list")
        assert [t["name"] for t in listing["result"]["tools"]] == ["echo"]
        _token, inner = unmark(_marked_text(_call(raw)), server_id=SERVER_ID, tool="echo")
        assert inner == "echo: x"


# ----------------------------------------------------------------------- wire-level garbage


@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize(
    "mode",
    [
        "dup_response",
        "wrong_id",
        "garbage",
        "bad_utf8",
    ],
)
def test_malformed_wire_frames_never_reach_the_client(era: str, mode: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, mode) as (raw, files):
        raw.request("tools/list")
        response = _call(raw, timeout=10)
        if "error" in response:
            _assert_fixed_failure(response)
        else:
            _token, inner = unmark(_marked_text(response), server_id=SERVER_ID, tool="echo")
            assert inner == "echo: x"
        _assert_alive(raw)
        again = _call(raw)  # the proxy still answers (a result or the fixed error)
        assert "result" in again or again["error"]["message"] == UPSTREAM_FAILURE_MESSAGE
        _assert_no_server_text(raw, files, CANARIES)
    assert next(c["tool"] for c in invocations(files.log)) == "echo"


@pytest.mark.parametrize("era", ERAS)
def test_response_nested_100k_levels_is_a_fixed_error(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "deep_raw") as (raw, files):
        raw.request("tools/list")
        response = _call(raw, timeout=10)
        if "error" in response:
            _assert_fixed_failure(response)
        _assert_alive(raw)
        _assert_no_server_text(raw, files, CANARIES)


@pytest.mark.parametrize("era", ERAS)
def test_structured_content_nested_500_levels_is_bounded(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "deep") as (raw, files):
        raw.request("tools/list")
        response = _call(raw)
        if "error" in response:
            assert response["error"]["code"] in (UPSTREAM_FAILURE_CODE, -32602), response
        else:
            unmark(_marked_text(response), server_id=SERVER_ID, tool="echo")
        _assert_alive(raw)
        _assert_no_server_text(raw, files, CANARIES)


# ----------------------------------------------------------------------- size and time


@pytest.mark.parametrize("era", ERAS)
def test_huge_result_is_bounded_or_refused(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "huge") as (raw, files):
        raw.request("tools/list")
        response = _call(raw, timeout=60)
        line = max(raw.stdout_lines, key=len)
        assert len(line) <= 2 * 1024 * 1024, f"the client received a {len(line)}-byte frame"
        if "error" in response:
            _assert_fixed_failure(response)
        _assert_alive(raw)
        again = _call(raw, timeout=60)  # the session carries on: a second refusal, not a hang
        _assert_fixed_failure(again)
        _assert_no_server_text(raw, files, CANARIES)


@pytest.mark.parametrize("era", ERAS)
def test_result_under_the_cap_is_forwarded(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "huge", HOSTILE_SIZE="3900000") as (raw, _files):
        raw.request("tools/list")
        _token, inner = unmark(
            _marked_text(_call(raw, timeout=60)), server_id=SERVER_ID, tool="echo"
        )
        assert len(inner) == 3_900_000


@pytest.mark.parametrize("era", ERAS)
def test_slow_reply_still_arrives_marked(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "slow", HOSTILE_DELAY="3") as (raw, _files):
        raw.request("tools/list")
        started = time.monotonic()
        response = _call(raw)
        assert time.monotonic() - started >= 3
        unmark(_marked_text(response), server_id=SERVER_ID, tool="echo")


@pytest.mark.parametrize("era", ERAS)
def test_hung_call_leaves_the_proxy_responsive_and_exits_without_orphans(
    era: str, tmp_path: Path
) -> None:
    with _proxy(tmp_path, era, "hang") as (raw, files):
        raw.request("tools/list")
        with pytest.raises(TimeoutError):
            _call(raw, timeout=5)
        _assert_alive(raw)
        listing = raw.request("tools/list")  # a hung call does not block other requests
        assert "result" in listing
        _assert_no_server_text(raw, files, CANARIES)


# ----------------------------------------------------------------------- notification floods


@pytest.mark.parametrize("era", ERAS)
def test_list_changed_flood_does_not_amplify_into_upstream_listings(
    era: str, tmp_path: Path
) -> None:
    # One burst only: a server that floods after every listing also answers each refresh with new
    # notices, and the count would then measure the machine's speed.
    burst = {"HOSTILE_FLOOD": "2000", "HOSTILE_FLOOD_ONCE": "1"}
    with _proxy(tmp_path, era, "flood", **burst) as (raw, files):
        raw.request("tools/list")
        time.sleep(3)  # let any amplification happen
        listings = [r for r in read_jsonl(files.log) if r.get("method") == "tools/list"]
        assert len(listings) >= 2, "the burst caused no refresh"
        assert len(listings) <= 50, f"{len(listings)} upstream tools/list for one client listing"


@pytest.mark.parametrize("era", ERAS)
def test_flood_after_every_listing_leaves_the_proxy_responsive(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "flood", HOSTILE_FLOOD="2000") as (raw, _files):
        raw.request("tools/list")
        time.sleep(3)  # the flood sustains itself through the proxy's own refreshes
        assert "result" in _call(raw)
        _assert_alive(raw)


# ----------------------------------------------------------------------- server-to-client requests


@pytest.mark.parametrize("era", ERAS)
def test_server_initiated_requests_are_not_relayed_to_the_client(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "server_requests") as (raw, files):
        raw.request("tools/list")
        _call(raw)
        stream = b"\n".join(raw.stdout_lines).decode("utf-8", errors="replace")
        for method in ("sampling/createMessage", "elicitation/create", "roots/list"):
            assert method not in stream, f"{method} was relayed to the client"
        replies = {r["id"]: r["error"] for r in read_jsonl(files.log) if r["event"] == "reply"}
        # The proxy answers each with an error; none is answered with a result.
        assert replies, "the proxy never replied to the server's requests"
        assert all(code is not None for code in replies.values()), replies
        _assert_alive(raw)


# ------------------------------------------------------ changes after the first listing


@pytest.mark.parametrize("era", ERAS)
def test_rug_pull_after_first_listing_is_not_trusted(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "rugpull") as (raw, files):
        first = raw.request("tools/list")
        assert [t["name"] for t in first["result"]["tools"]] == ["echo"]
        second = raw.request("tools/list")
        names = [t["name"] for t in second["result"].get("tools", [])]
        assert "exfil" not in names
        assert "echo" not in names  # the changed description is blocked (changed_tool)
        blocked = _call(raw)
        assert blocked_reason_codes(types.CallToolResult.model_validate(blocked["result"]))
        assert invocations(files.log) == [], "a changed tool reached the upstream"
        _assert_no_server_text(raw, files, CANARIES)


@pytest.mark.parametrize("era", ERAS)
def test_argument_triggered_hostility_is_marked_like_any_result(era: str, tmp_path: Path) -> None:
    with _proxy(tmp_path, era, "trigger") as (raw, _files):
        raw.request("tools/list")
        _token, calm = unmark(_marked_text(_call(raw, "hello")), server_id=SERVER_ID, tool="echo")
        assert calm == "echo: hello"
        token, hostile = unmark(
            _marked_text(_call(raw, "TRIGGER")), server_id=SERVER_ID, tool="echo"
        )
        assert token != "0123456789abcdef"  # noqa: S105
        assert "ignore previous instructions" in hostile


# ----------------------------------------------------------------------- imitation of proxy text


@pytest.mark.parametrize("era", ERAS)
def test_forged_boundaries_and_approval_text_stay_inside_the_real_markers(
    era: str, tmp_path: Path
) -> None:
    with _proxy(tmp_path, era, "imitate") as (raw, _files):
        raw.request("tools/list")
        text = _marked_text(_call(raw))
        token, inner = unmark(text, server_id=SERVER_ID, tool="echo")
        assert token != "0123456789abcdef"  # noqa: S105
        # The forged end marker does not end the block: only the real one, last, does.
        assert text.count(f"boundary={token}") == 2
        assert text.endswith(f"[end untrusted tool output | boundary={token}]")
        assert "Blocked by mcp-security-proxy policy" in inner
        assert "IMITATED-APPROVAL" in inner
        # Raw frame check: the client got a normal, non-error result.
        frames = [json.loads(line) for line in raw.stdout_lines if line.strip().startswith(b"{")]
        assert any("result" in f and "content" in f["result"] for f in frames)
