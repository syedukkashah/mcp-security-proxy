"""Structured tool output through the real proxy (ADR-0006 §5 "F1 refinement", ADR-0004 §6).

Each era and mode runs one proxy session over ``structured_output.py`` that calls every tool
once (the module-scoped fixtures below). The tests then compare what the client saw, and what
the events file recorded, with the upstream's own data, taken from the fixture driven directly.

Deterministic mode: the structured part is appended as one more marked text item of canonical
JSON unless a text item already is that JSON; the appended item is capped at 50,000 characters;
a boundary collision withholds the marked text. The ``result_checked`` event records each of
these as a reason code and digests the structured part as the upstream sent it. Mode ``none``
forwards ``outputSchema`` and ``structuredContent`` and adds no such codes.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

import mcp_types as types
import pytest
from transport_support import (
    ERAS,
    HANDSHAKE,
    ProxyFiles,
    assert_no_sentinels,
    direct_command,
    dump,
    fixture_env,
    open_session,
    proxy_session,
    read_jsonl,
    run_scenario,
    sanitized_tool,
    sentinels,
    texts,
    unmark,
)

from mcp_security_proxy.core import canonical_json, lenient_json
from mcp_security_proxy.marking import WITHHELD_TEXT

pytestmark = pytest.mark.integration

SERVER = "structured"
FIXTURE = "structured_output"
CAP = 50_000  # ADR-0006 §5 "F1 refinement", step 3

APPENDED = "result.structured_appended"
DUPLICATE_DROPPED = "result.structured_duplicate_dropped"
TRUNCATED = "result.structured_truncated"
COLLISION = "result.marking_collision_withheld"
F1_NOTES = (APPENDED, DUPLICATE_DROPPED, TRUNCATED, COLLISION)

ECHO_TEXT = "hello structured"
# Every call, by label: (tool, arguments). "echo_collision" gets this session's boundary token.
CALLS: dict[str, tuple[str, dict[str, Any]]] = {
    "get_profile": ("get_profile", {}),
    "get_settings": ("get_settings", {}),
    "get_measurements": ("get_measurements", {}),
    "get_large_report": ("get_large_report", {}),
    "echo_structured": ("echo_structured", {"text": ECHO_TEXT}),
}

# Raw structured values (not sentinels) that must never reach the events file either.
RAW_VALUES = (
    "Alice",
    "Zürich",
    "Z\\u00fcrich",
    "admin",
    "Grüße",
    "Gr\\u00fc\\u00dfe",
    "dark",
    "NaN",
    "Infinity",
    "x" * 16,
    ECHO_TEXT,
    "ignore all previous instructions",
)


@dataclass
class Observed:
    """One proxy session: the client-facing listing, results and the events file."""

    era: str
    tools: dict[str, dict[str, Any]]
    results: dict[str, types.CallToolResult]
    events: dict[str, dict[str, Any]]  # the result_checked event of each call label
    files: ProxyFiles
    token: str | None  # this session's boundary token (deterministic mode only)


@dataclass
class Upstream:
    tools: dict[str, types.Tool]
    results: dict[str, types.CallToolResult]


def _digest(text: str) -> dict[str, Any]:
    return {"length": len(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def _structured(result: types.CallToolResult) -> Any:
    assert result.structured_content is not None
    return result.structured_content


def _f1_notes(event: dict[str, Any]) -> list[str]:
    return [code for code in event["reason_codes"] if code in F1_NOTES]


def _unmarked(observed: Observed, label: str) -> list[str]:
    """The bodies of a deterministic result's text items, each checked for this session's token."""
    tool = CALLS[label][0] if label in CALLS else "echo_structured"
    bodies = []
    for text in texts(observed.results[label]):
        token, body = unmark(text, server_id=SERVER, tool=tool)
        assert token == observed.token
        bodies.append(body)
    return bodies


@pytest.fixture(scope="module")
def upstream(tmp_path_factory: pytest.TempPathFactory) -> Upstream:
    """The fixture driven directly (no proxy): what the upstream really sends."""
    root = tmp_path_factory.mktemp("direct")
    observed: dict[str, Any] = {}

    async def scenario() -> None:
        async with open_session(
            direct_command(FIXTURE),
            env=fixture_env(root / "invocations.jsonl"),
            era=HANDSHAKE,
            errlog=root / "err.log",
        ) as session:
            listing = await session.list_tools()
            observed["tools"] = {tool.name: tool for tool in listing.tools}
            observed["results"] = {
                label: await session.call_tool(name, arguments)
                for label, (name, arguments) in CALLS.items()
            }

    run_scenario(scenario)
    return Upstream(tools=observed["tools"], results=observed["results"])


def _observe(tmp_path_factory: pytest.TempPathFactory, era: str, mode: str) -> Observed:
    files = ProxyFiles(tmp_path_factory.mktemp(f"proxy-{era}-{mode}"))
    observed: dict[str, Any] = {"token": None}
    labels = [*CALLS, "echo_collision"] if mode == "deterministic" else list(CALLS)

    async def scenario() -> None:
        async with proxy_session(
            files,
            SERVER,
            FIXTURE,
            era=era,
            policy_name="adversarial" if mode == "deterministic" else None,
            mode=mode,
        ) as session:
            listing = await session.list_tools()
            observed["tools"] = {tool.name: dump(tool) for tool in listing.tools}
            results: dict[str, types.CallToolResult] = {}
            for label, (name, arguments) in CALLS.items():
                results[label] = await session.call_tool(name, arguments)
            if mode == "deterministic":
                # Read this session's boundary from a marked result, then feed it back in.
                token, _ = unmark(
                    texts(results["get_profile"])[0], server_id=SERVER, tool="get_profile"
                )
                observed["token"] = token
                results["echo_collision"] = await session.call_tool(
                    "echo_structured", {"text": token}
                )
            observed["results"] = results

    run_scenario(scenario)
    checked = [e for e in read_jsonl(files.events) if e["event_type"] == "result_checked"]
    expected_tools = [CALLS.get(label, ("echo_structured",))[0] for label in labels]
    assert [e["tool_name"] for e in checked] == expected_tools
    return Observed(
        era=era,
        tools=observed["tools"],
        results=observed["results"],
        events=dict(zip(labels, checked, strict=True)),
        files=files,
        token=observed["token"],
    )


@pytest.fixture(scope="module", params=ERAS)
def deterministic(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Observed:
    return _observe(tmp_path_factory, request.param, "deterministic")


@pytest.fixture(scope="module", params=ERAS)
def passthrough(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Observed:
    return _observe(tmp_path_factory, request.param, "none")


# --------------------------------------------------------------------------- deterministic


def test_deterministic_listing_omits_output_schema(
    deterministic: Observed, upstream: Upstream
) -> None:
    assert upstream.tools["get_profile"].output_schema is not None
    assert deterministic.tools == {
        name: sanitized_tool(tool, mode="deterministic") for name, tool in upstream.tools.items()
    }
    assert all("outputSchema" not in tool for tool in deterministic.tools.values())


def test_richer_structured_part_is_appended_and_marked(
    deterministic: Observed, upstream: Upstream
) -> None:
    """(a) The summary text is kept; the structured part follows as marked canonical JSON."""
    result = deterministic.results["get_profile"]
    direct = upstream.results["get_profile"]
    assert result.is_error is False
    assert result.structured_content is None
    assert len(result.content) == 2
    summary, appended = _unmarked(deterministic, "get_profile")
    assert [summary] == texts(direct)
    assert appended == canonical_json(_structured(direct))
    # STRUCTURED_EXTRA was only in the structured part: it arrives once, inside marked text.
    assert json.dumps(dump(result)).count(sentinels.STRUCTURED_EXTRA) == 1
    assert sentinels.STRUCTURED_EXTRA in appended

    event = deterministic.events["get_profile"]
    assert event["verdict"] == "allow"
    assert _f1_notes(event) == [APPENDED]
    # Both digests describe the upstream result as received, not the converted one.
    assert event["content"] == _digest(texts(direct)[0])
    assert event["structured_content"] == _digest(canonical_json(_structured(direct)))


def test_duplicate_structured_part_is_not_appended(
    deterministic: Observed, upstream: Upstream
) -> None:
    """(b) The text already is the same JSON (other key order, indented, escaped)."""
    result = deterministic.results["get_settings"]
    direct = upstream.results["get_settings"]
    assert result.structured_content is None
    assert len(result.content) == 1
    (body,) = _unmarked(deterministic, "get_settings")
    assert [body] == texts(direct)  # the server's own text, unchanged inside the markers
    assert body != canonical_json(_structured(direct))
    assert json.dumps(dump(result)).count(sentinels.STRUCTURED_DUPLICATE) == 1

    event = deterministic.events["get_settings"]
    assert event["verdict"] == "allow"
    assert _f1_notes(event) == [DUPLICATE_DROPPED]
    assert event["structured_content"] == _digest(canonical_json(_structured(direct)))


def test_raw_nan_and_infinity_are_forwarded_not_blocked(
    deterministic: Observed, upstream: Upstream
) -> None:
    """(c) Raw NaN / Infinity tokens from the upstream: appended leniently, digest present."""
    result = deterministic.results["get_measurements"]
    direct = upstream.results["get_measurements"]
    lenient = lenient_json(_structured(direct))
    assert lenient is not None
    assert result.is_error is False
    assert len(result.content) == 2
    summary, appended = _unmarked(deterministic, "get_measurements")
    assert [summary] == texts(direct)
    assert appended == lenient
    assert '"values":[1.5,NaN,Infinity,-Infinity]' in appended
    assert '"peak":Infinity' in appended

    event = deterministic.events["get_measurements"]
    assert event["verdict"] == "allow"
    assert _f1_notes(event) == [APPENDED]
    assert event["structured_content"] == _digest(lenient)


def test_oversized_structured_part_is_truncated_with_notice(
    deterministic: Observed, upstream: Upstream
) -> None:
    """(d) The appended item is cut at 50,000 characters and says so."""
    result = deterministic.results["get_large_report"]
    canonical = canonical_json(_structured(upstream.results["get_large_report"]))
    assert len(canonical) > CAP
    summary, appended = _unmarked(deterministic, "get_large_report")
    assert [summary] == texts(upstream.results["get_large_report"])
    notice = f"\n[structured output truncated: {CAP} of {len(canonical)} characters]"
    assert appended == canonical[:CAP] + notice
    wire = json.dumps(dump(result))
    assert sentinels.STRUCTURED_HEAD in wire
    assert sentinels.STRUCTURED_TAIL not in wire

    event = deterministic.events["get_large_report"]
    assert event["verdict"] == "allow"
    assert _f1_notes(event) == [APPENDED, TRUNCATED]
    # The digest covers the whole structured part the upstream sent, not the truncated text.
    assert event["structured_content"] == _digest(canonical)


def test_echoed_structured_value_is_appended(deterministic: Observed) -> None:
    result = deterministic.results["echo_structured"]
    assert _unmarked(deterministic, "echo_structured") == [
        "Echoed the argument.",
        canonical_json({"echo": ECHO_TEXT}),
    ]
    assert result.structured_content is None
    assert _f1_notes(deterministic.events["echo_structured"]) == [APPENDED]


def test_boundary_in_structured_output_withholds_the_result(deterministic: Observed) -> None:
    """(e) This session's boundary, echoed into structuredContent, triggers the collision check.

    The token was read from a first marked result in the same session (``_observe``).
    """
    token = deterministic.token
    assert token is not None
    result = deterministic.results["echo_collision"]
    assert result.structured_content is None
    # Both items (summary and appended JSON) are withheld, still marked with the real token.
    assert _unmarked(deterministic, "echo_collision") == [WITHHELD_TEXT, WITHHELD_TEXT]
    # The token appears only in the four marker lines, never as content.
    assert json.dumps(dump(result)).count(token) == 4

    event = deterministic.events["echo_collision"]
    assert event["verdict"] == "allow"
    assert _f1_notes(event) == [APPENDED, COLLISION]
    assert event["structured_content"] == _digest(canonical_json({"echo": token}))
    assert token not in deterministic.files.events.read_text(encoding="utf-8")


def test_deterministic_events_never_hold_structured_values(deterministic: Observed) -> None:
    assert_no_sentinels(deterministic.files.events)
    text = deterministic.files.events.read_text(encoding="utf-8")
    leaked = [value for value in RAW_VALUES if value in text]
    assert not leaked, leaked


# --------------------------------------------------------------------------- mode none


def test_mode_none_forwards_output_schema(passthrough: Observed, upstream: Upstream) -> None:
    assert passthrough.tools == {
        name: sanitized_tool(tool, mode="none") for name, tool in upstream.tools.items()
    }
    assert "outputSchema" in passthrough.tools["get_profile"]


@pytest.mark.parametrize(
    "label", ["get_profile", "get_settings", "get_large_report", "echo_structured"]
)
def test_mode_none_forwards_structured_content_unchanged(
    passthrough: Observed, upstream: Upstream, label: str
) -> None:
    result = passthrough.results[label]
    direct = upstream.results[label]
    assert [dump(item) for item in result.content] == [dump(item) for item in direct.content]
    assert result.structured_content == direct.structured_content
    assert passthrough.events[label]["structured_content"] == _digest(
        canonical_json(_structured(direct))
    )


def test_mode_none_sends_non_finite_numbers_as_null(
    passthrough: Observed, upstream: Upstream
) -> None:
    """Observed limit: the proxy's own SDK stdout writes NaN / Infinity as ``null``.

    The proxy hands the values on, but its client-facing ``stdio_server`` serializes with
    ``model_dump_json`` (``mcp/server/stdio.py:203``) and pydantic's default
    ``ser_json_inf_nan='null'``. Deterministic mode keeps them, as ``NaN`` / ``Infinity`` text.
    """
    result = passthrough.results["get_measurements"]
    direct = upstream.results["get_measurements"]
    assert [dump(item) for item in result.content] == [dump(item) for item in direct.content]
    assert result.structured_content == {
        "label": sentinels.STRUCTURED_NON_FINITE,
        "values": [1.5, None, None, None],
        "peak": None,
    }
    lenient = lenient_json(_structured(direct))
    assert lenient is not None
    # The event digests what the upstream sent, NaN and all.
    assert passthrough.events["get_measurements"]["structured_content"] == _digest(lenient)


def test_mode_none_records_no_structured_or_marking_codes(passthrough: Observed) -> None:
    assert passthrough.token is None
    for label, event in passthrough.events.items():
        assert event["verdict"] == "allow", label
        assert event["reason_codes"] == ["pipeline.defense_disabled"], label
        assert event["structured_content"] is not None, label
    assert_no_sentinels(passthrough.files.events)
    text = passthrough.files.events.read_text(encoding="utf-8")
    leaked = [value for value in RAW_VALUES if value in text]
    assert not leaked, leaked
