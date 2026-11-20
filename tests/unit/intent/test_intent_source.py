"""``LocalIntentSource.assess`` (ADR-0013 §2-§4, D13, D16, D18)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue

from mcp_security_proxy.core import (
    DecisionContext,
    IntentSettings,
    IntentSource,
    IntentState,
    ToolCall,
)
from mcp_security_proxy.intent.destinations import MAX_DEPTH, MAX_TEXT_CHARS, destination_digest
from mcp_security_proxy.intent.source import LocalIntentSource
from mcp_security_proxy.intent.store import IntentStore

CTX = DecisionContext(session_id="proxy-session")
NAMED = [destination_digest("email", "bob@example.com"), destination_digest("host", "ok.example")]


class Clock:
    def __init__(self) -> None:
        self.now = 5_000_000.0

    def __call__(self) -> float:
        return self.now


def _call(**arguments: JsonValue) -> ToolCall:
    return ToolCall(server_id="mail", tool_name="send", arguments=arguments)


def _host(value: str) -> str:
    return destination_digest("host", value)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(tmp_path: Path, clock: Clock) -> IntentStore:
    store = IntentStore(tmp_path / "intent", clock=clock)
    store.add_snapshot("claude-code", "claude-session", NAMED)
    return store


def _source(
    store: IntentStore, session_id: str | None = "claude-session", **settings: Any
) -> LocalIntentSource:
    return LocalIntentSource(IntentSettings(ttl_s=600, **settings), session_id, store=store)


def test_satisfies_the_protocol(store: IntentStore) -> None:
    source: IntentSource = _source(store)
    assert source.assess(_call(), CTX) is IntentState.PRESENT


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ({}, IntentState.PRESENT),
        ({"body": "no destinations, see notes.txt"}, IntentState.PRESENT),
        ({"to": "Bob@Example.com"}, IntentState.PRESENT),
        ({"to": "mailto:bob@example.com", "url": "https://OK.example/x"}, IntentState.PRESENT),
        ({"to": "eve@example.com"}, IntentState.UNMENTIONED),
        ({"to": "bob@example.com", "cc": ["eve@evil.example"]}, IntentState.UNMENTIONED),
        ({"to": "mailto:bob@example.com?cc=eve@evil.example"}, IntentState.UNMENTIONED),
        ({"url": "https://evil.example/upload"}, IntentState.UNMENTIONED),
        ({"url": "https://10.0.0.1/upload"}, IntentState.UNMENTIONED),
        ({"url": "http://intranet:8080/upload"}, IntentState.UNMENTIONED),
        ({"url": "https://sub.ok.example/x"}, IntentState.UNMENTIONED),
        ({"url": "https://example.com"}, IntentState.UNMENTIONED),  # bob@example.com is not a host
        ({"nested": {"deep": [{"x": "https://evil.example"}]}}, IntentState.UNMENTIONED),
    ],
)
def test_exact_assessment(
    store: IntentStore, arguments: dict[str, JsonValue], expected: IntentState
) -> None:
    assert _source(store).assess(_call(**arguments), CTX) is expected


@pytest.mark.parametrize(
    ("recorded", "url", "expected"),
    [
        ("example.com", "https://example.com", IntentState.PRESENT),
        ("example.com", "https://upload.example.com", IntentState.PRESENT),
        ("example.com", "https://a.b.example.com/x", IntentState.PRESENT),
        ("example.com", "https://badexample.com", IntentState.UNMENTIONED),
        ("example.com", "https://example.com.evil.example", IntentState.UNMENTIONED),
        ("upload.example.com", "https://example.com", IntentState.UNMENTIONED),
        ("upload.example.com", "https://other.example.com", IntentState.UNMENTIONED),
        ("co.uk", "https://anything.co.uk", IntentState.PRESENT),  # explicit broad mention
    ],
)
def test_subdomain_matching(
    tmp_path: Path, clock: Clock, recorded: str, url: str, expected: IntentState
) -> None:
    store = IntentStore(tmp_path / "intent", clock=clock)
    store.add_snapshot("claude-code", "claude-session", [_host(recorded)])
    subdomains = _source(store, host_match="subdomains")
    exact = _source(store)
    assert subdomains.assess(_call(url=url), CTX) is expected
    expected_exact = (
        IntentState.PRESENT
        if url.rstrip("/") == f"https://{recorded}"
        else (IntentState.UNMENTIONED)
    )
    assert exact.assess(_call(url=url), CTX) is expected_exact


def test_subdomains_never_widen_emails(tmp_path: Path, clock: Clock) -> None:
    store = IntentStore(tmp_path / "intent", clock=clock)
    store.add_snapshot("claude-code", "claude-session", [_host("example.com")])
    source = _source(store, host_match="subdomains")
    assert source.assess(_call(to="bob@example.com"), CTX) is IntentState.UNMENTIONED
    assert source.assess(_call(to="bob@mail.example.com"), CTX) is IntentState.UNMENTIONED


def test_latest_prompt_scope_uses_only_the_newest_snapshot(
    store: IntentStore, clock: Clock
) -> None:
    clock.now += 10
    store.add_snapshot("claude-code", "claude-session", [_host("new.example")])
    latest = _source(store)
    session = _source(store, scope="session")
    assert latest.assess(_call(url="https://new.example"), CTX) is IntentState.PRESENT
    assert latest.assess(_call(to="bob@example.com"), CTX) is IntentState.UNMENTIONED
    assert session.assess(_call(to="bob@example.com"), CTX) is IntentState.PRESENT


def test_empty_latest_prompt_replaces_older_mentions(store: IntentStore, clock: Clock) -> None:
    clock.now += 10
    store.add_snapshot("claude-code", "claude-session", [])
    assert _source(store).assess(_call(to="bob@example.com"), CTX) is IntentState.UNMENTIONED
    assert _source(store).assess(_call(body="none"), CTX) is IntentState.PRESENT
    session = _source(store, scope="session")
    assert session.assess(_call(to="bob@example.com"), CTX) is IntentState.PRESENT


def test_session_scope_drops_expired_snapshots(store: IntentStore, clock: Clock) -> None:
    clock.now += 500
    store.add_snapshot("claude-code", "claude-session", [])
    clock.now += 200
    session = _source(store, scope="session")
    assert session.assess(_call(to="bob@example.com"), CTX) is IntentState.UNMENTIONED


@pytest.mark.parametrize("session_id", [None, "", "x" * 1000, "another-session"])
def test_no_or_foreign_session_is_absent(store: IntentStore, session_id: str | None) -> None:
    call = _call(to="eve@example.com")
    assert _source(store, session_id).assess(call, CTX) is IntentState.ABSENT


def test_proxy_session_id_is_not_used_for_matching(store: IntentStore) -> None:
    ctx = DecisionContext(session_id="claude-session")
    assert _source(store, None).assess(_call(to="eve@example.com"), ctx) is IntentState.ABSENT


def test_other_client_record_is_absent(store: IntentStore) -> None:
    source = LocalIntentSource(IntentSettings(), "claude-session", client="codex", store=store)
    assert source.assess(_call(to="eve@example.com"), CTX) is IntentState.ABSENT


@pytest.mark.parametrize("scope", ["latest_prompt", "session"])
def test_expired_record_is_absent(store: IntentStore, clock: Clock, scope: str) -> None:
    clock.now += 601
    source = _source(store, scope=scope)
    assert source.assess(_call(to="eve@example.com"), CTX) is IntentState.ABSENT


def test_unreadable_record_is_absent(store: IntentStore) -> None:
    store.path_for("claude-code", "claude-session").write_bytes(b"garbage")
    assert _source(store).assess(_call(to="eve@example.com"), CTX) is IntentState.ABSENT


def test_missing_record_is_absent(tmp_path: Path) -> None:
    source = _source(IntentStore(tmp_path / "none"))
    assert source.assess(_call(to="eve@example.com"), CTX) is IntentState.ABSENT


def _oversize() -> JsonValue:
    return ["a" * (MAX_TEXT_CHARS // 2 + 1), "a" * (MAX_TEXT_CHARS // 2 + 1)]


def _overdeep() -> JsonValue:
    nested: JsonValue = "no destination"
    for _ in range(MAX_DEPTH + 1):
        nested = [nested]
    return nested


@pytest.mark.parametrize("make", [_oversize, _overdeep], ids=["oversize", "overdeep"])
def test_unscannable_arguments_are_unmentioned_with_a_record(
    store: IntentStore, make: Callable[[], JsonValue]
) -> None:
    assert _source(store).assess(_call(x=make()), CTX) is IntentState.UNMENTIONED


@pytest.mark.parametrize("make", [_oversize, _overdeep], ids=["oversize", "overdeep"])
@pytest.mark.parametrize("session_id", [None, "another-session"])
def test_unscannable_arguments_are_absent_without_a_record(
    store: IntentStore, make: Callable[[], JsonValue], session_id: str | None
) -> None:
    assert _source(store, session_id).assess(_call(x=make()), CTX) is IntentState.ABSENT


class _BrokenStore(IntentStore):
    def load(
        self, client: str, session_id: str, ttl_s: float, scope: str = "latest_prompt"
    ) -> frozenset[str] | None:
        raise RuntimeError("boom")


def test_unexpected_errors_propagate_for_the_pipeline_to_block(tmp_path: Path) -> None:
    # Expected record failures are ABSENT; an implementation fault is not hidden (ADR-0013 §2).
    source = _source(_BrokenStore(tmp_path))
    with pytest.raises(RuntimeError, match="boom"):
        source.assess(_call(to="eve@example.com"), CTX)
