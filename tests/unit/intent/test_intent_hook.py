"""The ``UserPromptSubmit`` hook (ADR-0013 §1)."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import pytest

from mcp_security_proxy.core import SensitiveKind
from mcp_security_proxy.intent.destinations import destination_digest
from mcp_security_proxy.intent.hook import (
    MAX_HOOK_INPUT_BYTES,
    run_hook_command,
    run_user_prompt_hook,
)
from mcp_security_proxy.intent.scope import scope_digest
from mcp_security_proxy.intent.store import MAX_DIGESTS, IntentStore

PRIVATE_TEXT = "the quarterly numbers are 4711 and the codeword is pelican"
PROMPT = f"Email bob@example.com and post to https://hooks.example.org/x: {PRIVATE_TEXT}"
DIGESTS = frozenset(
    {
        destination_digest("email", "bob@example.com"),
        destination_digest("host", "hooks.example.org"),
        scope_digest(SensitiveKind.RECIPIENT, "bob@example.com"),
        scope_digest(SensitiveKind.URL, "https://hooks.example.org/x"),
        scope_digest(SensitiveKind.IDENTIFIER, "4711"),
    }
)
NOTES = frozenset(
    {
        scope_digest(SensitiveKind.IDENTIFIER, "notes.txt"),
        scope_digest(SensitiveKind.PATH, "notes.txt"),
    }
)


def _payload(**overrides: object) -> bytes:
    payload: dict[str, object] = {
        "session_id": "sess-1",
        "transcript_path": "/not/read",
        "cwd": "/not/read",
        "hook_event_name": "UserPromptSubmit",
        "prompt": PROMPT,
    }
    payload.update(overrides)
    return json.dumps(payload).encode("utf-8")


@pytest.fixture
def store(tmp_path: Path) -> IntentStore:
    return IntentStore(tmp_path / "intent")


def _files(store: IntentStore) -> list[Path]:
    return sorted(store.directory.rglob("*")) if store.directory.exists() else []


def test_records_only_digests(
    store: IntentStore, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    assert run_user_prompt_hook(io.BytesIO(_payload()), store=store) == 0
    assert store.load("claude-code", "sess-1", ttl_s=60) == DIGESTS
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert caplog.records == []
    for path in _files(store):
        content = path.read_bytes()
        for fragment in ("pelican", "4711", "bob", "example", "sess-1", "Email"):
            assert fragment.encode() not in content


def test_prompt_without_named_values_creates_an_empty_record(store: IntentStore) -> None:
    prompt = "please refactor the quarterly report"
    assert run_user_prompt_hook(io.BytesIO(_payload(prompt=prompt)), store=store) == 0
    assert store.load("claude-code", "sess-1", ttl_s=60) == frozenset()


def test_event_name_may_be_omitted(store: IntentStore) -> None:
    payload = json.loads(_payload())
    del payload["hook_event_name"]
    run_user_prompt_hook(io.BytesIO(json.dumps(payload).encode()), store=store)
    assert store.load("claude-code", "sess-1", ttl_s=60) == DIGESTS


HOSTILE: list[bytes] = [
    b"",
    b"not json",
    b"\xff\xfe\x00garbage",
    b"[1, 2, 3]",
    b'"just a string"',
    b"null",
    b"[" * 200_000,
    b'{"session_id": "s", "prompt": "a@example.com"' + b" " * MAX_HOOK_INPUT_BYTES + b"}",
    _payload(hook_event_name="PreToolUse"),
    _payload(session_id=""),
    _payload(session_id=None),
    _payload(session_id=12),
    _payload(session_id="x" * 1000),
    _payload(session_id="bad\nsession"),
    _payload(prompt=None),
    _payload(prompt=["a@example.com"]),
    _payload(prompt="a@example.com " + "x" * MAX_HOOK_INPUT_BYTES),
]


@pytest.mark.parametrize("data", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_input_exits_zero_silently_and_stores_nothing(
    store: IntentStore, capsys: pytest.CaptureFixture[str], data: bytes
) -> None:
    assert run_user_prompt_hook(io.BytesIO(data), store=store) == 0
    assert _files(store) == []
    assert capsys.readouterr() == ("", "")


def test_unsupported_client_stores_nothing(store: IntentStore) -> None:
    assert run_user_prompt_hook(io.BytesIO(_payload()), client="gemini", store=store) == 0
    assert _files(store) == []


class _Exploding(io.BytesIO):
    def read(self, size: int | None = -1) -> bytes:
        raise KeyboardInterrupt


def test_never_raises_even_on_interrupt(store: IntentStore) -> None:
    assert run_user_prompt_hook(_Exploding(), store=store) == 0


def test_unwritable_state_directory_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("not a directory", encoding="utf-8")
    store = IntentStore(blocker / "intent")
    assert run_user_prompt_hook(io.BytesIO(_payload()), store=store) == 0
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "argv",
    [
        ["user-prompt", "--client", "claude-code"],
        ["user-prompt", "--client=claude-code"],
    ],
)
def test_command_records(store: IntentStore, argv: list[str]) -> None:
    assert run_hook_command(argv, io.BytesIO(_payload()), store=store) == 0
    assert store.load("claude-code", "sess-1", ttl_s=60) == DIGESTS


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--help"],
        ["user-prompt"],
        ["user-prompt", "--client"],
        ["user-prompt", "--client", "codex"],
        ["pre-tool", "--client", "claude-code"],
        ["user-prompt", "--client", "claude-code", "extra"],
    ],
)
def test_command_with_other_arguments_does_nothing(
    store: IntentStore, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    assert run_hook_command(argv, io.BytesIO(_payload()), store=store) == 0
    assert _files(store) == []
    assert capsys.readouterr() == ("", "")


def test_command_without_stdin_does_nothing(store: IntentStore) -> None:
    assert run_hook_command(["user-prompt", "--client", "claude-code"], None, store=store) == 0
    assert _files(store) == []


def test_each_prompt_is_its_own_snapshot(store: IntentStore) -> None:
    run_user_prompt_hook(io.BytesIO(_payload()), store=store)
    run_user_prompt_hook(io.BytesIO(_payload(prompt="now just tidy notes.txt")), store=store)
    assert store.load("claude-code", "sess-1", ttl_s=60) == NOTES
    assert store.load("claude-code", "sess-1", ttl_s=60, scope="session") == DIGESTS | NOTES


def test_prompt_too_large_for_one_snapshot_invalidates_the_record(store: IntentStore) -> None:
    run_user_prompt_hook(io.BytesIO(_payload()), store=store)
    many = " ".join(f"user{i}@example.com" for i in range(MAX_DIGESTS + 1))
    assert run_user_prompt_hook(io.BytesIO(_payload(prompt=many)), store=store) == 0
    assert store.load("claude-code", "sess-1", ttl_s=60, scope="session") is None
