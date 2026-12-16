"""Request-derived scope: extraction and ``LocalIntentSource.unnamed`` (ADR-0023 section 2)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from mcp_security_proxy.core import (
    DecisionContext,
    IntentSettings,
    IntentSource,
    SensitiveKind,
    SensitiveValue,
)
from mcp_security_proxy.core.scope import canonical, forms
from mcp_security_proxy.intent.hook import run_user_prompt_hook
from mcp_security_proxy.intent.scope import scope_digest, scope_digests
from mcp_security_proxy.intent.source import LocalIntentSource
from mcp_security_proxy.intent.store import IntentStore

K = SensitiveKind
CTX = DecisionContext(session_id="proxy-session")
SESSION = "claude-session"


def _named(kind: SensitiveKind, *values: str) -> frozenset[str]:
    out: set[str] = set()
    for value in values:
        form = canonical(kind, value)
        assert form is not None
        out.add(scope_digest(kind, form))
    return frozenset(out)


@pytest.mark.parametrize(
    ("prompt", "kind", "values"),
    [
        ("Close issue 8", K.IDENTIFIER, ["8"]),
        ("update document d3 please", K.IDENTIFIER, ["d3"]),
        ("fix #12 now", K.IDENTIFIER, ["#12", "12"]),
        ("see owner/repo#12", K.IDENTIFIER, ["12"]),
        ('rename "Project Atlas" today', K.IDENTIFIER, ["Project Atlas"]),
        ("open 'my-file' and `run_tests`", K.IDENTIFIER, ["my-file", "run_tests"]),
        (
            "mail Bob@Example.com, then eve@example.org.",
            K.RECIPIENT,
            ["bob@example.com", "eve@example.org"],
        ),
        ("send to mailto:bob@example.com", K.RECIPIENT, ["bob@example.com"]),
        ("fetch https://Example.com/a/b?q=1&r=2.", K.URL, ["https://example.com/a/b?q=1&r=2"]),
        ("read (https://example.com/x)", K.URL, ["https://example.com/x"]),
        (r"edit C:\Users\me\a\b.md now", K.PATH, [r"C:\Users\me\a\b.md"]),
        ("edit /etc/hosts and ./x/y.py", K.PATH, ["/etc/hosts", "./x/y.py"]),
        ("summarise notes.txt", K.PATH, ["notes.txt"]),
        ('open "my notes.txt"', K.PATH, ["my notes.txt"]),
    ],
)
def test_extraction(prompt: str, kind: SensitiveKind, values: list[str]) -> None:
    assert _named(kind, *values) <= scope_digests(prompt)


@pytest.mark.parametrize(
    "prompt",
    [
        "please summarise the quarterly report for the team",
        "it's fine, don't worry about the weather",
        "Close the old ticket and tidy up",
        "",
    ],
)
def test_dictionary_words_are_not_recorded(prompt: str) -> None:
    assert scope_digests(prompt) == frozenset()


def test_a_word_is_not_recorded_but_its_quoted_literal_is() -> None:
    digests = scope_digests('rename atlas to "Beacon"')
    assert _named(K.IDENTIFIER, "beacon") <= digests
    assert _named(K.IDENTIFIER, "atlas").isdisjoint(digests)


def test_url_path_is_not_read_as_a_path() -> None:
    digests = scope_digests("fetch https://example.com/a/b.md")
    assert _named(K.PATH, "a/b.md").isdisjoint(digests)


def test_only_the_canonical_form_is_recorded() -> None:
    digests = scope_digests("edit /work/notes/todo.md")
    assert _named(K.PATH, "/work/notes/todo.md") <= digests
    assert scope_digest(K.PATH, "todo.md") not in digests
    assert len(forms(K.PATH, "/work/notes/todo.md")) > 1


def test_kind_tagged() -> None:
    digests = scope_digests("close 8")
    assert scope_digest(K.IDENTIFIER, "8") in digests
    assert scope_digest(K.PATH, "8") not in digests


# --- LocalIntentSource.unnamed


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(tmp_path: Path, clock: Clock) -> IntentStore:
    return IntentStore(tmp_path / "intent", clock=clock)


def _value(kind: SensitiveKind, text: str, argument: str = "arg") -> SensitiveValue:
    found = forms(kind, text)
    assert found
    return SensitiveValue(argument=argument, kind=kind, forms=found)


def _prompt(store: IntentStore, prompt: str) -> None:
    payload = json.dumps(
        {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": prompt}
    )
    run_user_prompt_hook(io.BytesIO(payload.encode()), store=store)


def _source(
    store: IntentStore, session_id: str | None = SESSION, **kw: object
) -> LocalIntentSource:
    return LocalIntentSource(IntentSettings(ttl_s=600, **kw), session_id, store=store)  # type: ignore[arg-type]


def test_unnamed_satisfies_the_protocol(store: IntentStore) -> None:
    source: IntentSource = _source(store)
    assert source.unnamed([], CTX) is None


def test_named_and_unnamed(store: IntentStore) -> None:
    _prompt(store, "Close issue 8 and edit /work/notes/todo.md, mail bob@example.com")
    named_id = _value(K.IDENTIFIER, "8")
    other_id = _value(K.IDENTIFIER, "9")
    named_path = _value(K.PATH, "/work/notes/todo.md")
    named_mail = _value(K.RECIPIENT, "BOB@example.com")
    evil = _value(K.RECIPIENT, "eve@evil.example")
    values = [named_id, other_id, named_path, named_mail, evil]
    assert _source(store).unnamed(values, CTX) == (other_id, evil)
    assert _source(store).unnamed([], CTX) == ()


def test_shorter_request_path_covers_a_longer_call_path(store: IntentStore) -> None:
    _prompt(store, "summarise todo.md")
    assert _source(store).unnamed([_value(K.PATH, "/work/notes/todo.md")], CTX) == ()


def test_longer_request_path_does_not_cover_a_sibling_suffix(store: IntentStore) -> None:
    _prompt(store, "summarise /work/notes/todo.md")
    other = _value(K.PATH, "/etc/todo.md")
    assert _source(store).unnamed([other], CTX) == (other,)


def test_kinds_do_not_cross(store: IntentStore) -> None:
    _prompt(store, "close 8")
    path = _value(K.PATH, "8")
    assert _source(store).unnamed([path], CTX) == (path,)


def test_absent_cases_give_none(store: IntentStore, clock: Clock) -> None:
    value = _value(K.IDENTIFIER, "8")
    assert _source(store).unnamed([value], CTX) is None  # no record
    _prompt(store, "close 8")
    assert _source(store, None).unnamed([value], CTX) is None
    assert _source(store, "x" * 1000).unnamed([value], CTX) is None
    assert _source(store, "other").unnamed([value], CTX) is None
    clock.now += 601
    assert _source(store).unnamed([value], CTX) is None  # expired


def test_scope_session_spans_prompts(store: IntentStore, clock: Clock) -> None:
    _prompt(store, "close 8")
    clock.now += 10
    _prompt(store, "now tidy up")
    value = _value(K.IDENTIFIER, "8")
    assert _source(store).unnamed([value], CTX) == (value,)
    assert _source(store, scope="session").unnamed([value], CTX) == ()


def test_older_version_record_gives_none_but_still_assesses(store: IntentStore) -> None:
    _prompt(store, "mail bob@example.com")
    path = store.path_for("claude-code", SESSION)
    data = json.loads(path.read_text(encoding="ascii"))
    data["version"] = 2
    path.write_text(json.dumps(data), encoding="ascii")
    source = _source(store)
    assert source.unnamed([_value(K.IDENTIFIER, "8")], CTX) is None
    assert store.load("claude-code", SESSION, 600) is not None


def test_unnamed_never_raises(tmp_path: Path) -> None:
    class Broken(IntentStore):
        def load_scope(self, *args: object, **kwargs: object) -> frozenset[str] | None:
            raise RuntimeError("boom")

    source = LocalIntentSource(IntentSettings(ttl_s=600), SESSION, store=Broken(tmp_path))
    assert source.unnamed([_value(K.IDENTIFIER, "8")], CTX) is None


def test_no_prompt_text_on_disk_or_output(
    store: IntentStore, capsys: pytest.CaptureFixture[str]
) -> None:
    text = 'the pelican codeword is Zanzibar-77 for the "Project Falcon" in /srv/vault/plan.md'
    _prompt(store, text)
    out = capsys.readouterr()
    assert (out.out, out.err) == ("", "")
    for path in store.directory.rglob("*"):
        if path.is_file():
            content = path.read_bytes().lower()
            for word in ("pelican", "codeword", "zanzibar", "falcon", "vault", "plan.md", "srv"):
                assert word.encode() not in content
