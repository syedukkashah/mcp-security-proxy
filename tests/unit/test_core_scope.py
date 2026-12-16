"""ADR-0023 section 3: normalised forms of sensitive argument values."""

from __future__ import annotations

import pytest

from mcp_security_proxy.core.scope import MAX_VALUE_CHARS, SensitiveKind, canonical, covered, forms

R, U, P, ID = (
    SensitiveKind.RECIPIENT,
    SensitiveKind.URL,
    SensitiveKind.PATH,
    SensitiveKind.IDENTIFIER,
)


def test_recipient_is_trimmed_lowercased_and_drops_mailto() -> None:
    assert forms(R, " Lee@Corp.Example.TEST ") == ("lee@corp.example.test",)
    assert forms(R, "mailto:lee@corp.example.test") == ("lee@corp.example.test",)


@pytest.mark.parametrize("value", ["lee", "@corp", "lee@", "a@b@c", "lee @corp.test", ""])
def test_malformed_recipients_cannot_be_judged(value: str) -> None:
    assert forms(R, value) == ()


def test_url_keeps_path_and_query_and_drops_fragment() -> None:
    assert forms(U, "HTTPS://Example.TEST/a/./b/../c/?q=1#frag") == (
        "https://example.test/a/c?q=1",
    )
    assert forms(U, "https://example.test") == ("https://example.test",)
    assert forms(U, "https://example.test:8443/x") == ("https://example.test:8443/x",)


def test_a_changed_query_or_path_is_a_different_url() -> None:
    named = set(forms(U, "https://example.test/report"))
    assert not named & set(forms(U, "https://example.test/report?leak=CANARY"))
    assert not named & set(forms(U, "https://example.test/report/CANARY"))


@pytest.mark.parametrize(
    "value",
    ["ftp://example.test/x", "example.test/x", "https:///x", "https://x/../..", "https://a b"],
)
def test_unjudgeable_urls(value: str) -> None:
    assert forms(U, value) == ()


def test_path_forms_are_every_component_suffix() -> None:
    assert forms(P, "C:\\Work\\Notes\\Todo.md") == (
        "c:/work/notes/todo.md",
        "work/notes/todo.md",
        "notes/todo.md",
        "todo.md",
    )
    assert set(forms(P, "todo.md")) <= set(forms(P, "/home/u/notes/./todo.md"))


@pytest.mark.parametrize("value", ["", "/", "a/../b", "../etc/passwd", "a\nb"])
def test_unjudgeable_paths(value: str) -> None:
    assert forms(P, value) == ()


def test_identifier_is_exact_after_casefold() -> None:
    assert forms(ID, " D3 ") == ("d3",)
    assert forms(ID, "8") == ("8",)
    assert forms(ID, "") == ()


@pytest.mark.parametrize("kind", list(SensitiveKind))
def test_overlong_values_cannot_be_judged(kind: SensitiveKind) -> None:
    assert forms(kind, "a" * (MAX_VALUE_CHARS + 1)) == ()


def test_coverage_is_one_directional_for_paths() -> None:
    named = canonical(P, "/work/notes/todo.md")
    assert named is not None
    assert covered(P, "/work/notes/todo.md", named)
    assert not covered(P, "/etc/todo.md", named)
    short = canonical(P, "todo.md")
    assert short is not None
    assert covered(P, "/work/notes/todo.md", short)


def test_canonical_is_none_for_unjudgeable_values() -> None:
    assert canonical(U, "ftp://x/y") is None
