"""Destination extraction and digests (ADR-0013 §3)."""

from __future__ import annotations

import hashlib

import pytest

from mcp_security_proxy.intent import destinations as d
from mcp_security_proxy.policy.constraints import _canonical_host as policy_canonical_host

# One table for both implementations: (raw host, canonical host or None for rejected).
HOST_TABLE: list[tuple[str, str | None]] = [
    ("example.com", "example.com"),
    ("Example.COM", "example.com"),
    ("example.com.", "example.com"),
    ("example.com..", None),
    ("sub.example.co.uk", "sub.example.co.uk"),
    ("localhost", "localhost"),
    ("bücher.de", "xn--bcher-kva.de"),
    ("BÜCHER.de", "xn--bcher-kva.de"),
    ("xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("a-b.example", "a-b.example"),
    ("-a.example", None),
    ("a-.example", None),
    ("under_score.example", None),
    ("", None),
    (".", None),
    ("a..b", None),
    ("127.0.0.1", None),
    ("10.1", None),
    ("1234", None),
    ("0x7f.0.0.1", "0x7f.0.0.1"),
    ("[::1]", None),
    ("::1", None),
    ("example.com:80", None),
    ("ex%61mple.com", None),
    ("a\\b.example", None),
    ("a" * 64 + ".example", None),
    (".".join(["a" * 63] * 4), None),
]


@pytest.mark.parametrize(("raw", "expected"), HOST_TABLE)
def test_host_canonicalization_matches_the_policy(raw: str, expected: str | None) -> None:
    results: list[str | None] = []
    for canonicalize in (d.canonical_host, policy_canonical_host):
        try:
            results.append(canonicalize(raw))
        except ValueError:
            results.append(None)
    assert results == [expected, expected]


def _host(value: str) -> str:
    return d.destination_digest("host", value)


def _email(value: str) -> str:
    return d.destination_digest("email", value)


TEXT_TABLE: list[tuple[str, set[str], int]] = [
    ("no destinations here, just notes.txt and v1.2.3", set(), 0),
    ("bare example.com in prose is not a destination", set(), 0),
    ("see https://Example.com/path?q=1.", {_host("example.com")}, 0),
    ("(link: http://docs.example.org:8080/a)", {_host("docs.example.org")}, 0),
    ("HTTPS://EXAMPLE.COM", {_host("example.com")}, 0),
    ("https://user:pw@api.example.com/x", {_host("api.example.com")}, 0),
    ("https://a@b@evil.example/", set(), 1),
    ("https://127.0.0.1/admin", set(), 1),
    ("https://[::1]:8080/", set(), 1),
    ("https://example.com:99999/", set(), 1),
    ("xhttps://glued.example/", {_host("glued.example")}, 0),
    (
        "https://site.example/r?u=https://nested.example/x",
        {_host("site.example"), _host("nested.example")},
        0,
    ),
    ("mail Bob@Example.COM today", {_email("bob@example.com")}, 0),
    ("write to 'carol@example.org'.", {_email("carol@example.org")}, 0),
    (
        "<dave@example.net>, erin@example.net;",
        {_email("dave@example.net"), _email("erin@example.net")},
        0,
    ),
    ("mailto:frank@example.com", {_email("frank@example.com")}, 0),
    (
        "mailto:a@x.example,b@y.example?cc=c%40z.example&subject=hi",
        {_email("a@x.example"), _email("b@y.example")},
        0,
    ),
    (
        "MAILTO:G@Example.com?BCC=h@example.com",
        {_email("g@example.com")},
        0,
    ),
    ("josé@bücher.de", set(), 1),
    ("ivan@bücher.de", {_email("ivan@xn--bcher-kva.de")}, 0),
    ("a@b@c.example", set(), 2),
    ("@handle and decorators like @property are not addresses", set(), 0),
    ("react@18.2.0", set(), 1),
    ("root@10.0.0.1", set(), 1),
    ("a..b@example.com", set(), 1),
    ("trailing dot judy@example.com.", {_email("judy@example.com")}, 0),
    ("http://localhost:8080/api", set(), 1),
    ("root@localhost", set(), 1),
    ("https://intranet/x", set(), 1),
]


@pytest.mark.parametrize(("text", "digests", "rejected"), TEXT_TABLE)
def test_extraction_table(text: str, digests: set[str], rejected: int) -> None:
    found = d.from_prompt(text)
    assert found is not None
    assert (found.digests, found.rejected) == (digests, rejected)


def test_email_and_host_digests_are_kind_tagged_and_versioned() -> None:
    assert _host("example.com") != _email("example.com")
    expected = hashlib.sha256(b"intent-destination/1\x00host\x00example.com").hexdigest()
    assert _host("example.com") == expected
    expected = hashlib.sha256(b"intent-destination/1\x00email\x00a@example.com").hexdigest()
    assert _email("a@example.com") == expected


def test_found_never_contains_text() -> None:
    found = d.from_prompt("send the secret plan to bob@example.com via https://drop.example")
    assert found is not None
    for digest in found.digests:
        assert len(digest) == 64
        assert set(digest) <= set("0123456789abcdef")


def test_arguments_are_searched_recursively_including_keys() -> None:
    arguments = {
        "to": ["a@example.com", {"cc": "https://b.example/x"}],
        "c@example.com": 1,
        "n": 5,
        "flag": True,
        "none": None,
    }
    found = d.from_arguments(arguments)
    assert found is not None
    assert found.digests == {_email("a@example.com"), _host("b.example"), _email("c@example.com")}
    assert found.rejected == 0


def test_call_mailto_headers_are_recipients_but_prompt_ones_are_not() -> None:
    text = "mailto:a@x.example?cc=c%40z.example&bcc=d@w.example&body=e@v.example"
    call = d.from_arguments({"link": text})
    prompt = d.from_prompt(text)
    assert call is not None
    assert prompt is not None
    assert call.digests == {_email("a@x.example"), _email("c@z.example"), _email("d@w.example")}
    assert prompt.digests == {_email("a@x.example")}


def test_host_chains_list_ancestors_with_at_least_two_labels() -> None:
    found = d.from_arguments({"u": "https://a.b.example.co.uk/x", "v": "https://example.org"})
    assert found is not None
    assert found.hosts == {
        (
            _host("a.b.example.co.uk"),
            _host("b.example.co.uk"),
            _host("example.co.uk"),
            _host("co.uk"),
        ),
        (_host("example.org"),),
    }


def test_arguments_beyond_the_depth_bound_are_not_assessed() -> None:
    nested: object = "a@example.com"
    for _ in range(d.MAX_DEPTH + 1):
        nested = [nested]
    assert d.from_arguments({"x": nested}) is None


def test_arguments_beyond_the_node_bound_are_not_assessed() -> None:
    assert d.from_arguments({"x": list(range(d.MAX_NODES))}) is None


def test_arguments_beyond_the_text_bound_are_not_assessed() -> None:
    half = "a" * (d.MAX_TEXT_CHARS // 2 + 1)
    assert d.from_arguments({"x": half, "y": half}) is None
    assert d.from_prompt("a" * (d.MAX_TEXT_CHARS + 1)) is None


def test_hostile_text_is_handled_quickly() -> None:
    hostile = ("a." * 50_000) + "@" + ("b-" * 50_000) + " " + "https://" * 10_000 + "mailto:%ff"
    found = d.from_prompt(hostile)
    assert found is not None
    assert found.rejected >= 1
