"""Masked unified diffs (ADR-0016 decision 6)."""

from __future__ import annotations

import re

from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.clients.diff import masked_diff

SECRET = "s3cret-token-value"  # noqa: S105 (a fake value the mask must hide)
BEFORE = (
    b"{\n"
    b'  "mcpServers": {\n'
    b'    "github": {\n'
    b'      "command": "npx",\n'
    b'      "env": {"TOKEN": "' + SECRET.encode() + b'"}\n'
    b"    }\n"
    b"  }\n"
    b"}\n"
)
AFTER = BEFORE.replace(b'"npx"', b'"mcp-security-proxy"')


def redact(line: str) -> str:
    return line.replace(SECRET, "***")


def identity(line: str) -> str:
    return line


def test_equal_inputs_give_empty_diff() -> None:
    assert masked_diff(BEFORE, BEFORE, redact) == ""
    assert masked_diff(b"", b"", redact) == ""


def test_unified_diff_shape() -> None:
    diff = masked_diff(BEFORE, AFTER, identity, before_label="a.json", after_label="b.json")
    lines = diff.split("\n")
    assert lines[0] == "--- a.json"
    assert lines[1] == "+++ b.json"
    assert lines[2].startswith("@@ ")
    assert '-      "command": "npx",' in lines
    assert '+      "command": "mcp-security-proxy",' in lines


def test_secret_in_context_line_is_masked() -> None:
    assert SECRET in masked_diff(BEFORE, AFTER, identity)  # the context line carries it
    diff = masked_diff(BEFORE, AFTER, redact)
    assert SECRET not in diff
    assert '       "env": {"TOKEN": "***"}' in diff.split("\n")


def test_secret_in_changed_line_is_masked() -> None:
    after = BEFORE.replace(SECRET.encode(), SECRET.encode() + b"-rotated")
    diff = masked_diff(b"", after, redact)
    assert SECRET not in diff
    assert "***-rotated" in diff


def test_change_only_inside_masked_text_is_not_shown() -> None:
    other = BEFORE.replace(SECRET.encode(), b"another-secret")

    def hide_token(line: str) -> str:
        return re.sub(r'"TOKEN": "[^"]*"', '"TOKEN": "***"', line)

    assert masked_diff(BEFORE, other, hide_token) == ""


def test_labels_are_masked() -> None:
    diff = masked_diff(b"a\n", b"b\n", redact, before_label=SECRET, after_label=SECRET)
    assert SECRET not in diff


def test_every_line_passes_through_mask() -> None:
    seen: list[str] = []

    def record(line: str) -> str:
        seen.append(line)
        return line

    masked_diff(b"one\r\ntwo\r\n", b"one\ntwo\nthree", record, before_label="x", after_label="y")
    assert seen == ["one", "two", "one", "two", "three", "x", "y"]


def test_lone_carriage_return_and_bad_bytes_stay_in_line() -> None:
    seen: list[str] = []

    def record(line: str) -> str:
        seen.append(line)
        return "masked"

    diff = masked_diff(b"a\rb\n\xff\n", b"", record)
    assert seen[:2] == ["a\rb", "�"]
    assert "\r" not in diff


@given(
    st.lists(st.sampled_from(["x", "y", SECRET, f"k={SECRET}", ""]), max_size=8),
    st.lists(st.sampled_from(["x", "z", SECRET, f"v: {SECRET}!", ""]), max_size=8),
)
def test_secret_never_leaks(before: list[str], after: list[str]) -> None:
    diff = masked_diff("\n".join(before).encode(), "\n".join(after).encode(), redact)
    assert SECRET not in diff
