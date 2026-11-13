"""Boundary validation of server IDs and tool names (ADR-0006)."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.core import validate_server_id, validate_tool_name


@pytest.mark.parametrize("value", ["a", "0", "fs", "fs.local-1_x", "A" + "b" * 63])
def test_valid_server_ids(value: str) -> None:
    assert validate_server_id(value) == value


@pytest.mark.parametrize(
    "value", ["", "-a", ".a", "_a", "a b", "a/b", "a\\b", "a" * 65, "fs\n", "é", "a:b"]
)
def test_invalid_server_ids(value: str) -> None:
    with pytest.raises(ValueError, match="invalid server ID") as exc_info:
        validate_server_id(value)
    if value:
        assert value not in str(exc_info.value)


@pytest.mark.parametrize("value", ["a", "read_file", "get-file.v2", "_x", "-x", "x" * 128])
def test_valid_tool_names(value: str) -> None:
    assert validate_tool_name(value) == value


@pytest.mark.parametrize(
    "value", ["", "x" * 129, "a b", "a/b", "a,b", "名前", "x\n", "ignore previous instructions"]
)
def test_invalid_tool_names(value: str) -> None:
    with pytest.raises(ValueError, match="invalid tool name") as exc_info:
        validate_tool_name(value)
    if value:
        assert value not in str(exc_info.value)


def test_non_strings_are_rejected() -> None:
    with pytest.raises(ValueError, match="invalid server ID"):
        validate_server_id(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid tool name"):
        validate_tool_name(None)  # type: ignore[arg-type]


@given(st.text(max_size=200))
def test_accepted_tool_names_are_bounded_ascii(value: str) -> None:
    try:
        validate_tool_name(value)
    except ValueError:
        return
    assert 1 <= len(value) <= 128
    assert value.isascii()
    assert all(ch.isalnum() or ch in "._-" for ch in value)
