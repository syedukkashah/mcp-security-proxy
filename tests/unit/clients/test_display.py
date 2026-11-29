"""Escaping and masking of the ``discover`` listing (ADR-0016, decision 6; plan 4.6)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from clients_support import claude_code_fixture, codex_fixture, gemini_fixture, stdio_server

from mcp_security_proxy.clients import display
from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.model import ClientId, ConfigDocument, Scope

SECRETS = (
    "ghp_ENVSECRET",
    "urlpass",
    "urluser",
    "qtoken123",
    "fragsecret",
    "flagsecret",
    "nextsecret",
    "bearersecret",
)
HOSTILE = "\x1b]0;pwned\x07\x1b[2J\x9b31m\u202eevil\x7f\x00"
_UNSAFE = re.compile(r"[^\x20-\x7e\n]")


def _read(adapter: object, env: dict[str, str], project: Path | None) -> list[ConfigDocument]:
    found = [
        adapter.read(x)  # type: ignore[attr-defined]
        for x in adapter.locations(env, project)  # type: ignore[attr-defined]
        # Managed files are fixed system paths outside the test root: never read here.
        if x.path.exists() and x.scope is not Scope.MANAGED
    ]
    return adapter.resolve(found)  # type: ignore[attr-defined,no-any-return]


def _hostile_documents(tmp_path: Path) -> list[ConfigDocument]:
    args = [
        "https://urluser:urlpass@example.test/mcp?token=qtoken123&x=1#fragsecret",
        "--api-key=flagsecret",
        "--token",
        "nextsecret",
        "Authorization: Bearer bearersecret",
        HOSTILE,
    ]
    cc = claude_code_fixture(
        tmp_path / "cc",
        project_servers={
            HOSTILE: stdio_server(f"npx{HOSTILE}", args, {"GITHUB_TOKEN": "ghp_ENVSECRET"}),
            "gh": stdio_server("npx", ["gh"]),
        },
        user_servers={"gh": stdio_server("npx", ["gh"])},
    )
    cx = codex_fixture(
        tmp_path / "cx",
        user_servers={"c": {"command": "x", "args": args, "env": {"K": "ghp_ENVSECRET"}}},
    )
    gm = gemini_fixture(
        tmp_path / "gm",
        project_servers={"g": {"command": "x", "args": args, "env": {"K": "ghp_ENVSECRET"}}},
        system_servers={"s": {"command": "sys"}},
        comments=True,
    )
    return (
        _read(ClaudeCodeAdapter(), cc.env, cc.project)
        + _read(CodexAdapter(), cx.env, cx.project)
        + _read(GeminiAdapter(), gm.env, gm.project)
    )


def test_discover_listing_has_no_secret_and_no_unsafe_character(tmp_path: Path) -> None:
    text = display.render_discover(_hostile_documents(tmp_path))
    for secret in SECRETS:
        assert secret not in text, secret
    assert _UNSAFE.search(text) is None
    assert "\\u001b" in text
    assert "\\u202e" in text
    assert "\\u007f" in text
    assert '"GITHUB_TOKEN"=***' in text
    assert "***@example.test" in text
    assert "token=***" in text
    assert "x=***" in text


def test_discover_lists_project_first_with_notices_and_states(tmp_path: Path) -> None:
    text = display.render_discover(_hostile_documents(tmp_path))
    lines = text.splitlines()
    headers = [line for line in lines if not line.startswith(" ")]
    assert headers[0].startswith("claude-code  project")
    assert headers.index(display.client_notice(ClientId.CLAUDE_CODE)) < headers.index(
        next(h for h in headers if h.startswith("codex"))
    )
    assert display.client_notice(ClientId.GEMINI) == headers[-1]
    assert "shadowed: the client does not use this entry" in text
    assert "[not_round_trippable: never written]" in text
    assert "not-supported (not_round_trippable)" in text
    assert "gemini  system" in text
    assert "(read-only)" in text
    assert text.endswith("\n")


def test_empty_listing() -> None:
    assert display.render_discover([]) == "No MCP client configuration files found."


def test_escape_matches_the_prompt_standard() -> None:
    assert display.escape("a\x1b[31mb") == '"a\\u001b[31mb"'
    assert display.escape("\x7f") == '"\\u007f"'
    assert display.escape("\u0085\u2028é") == '"\\u0085\\u2028\\u00e9"'
    assert display.escape(["x"]) == '["x"]'
    with pytest.raises(ValueError, match="JSON"):
        display.escape(float("nan"))


@pytest.mark.parametrize(
    ("arg", "expected"),
    [
        ("plain", "plain"),
        ("https://example.test/path", "https://example.test/path"),
        ("https://u:p@h.test/x", "https://***@h.test/x"),
        ("postgres://user@db/x", "postgres://***@db/x"),
        ("https://h.test/?a=1&b", "https://h.test/?a=***&***"),
        ("https://h.test/x#tok", "https://h.test/x#***"),
        ("--url=https://u:p@h.test", "--url=https://***@h.test"),
        ("--api-key=abc", "--api-key=***"),
        ("--Password=abc", "--Password=***"),
        ("--name=abc", "--name=abc"),
        ("Bearer abc.def", "Bearer ***"),
        ("x https://a:b@h.test y", "x https://***@h.test y"),
    ],
)
def test_mask_arg(arg: str, expected: str) -> None:
    assert display.mask_arg(arg) == expected


def test_mask_args_hides_the_value_after_a_credential_option() -> None:
    assert display.mask_args(["--token", "abc", "--verbose", "x", "--auth-file", "f"]) == [
        "--token",
        "***",
        "--verbose",
        "x",
        "--auth-file",
        "***",
    ]


def test_render_entry_lists_env_names_with_masked_values(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path, user_servers={"gh": stdio_server("npx", ["gh"], {"A": "v1", "B": "v2"})}
    )
    (document,) = [d for d in _read(ClaudeCodeAdapter(), fx.env, None) if d.entries]
    text = display.render_entry(document.entries[0])
    assert 'env: "A"=***, "B"=***' in text
    assert "v1" not in text
    assert "v2" not in text
    assert 'command: "npx"' in text
    assert 'args: ["gh"]' in text
    assert 'settings: {"type":"stdio"}' in text
