"""Masked views and line escaping behind every flow diff (ADR-0016 decision 6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from clients_fakes import FakePrompter
from clients_support import claude_code_fixture, codex_fixture, json_text, stdio_server
from test_flow_support import make_context, merged

from mcp_security_proxy.clients.diff import masked_diff
from mcp_security_proxy.clients.display import MASK, escape_line, masked_view
from mcp_security_proxy.clients.flow import EXIT_OK, discover, protect

SECRETS = ("env-value-1", "opt-value-2", "url-pass-3", "query-4", "header-5", "top-6", "note-7")


def _json_config(command: str = "npx") -> bytes:
    data = {
        "oauthAccount": {"token": "top-6"},
        "mcpServers": {
            "gh": {
                "type": "stdio",
                "command": command,
                "args": ["--api-key", "opt-value-2", "https://me:url-pass-3@h.test/?q=query-4"],
                "env": {"GITHUB_TOKEN": "env-value-1"},
                "cwd": "/work",
            },
            "remote": {"type": "http", "url": "https://h.test", "headers": {"A": "header-5"}},
        },
    }
    return (json_text(data) + "\n").encode("utf-8")


def test_json_view_masks_every_secret_and_keeps_structure() -> None:
    view = masked_view(_json_config(), toml=False)
    assert view is not None
    text = view.decode("utf-8")
    for secret in SECRETS:
        assert secret not in text
    data = json.loads(text)
    gh = data["mcpServers"]["gh"]
    assert gh["command"] == "npx"
    assert gh["args"][0] == "--api-key"
    assert gh["args"][1] == MASK
    assert gh["env"] == {"GITHUB_TOKEN": MASK}
    assert gh["cwd"] == "/work"
    assert gh["type"] == "stdio"
    assert text.endswith("}\n")


def test_json_view_keeps_crlf_and_bom() -> None:
    raw = b"\xef\xbb\xbf" + _json_config().replace(b"\n", b"\r\n")
    view = masked_view(raw, toml=False)
    assert view is not None
    assert view.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" in view


def test_unparseable_input_has_no_view() -> None:
    assert masked_view(b"{not json", toml=False) is None
    assert masked_view(b"[[[", toml=True) is None
    assert masked_view(b"\xff\xfe", toml=True) is None


def test_toml_view_masks_values_and_comments_keeps_layout() -> None:
    raw = (
        b"# api key is note-7\n"
        b'model = "top-6"  # note-7\n'
        b"\n"
        b"[mcp_servers.gh]\n"
        b'command = "npx" # note-7\n'
        b"args = [\n"
        b'  "--token", # note-7\n'
        b'  "opt-value-2",\n'
        b"]\n"
        b'env = { TOKEN = "env-value-1" }\n'
        b"startup_timeout_sec = 20\n"
        b"\n"
        b"[mcp_servers.gh.env_http_headers]\n"
        b'A = "header-5"\n'
    )
    view = masked_view(raw, toml=True)
    assert view is not None
    text = view.decode("utf-8")
    for secret in SECRETS:
        assert secret not in text
    assert text.count("\n") == raw.decode("utf-8").count("\n")
    assert '"--token", # ***' in text
    assert "startup_timeout_sec = 20" in text


def test_diff_context_lines_never_show_a_secret() -> None:
    before, after = _json_config(), _json_config("/opt/proxy/mcp-security-proxy")
    old, new = masked_view(before, toml=False), masked_view(after, toml=False)
    assert old is not None
    assert new is not None
    diff = masked_diff(old, new, escape_line, context=50)
    assert '+      "command": "/opt/proxy/mcp-security-proxy"' in diff
    for secret in SECRETS:
        assert secret not in diff


def test_escape_line_leaves_only_printable_ascii() -> None:
    hostile = "a\x1b[2J\x07\x7f\x9b\u202e\u00e9\U0001f600\\"
    escaped = escape_line(hostile)
    assert escaped == "a\\u001b[2J\\u0007\\u007f\\u009b\\u202e\\u00e9\\ud83d\\ude00\\"
    assert all(0x20 <= ord(ch) < 0x7F for ch in escaped)


# Argument forms that once leaked through every view (decision 6); "--port 8080" stays readable.
FORM_ARGS = [
    "-e",
    "GITHUB_PERSONAL_ACCESS_TOKEN=leak-01",
    "-e",
    "OTHER=leak-02",
    "API_KEY=leak-03",
    "-H",
    "X-Api-Key: leak-04",
    "--key",
    "leak-05",
    "--private-key=leak-06",
    "--password:leak-07",
    "--session",
    "leak-08",
    "--port",
    "8080",
]
SHELL_ARGS = ["/c", "set TOKEN=leak-09&& npx srv"]
FORM_SECRETS = tuple(f"leak-0{n}" for n in range(1, 10))


def _form_config(command: str) -> bytes:
    servers = {
        "docker": {"command": command, "args": FORM_ARGS},
        "shell": {"command": "cmd", "args": SHELL_ARGS},
    }
    return (json_text({"mcpServers": servers}) + "\n").encode("utf-8")


def test_credential_forms_never_reach_a_diff() -> None:
    old = masked_view(_form_config("docker"), toml=False)
    new = masked_view(_form_config("/opt/proxy/mcp-security-proxy"), toml=False)
    assert old is not None
    assert new is not None
    diff = masked_diff(old, new, escape_line, context=50)
    for secret in FORM_SECRETS:
        assert secret not in diff
    assert '"GITHUB_PERSONAL_ACCESS_TOKEN=***"' in diff
    assert '"--port",' in diff
    assert '"8080"' in diff
    assert '"set TOKEN=***&& npx srv"' in diff


def test_credential_forms_never_reach_dry_run_or_discover(tmp_path: Path) -> None:
    claude = claude_code_fixture(
        tmp_path,
        user_servers={
            "docker": stdio_server("docker", FORM_ARGS),
            "shell": stdio_server("cmd", SHELL_ARGS),
        },
    )
    codex = codex_fixture(
        tmp_path, user_servers={"docker": {"command": "docker", "args": FORM_ARGS}}
    )
    ctx = make_context(tmp_path, merged(claude.env, codex.env), claude.project)
    dry, listing = FakePrompter.scripted([]), FakePrompter()

    assert protect(ctx, dry, dry_run=True) == EXIT_OK
    assert discover(ctx, listing) == EXIT_OK

    for text in (dry.text, listing.text):
        for secret in FORM_SECRETS:
            assert secret not in text
        assert "8080" in text
        assert "npx srv" in text
    assert '"--private-key=***"' in dry.text  # the JSON diff
    assert '"--password:***"' in dry.text  # the TOML diff keeps the same masking


@pytest.mark.parametrize(
    "data",
    [
        {"x": {"type": "leak-10"}},
        {"x": {"type": {"token": "leak-10"}}},
        {"mcpServers": {"s": {"type": {"token": "leak-10"}}}},
        {"mcpServers": {"s": {"timeout": [{"a": "leak-10"}]}}},
    ],
)
def test_setting_keys_show_only_plain_values_inside_an_entry(data: dict[str, object]) -> None:
    view = masked_view((json_text(data) + "\n").encode("utf-8"), toml=False)
    assert view is not None
    assert b"leak-10" not in view


def test_plain_settings_inside_an_entry_stay_readable() -> None:
    data = {"mcpServers": {"s": {"type": "stdio", "cwd": "/w", "enabled_tools": ["t1", "t2"]}}}
    view = masked_view((json_text(data) + "\n").encode("utf-8"), toml=False)
    assert view is not None
    assert json.loads(view)["mcpServers"]["s"] == data["mcpServers"]["s"]


def test_toml_setting_keys_show_only_plain_values_inside_an_entry() -> None:
    raw = (
        b'type = "leak-10"\n'
        b"[other]\n"
        b'cwd = "leak-11"\n'
        b"[mcp_servers.s]\n"
        b'command = "npx"\n'
        b'enabled_tools = ["t1"]\n'
        b"startup_timeout_sec = 20\n"
        b"[mcp_servers.s.trust]\n"
        b'token = "leak-12"\n'
    )
    view = masked_view(raw, toml=True)
    assert view is not None
    text = view.decode("utf-8")
    for secret in ("leak-10", "leak-11", "leak-12"):
        assert secret not in text
    assert 'enabled_tools = ["t1"]' in text
    assert "startup_timeout_sec = 20" in text
    assert 'command = "npx"' in text
