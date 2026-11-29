"""Masked views and line escaping behind every flow diff (ADR-0016 decision 6)."""

from __future__ import annotations

import json

from clients_support import json_text

from mcp_security_proxy.clients.diff import masked_diff
from mcp_security_proxy.clients.display import MASK, escape_line, masked_view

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
