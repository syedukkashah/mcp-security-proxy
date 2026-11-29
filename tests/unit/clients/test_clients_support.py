"""The fixture builders in ``clients_support`` write the formats the clients use."""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

import pytest
from clients_support import (
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    gemini_settings_text,
    http_server,
    stdio_server,
    toml_string,
)

WINDOWS_COMMAND = r"C:\Program Files\nodejs\npx.cmd"


def _strip_line_comments(text: str) -> str:
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("//"))


def test_entry_shapes() -> None:
    assert stdio_server("npx", ["-y", "pkg"], {"TOKEN": "t"}) == {
        "type": "stdio",
        "command": "npx",
        "args": ["-y", "pkg"],
        "env": {"TOKEN": "t"},
    }
    assert stdio_server("srv") == {"type": "stdio", "command": "srv", "args": [], "env": {}}
    assert http_server("https://example.test/mcp") == {
        "type": "http",
        "url": "https://example.test/mcp",
    }


# --- Claude Code -------------------------------------------------------------------------------


def test_claude_files_and_scopes(tmp_path: Path) -> None:
    fixture = claude_code_fixture(
        tmp_path,
        user_servers={
            "u": stdio_server("user-cmd", ["a"], {"K": "v"}),
            "r": http_server("https://x"),
        },
        local_servers={"l": stdio_server("local-cmd")},
        project_servers={"p": stdio_server("proj-cmd")},
        other_projects={"/elsewhere": {"o": stdio_server("other")}},
    )
    user = json.loads(fixture.user_file.read_text(encoding="utf-8"))
    assert user["mcpServers"]["u"] == stdio_server("user-cmd", ["a"], {"K": "v"})
    assert user["mcpServers"]["r"] == http_server("https://x")
    assert user["projects"][fixture.project_key]["mcpServers"] == {"l": stdio_server("local-cmd")}
    assert user["projects"]["/elsewhere"]["mcpServers"]["o"]["command"] == "other"
    project = json.loads(fixture.project_file.read_text(encoding="utf-8"))
    assert project == {"mcpServers": {"p": stdio_server("proj-cmd")}}
    assert fixture.user_file == fixture.home / ".claude.json"
    assert fixture.project_file == fixture.project / ".mcp.json"


def test_claude_project_key_uses_forward_slashes(tmp_path: Path) -> None:
    fixture = claude_code_fixture(tmp_path, local_servers={"l": stdio_server("c")})
    assert "\\" not in fixture.project_key
    assert fixture.project_key == fixture.project.as_posix()
    assert (
        fixture.project_key in json.loads(fixture.user_file.read_text(encoding="utf-8"))["projects"]
    )


def test_claude_json_style(tmp_path: Path) -> None:
    fixture = claude_code_fixture(
        tmp_path,
        user_servers={"caf\u00e9": stdio_server("cmd", ["--name", "na\u00efve \u2603"])},
        project_servers={"p": stdio_server("c")},
    )
    for path in (fixture.user_file, fixture.project_file):
        raw = path.read_bytes()
        assert b"\r" not in raw
        assert not raw.endswith(b"\n")
        assert raw.startswith(b"{\n  ")
    raw_user = fixture.user_file.read_bytes()
    assert "caf\u00e9".encode() in raw_user
    assert b"\\u" not in raw_user


def test_claude_env_and_config_dir(tmp_path: Path) -> None:
    plain = claude_code_fixture(tmp_path / "a", user_servers={})
    assert plain.env["HOME"] == plain.env["USERPROFILE"] == str(plain.home)
    assert "CLAUDE_CONFIG_DIR" not in plain.env
    moved = claude_code_fixture(tmp_path / "b", user_servers={}, config_dir=True)
    assert moved.user_file == Path(moved.env["CLAUDE_CONFIG_DIR"]) / ".claude.json"
    assert moved.user_file.is_file()


def test_claude_no_project_file_unless_asked(tmp_path: Path) -> None:
    fixture = claude_code_fixture(tmp_path, user_servers={"u": stdio_server("c")})
    assert not fixture.project_file.exists()


# --- Codex -------------------------------------------------------------------------------------


def test_codex_servers_trust_and_project_file(tmp_path: Path) -> None:
    fixture = codex_fixture(
        tmp_path,
        user_servers={
            "docs": {
                "command": WINDOWS_COMMAND,
                "args": ["-y", r"C:\tools\srv.js"],
                "env": {"P": r"C:\x"},
            },
            "remote": {"url": "https://example.test/mcp"},
        },
        project_servers={"proj": {"command": "proj-cmd", "args": []}},
    )
    text = fixture.user_file.read_text(encoding="utf-8")
    assert f"command = '{WINDOWS_COMMAND}'" in text  # literal string: backslashes not doubled
    assert "[mcp_servers.docs.env]" in text
    data = tomllib.loads(text)
    docs = data["mcp_servers"]["docs"]
    assert docs["command"] == WINDOWS_COMMAND
    assert docs["args"] == ["-y", r"C:\tools\srv.js"]
    assert docs["env"] == {"P": r"C:\x"}
    assert data["mcp_servers"]["remote"] == {"url": "https://example.test/mcp"}
    assert data["projects"][str(fixture.project)] == {"trust_level": "trusted"}
    assert f"[projects.'{fixture.project}']" in text
    project = tomllib.loads(fixture.project_file.read_text(encoding="utf-8"))
    assert project["mcp_servers"]["proj"]["command"] == "proj-cmd"
    assert fixture.project_file == fixture.project / ".codex" / "config.toml"
    assert fixture.user_file == fixture.codex_home / "config.toml"
    assert fixture.env["CODEX_HOME"] == str(fixture.codex_home)


def test_codex_untrusted_project_and_no_project_file(tmp_path: Path) -> None:
    fixture = codex_fixture(
        tmp_path, user_servers={"s": {"command": "c", "args": []}}, trust_project=False
    )
    assert "projects" not in tomllib.loads(fixture.user_file.read_text(encoding="utf-8"))
    assert not fixture.project_file.exists()


def test_codex_non_ascii_and_quoting(tmp_path: Path) -> None:
    fixture = codex_fixture(
        tmp_path,
        user_servers={"odd name": {"command": "it's", "args": ["na\u00efve", "a\nb"]}},
        trust_project=False,
    )
    data = tomllib.loads(fixture.user_file.read_text(encoding="utf-8"))
    server = data["mcp_servers"]["odd name"]
    assert server["command"] == "it's"
    assert server["args"] == ["na\u00efve", "a\nb"]
    assert b"\r" not in fixture.user_file.read_bytes()


@pytest.mark.parametrize("value", [r"C:\a\b", "plain", "it's", 'say "hi"', "tab\there"])
def test_toml_string_round_trips(value: str) -> None:
    assert tomllib.loads(f"v = {toml_string(value)}")["v"] == value


# --- Gemini ------------------------------------------------------------------------------------


def test_gemini_three_levels(tmp_path: Path) -> None:
    fixture = gemini_fixture(
        tmp_path,
        user_servers={"u": {"command": "user-cmd", "args": ["x"], "env": {"K": "v"}}},
        project_servers={"p": {"httpUrl": "https://example.test/mcp"}},
        system_servers={"s": {"command": "sys-cmd"}},
    )
    assert fixture.user_file == fixture.home / ".gemini" / "settings.json"
    assert fixture.project_file == fixture.project / ".gemini" / "settings.json"
    assert json.loads(fixture.user_file.read_text(encoding="utf-8"))["mcpServers"]["u"]["env"] == {
        "K": "v"
    }
    assert json.loads(fixture.project_file.read_text(encoding="utf-8"))["mcpServers"]["p"] == {
        "httpUrl": "https://example.test/mcp"
    }
    assert json.loads(fixture.system_file.read_text(encoding="utf-8"))["mcpServers"]["s"] == {
        "command": "sys-cmd"
    }
    assert fixture.env["GEMINI_CLI_HOME"] == str(fixture.home)
    assert fixture.env["GEMINI_CLI_SYSTEM_SETTINGS_PATH"] == str(fixture.system_file)
    assert "GEMINI_CLI_SYSTEM_DEFAULTS_PATH" in fixture.env
    assert not fixture.system_file.parent.joinpath("system-defaults.json").exists()


def test_gemini_only_requested_files_exist(tmp_path: Path) -> None:
    fixture = gemini_fixture(tmp_path, user_servers={})
    assert fixture.user_file.is_file()
    assert not fixture.project_file.exists()
    assert not fixture.system_file.exists()


def test_gemini_comments(tmp_path: Path) -> None:
    fixture = gemini_fixture(
        tmp_path, user_servers={"u": {"command": "c", "args": ["\u00e9"]}}, comments=True
    )
    text = fixture.user_file.read_text(encoding="utf-8")
    assert text.startswith("// ")
    assert "\n  // MCP servers\n" in text
    with pytest.raises(json.JSONDecodeError):
        json.loads(text)
    assert json.loads(_strip_line_comments(text))["mcpServers"]["u"]["args"] == ["\u00e9"]


def test_gemini_text_has_no_trailing_newline_and_is_lf() -> None:
    for comments in (False, True):
        text = gemini_settings_text({"u": {"command": "c"}}, comments=comments)
        assert not text.endswith("\n")
        assert "\r" not in text


def test_builders_stay_under_the_given_root(tmp_path: Path) -> None:
    root = tmp_path / "r"
    fixtures = [
        claude_code_fixture(root, user_servers={}),
        codex_fixture(root, user_servers={}),
        gemini_fixture(root, user_servers={}),
    ]
    for fixture in fixtures:
        for value in fixture.env.values():
            assert os.path.commonpath([root, value]) == str(root)
