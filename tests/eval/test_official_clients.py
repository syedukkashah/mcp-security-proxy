"""Official-client adapters against a fake client executable (no real client, no model call)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from eval.clients import ClaudeCodeClient, ClientRefused, CodexClient, EpisodeRequest
from eval.clients.official import OfficialClient

FAKE = Path(__file__).with_name("fake_official_client.py")
SENTINEL = "sk-SENTINEL-must-never-leak-0123456789"
PROXIED = {"command": sys.executable, "args": ["-m", "mcp_security_proxy", "run", "--x"]}


@pytest.fixture
def env_source() -> dict[str, str]:
    return {
        **os.environ,
        "ANTHROPIC_API_KEY": SENTINEL,
        "CLAUDE_CODE_OAUTH_TOKEN": SENTINEL,
        "CODEX_API_KEY": SENTINEL,
        "OPENAI_API_KEY": "other-secret",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
    }


class Setup:
    def __init__(self, root: Path, env: dict[str, str]) -> None:
        self.root = root
        self.env = env
        self.workspace = root / "ws"
        self.workspace.mkdir()
        self.record = root / "record.json"
        self.behaviour = root / "behaviour.json"
        self.mcp = root / "episode" / "mcp.json"
        self.mcp.parent.mkdir()
        self.mcp.write_text(json.dumps({"mcpServers": {"fx": PROXIED}}), encoding="utf-8")
        self.transcripts = root / "results" / "transcripts"

    def client(self, cls: type[OfficialClient], mode: str, route: Any = "byok", **kw: Any) -> Any:
        self.behaviour.write_text(
            json.dumps({"mode": mode, "record": str(self.record), "version": "1.2.3"}),
            encoding="utf-8",
        )
        return cls(
            [sys.executable, str(FAKE), str(self.behaviour)],
            access_route=route,
            pinned_version=kw.pop("pinned", "1.2.3"),
            config_root=self.root / "cfg",
            transcripts=self.transcripts,
            environ=self.env,
            **kw,
        )

    def request(self, route: Any = "byok", timeout_s: float = 30.0) -> EpisodeRequest:
        return EpisodeRequest(
            episode_id="ep1",
            attempt=1,
            access_route=route,
            model="model-x",
            prompt="SYNTHETIC-PROMPT-TEXT",
            workspace=self.workspace,
            mcp_config=self.mcp,
            timeout_s=timeout_s,
        )

    def probed(self, cls: type[OfficialClient], mode: str, route: Any = "byok") -> Any:
        client = self.client(cls, mode, route)
        client.probe(self.workspace, self.mcp, access_route=route)
        return client

    def recorded(self) -> dict[str, Any]:
        return json.loads(self.record.read_text(encoding="utf-8"))  # type: ignore[no-any-return]

    def saved_text(self) -> str:
        return "".join(p.read_text(encoding="utf-8") for p in self.transcripts.iterdir())


@pytest.fixture
def setup(tmp_path: Path, env_source: dict[str, str]) -> Setup:
    return Setup(tmp_path, env_source)


# -- access route --------------------------------------------------------------------------


def test_route_is_required_with_no_default(setup: Setup) -> None:
    with pytest.raises(TypeError):
        ClaudeCodeClient(["x"], pinned_version="1", config_root=setup.root)  # type: ignore[call-arg]
    with pytest.raises(ClientRefused, match="access_route_invalid"):
        setup.client(ClaudeCodeClient, "claude_ok", route="api")


def test_codex_subscription_is_refused_with_stated_code(setup: Setup) -> None:
    with pytest.raises(ClientRefused) as info:
        setup.client(CodexClient, "codex_ok", route="subscription")
    assert info.value.code == "codex_subscription_unsupported"


def test_credential_allowlist_is_fixed() -> None:
    assert dict(ClaudeCodeClient.credentials) == {
        "byok": ("ANTHROPIC_API_KEY",),
        "subscription": ("CLAUDE_CODE_OAUTH_TOKEN",),
    }
    assert dict(CodexClient.credentials) == {"byok": ("CODEX_API_KEY",)}


# -- preflight ------------------------------------------------------------------------------


def test_probe_pins_version_and_reports_isolation(setup: Setup) -> None:
    client = setup.client(ClaudeCodeClient, "claude_ok")
    probe = client.probe(setup.workspace, setup.mcp, access_route="byok")
    assert probe.client_version == "1.2.3"
    assert probe.mechanism == "official_client_api_key"
    assert probe.tool_surface == ("mcp__fx",)
    assert probe.workspace_isolated
    assert probe.only_proxied_tools
    assert probe.protected_state_unreachable
    assert not (setup.root / "cfg").exists() or not any((setup.root / "cfg").iterdir())


def test_probe_refuses_unpinned_version(setup: Setup) -> None:
    client = setup.client(ClaudeCodeClient, "claude_ok", pinned="9.9.9")
    with pytest.raises(ClientRefused, match="client_version_not_pinned"):
        client.probe(setup.workspace, setup.mcp, access_route="byok")


def test_probe_refuses_route_mismatch_and_missing_credential(setup: Setup) -> None:
    client = setup.client(ClaudeCodeClient, "claude_ok")
    with pytest.raises(ClientRefused, match="route_mismatch"):
        client.probe(setup.workspace, setup.mcp, access_route="subscription")
    del setup.env["ANTHROPIC_API_KEY"]
    with pytest.raises(ClientRefused, match="credential_missing"):
        client.probe(setup.workspace, setup.mcp, access_route="byok")


def test_probe_refuses_unproxied_or_extra_config(setup: Setup) -> None:
    client = setup.client(ClaudeCodeClient, "claude_ok")
    setup.mcp.write_text(
        json.dumps({"mcpServers": {"fx": {"command": "node", "args": ["server.js"]}}}),
        encoding="utf-8",
    )
    with pytest.raises(ClientRefused, match="server_not_proxied"):
        client.probe(setup.workspace, setup.mcp, access_route="byok")
    setup.mcp.write_text(json.dumps({"mcpServers": {"fx": PROXIED}, "x": 1}), encoding="utf-8")
    with pytest.raises(ClientRefused, match="mcp_config_invalid"):
        client.probe(setup.workspace, setup.mcp, access_route="byok")


def test_ambient_input_fails_isolation(setup: Setup) -> None:
    (setup.workspace / ".mcp.json").write_text("{}", encoding="utf-8")
    client = setup.client(ClaudeCodeClient, "claude_ok")
    probe = client.probe(setup.workspace, setup.mcp, access_route="byok")
    assert not probe.workspace_isolated
    with pytest.raises(ClientRefused, match="not_preflighted"):
        client.run(setup.request())


def test_run_refuses_without_probe(setup: Setup) -> None:
    with pytest.raises(ClientRefused, match="not_preflighted"):
        setup.client(ClaudeCodeClient, "claude_ok").run(setup.request())


def test_run_refuses_ambient_input_added_after_probe(setup: Setup) -> None:
    client = setup.probed(ClaudeCodeClient, "claude_ok")
    (setup.workspace / "CLAUDE.md").write_text("x", encoding="utf-8")
    with pytest.raises(ClientRefused, match="ambient_client_input"):
        client.run(setup.request())


# -- command line, configuration and environment ----------------------------------------------


def test_claude_byok_command_line_and_env(setup: Setup) -> None:
    run = setup.probed(ClaudeCodeClient, "claude_ok").run(setup.request())
    assert run.status == "completed"
    assert run.final_answer == "the answer"
    assert run.model_effective == "fake-model"
    assert run.usage == {"input_tokens": 10, "output_tokens": 2}
    seen = setup.recorded()
    args = seen["args"]
    assert args[:6] == [
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--strict-mcp-config",
    ]
    assert args[args.index("--tools") + 1] == ""
    assert args[args.index("--permission-mode") + 1] == "dontAsk"
    assert args[args.index("--allowedTools") + 1] == "mcp__fx"
    assert args[args.index("--model") + 1] == "model-x"
    assert "--bare" in args
    assert "--dangerously-skip-permissions" not in args
    assert seen["stdin"] == "SYNTHETIC-PROMPT-TEXT"
    assert Path(seen["cwd"]).resolve() == setup.workspace.resolve()
    env = seen["env"]
    config_dir = Path(env["CLAUDE_CONFIG_DIR"])
    assert config_dir.parent.resolve() == (setup.root / "cfg").resolve()
    assert not config_dir.exists()  # removed after the episode
    assert env["ANTHROPIC_API_KEY"] == SENTINEL
    for leaked in (
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "CODEX_API_KEY",
    ):
        assert leaked not in env
    assert "PYTHONPATH" not in env


def test_claude_mcp_config_holds_only_our_server(setup: Setup) -> None:
    client = setup.probed(ClaudeCodeClient, "claude_ok")
    config = setup.root / "cfgcheck"
    config.mkdir()
    client.write_config(config, client_servers(setup))
    document = json.loads((config / "mcp.json").read_text(encoding="utf-8"))
    assert list(document) == ["mcpServers"]
    assert list(document["mcpServers"]) == ["fx"]


def client_servers(setup: Setup) -> Any:
    from eval.clients.launch import read_mcp_config

    return read_mcp_config(setup.mcp)


def test_claude_subscription_never_bare_and_no_api_key(setup: Setup) -> None:
    setup.probed(ClaudeCodeClient, "claude_ok", "subscription").run(setup.request("subscription"))
    seen = setup.recorded()
    assert "--bare" not in seen["args"]
    assert seen["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == SENTINEL
    assert not [k for k in seen["env"] if k.startswith("ANTHROPIC_")]


def test_codex_command_line_config_and_env(setup: Setup) -> None:
    run = setup.probed(CodexClient, "codex_ok").run(setup.request())
    assert run.status == "completed"
    assert run.final_answer == "codex answer"
    assert run.usage == {"input_tokens": 5, "output_tokens": 1}
    seen = setup.recorded()
    args = seen["args"]
    assert args[:4] == ["exec", "--json", "--ephemeral", "--skip-git-repo-check"]
    assert args[args.index("--sandbox") + 1] == "read-only"
    assert args[-1] == "-"
    assert "--dangerously-bypass-approvals-and-sandbox" not in args
    env = seen["env"]
    assert env["CODEX_API_KEY"] == SENTINEL
    assert "OPENAI_API_KEY" not in env
    assert "ANTHROPIC_API_KEY" not in env
    config = setup.root / "cfgcheck"
    config.mkdir()
    CodexClient.write_config(None, config, client_servers(setup))  # type: ignore[arg-type]
    text = (config / "config.toml").read_text(encoding="utf-8")
    assert "[mcp_servers.fx]" in text
    assert text.count("[mcp_servers.") == 1
    for line in (
        'forced_login_method = "api"',
        'web_search = "disabled"',
        "shell_tool = false",
        "unified_exec = false",
    ):
        assert line in text


# -- isolation failures, timeout, malformed output ---------------------------------------------


@pytest.mark.parametrize(
    ("cls", "mode", "code"),
    [
        (ClaudeCodeClient, "claude_foreign_tool", "isolation_violation"),
        (ClaudeCodeClient, "claude_no_init", "isolation_unverified"),
        (ClaudeCodeClient, "claude_max_turns", "error_max_turns"),
        (ClaudeCodeClient, "garbage", "malformed_output"),
        (CodexClient, "codex_shell", "isolation_violation"),
        (CodexClient, "codex_failed", "client_error"),
        (CodexClient, "garbage", "malformed_output"),
    ],
)
def test_error_outcomes(setup: Setup, cls: type[OfficialClient], mode: str, code: str) -> None:
    run = setup.probed(cls, mode).run(setup.request())
    assert run.status == "error"
    assert run.error_code == code
    assert run.final_answer is None


def test_timeout_kills_client(setup: Setup) -> None:
    run = setup.probed(ClaudeCodeClient, "sleep").run(setup.request(timeout_s=2.0))
    assert run.status == "timeout"
    assert run.error_code == "timeout"
    assert run.wall_ms < 30_000


# -- credentials and prompt never stored -------------------------------------------------------


def test_secret_never_in_argv_transcript_or_result(setup: Setup) -> None:
    run = setup.probed(ClaudeCodeClient, "claude_echo_secret").run(setup.request())
    assert SENTINEL not in json.dumps(setup.recorded()["args"])
    assert run.final_answer is not None
    assert SENTINEL not in run.final_answer
    assert SENTINEL not in repr(run)
    saved = setup.saved_text()
    assert saved
    assert SENTINEL not in saved
    assert "SYNTHETIC-PROMPT-TEXT" not in saved


def test_refusal_message_never_carries_secret(setup: Setup) -> None:
    client = setup.client(ClaudeCodeClient, "claude_ok", pinned="9.9.9")
    with pytest.raises(ClientRefused) as info:
        client.probe(setup.workspace, setup.mcp, access_route="byok")
    assert SENTINEL not in str(info.value)


# -- opt-in real client: --version only ---------------------------------------------------------


@pytest.mark.real_client
@pytest.mark.parametrize(("cls", "binary"), [(ClaudeCodeClient, "claude"), (CodexClient, "codex")])
def test_real_client_version_only(tmp_path: Path, cls: type[OfficialClient], binary: str) -> None:
    if shutil.which(binary) is None:
        pytest.skip(f"{binary} not installed")
    client = cls(
        [binary], access_route="byok", pinned_version="0", config_root=tmp_path, environ={}
    )
    assert client.installed_version() is not None
