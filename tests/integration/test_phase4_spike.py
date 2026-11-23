"""Exercise temporary paths, generated policies and silent observation boundaries."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from mcp_security_proxy.core import IntentSettings
from mcp_security_proxy.policy.loader import load_policy

pytestmark = pytest.mark.integration

_helper_path = Path(__file__).resolve().parents[2] / "scripts/phase4_spike/p4_00s.py"
_helper_spec = importlib.util.spec_from_file_location("phase4_spike_helper", _helper_path)
assert _helper_spec is not None
assert _helper_spec.loader is not None
p4_00s = importlib.util.module_from_spec(_helper_spec)
_helper_spec.loader.exec_module(p4_00s)


@pytest.fixture
def prepared() -> Iterator[Path]:
    root = p4_00s.prepare()
    yield root
    shutil.rmtree(p4_00s.checked_root(str(root)))


def test_all_generated_state_and_config_paths_are_temporary(prepared: Path) -> None:
    assert p4_00s.checked_root(str(prepared)) == prepared.resolve()
    manifest = json.loads((prepared / "manifest.json").read_text())
    for key in (
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "CLAUDE_CONFIG_DIR",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ):
        assert Path(manifest["environment"][key]).parent == prepared
    for key in ("TEMP", "TMP", "TMPDIR"):
        assert Path(manifest["environment"][key]) == prepared / "tmp"
    for scenario in ("form", "terminal", "intent"):
        config = json.loads((prepared / scenario / "mcp.json").read_text())
        proxy = config["mcpServers"]["p4-proxy"]
        for flag in ("--policy", "--events", "--pins", "--inspections"):
            assert Path(proxy["args"][proxy["args"].index(flag) + 1]).parent == prepared / scenario
        assert Path(proxy["env"]["FIXTURE_INVOCATION_LOG"]).parent == prepared / scenario
    load_policy(prepared / "form/policy.toml")
    load_policy(prepared / "terminal/policy.toml")
    # Validate the same policy consumed by the integrated executable.
    data = tomllib.loads((prepared / "intent/policy.toml").read_text())
    assert load_policy(prepared / "intent/policy.toml").intent == IntentSettings.model_validate(
        data["intent"]
    )


def test_inherited_auth_and_client_overrides_are_not_forwarded(
    prepared: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in (
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "CLAUDE_CODE_SESSION_ID",
        "MCP_PROTOCOL_NEGOTIATION",
        "PYTHONPATH",
    ):
        monkeypatch.setenv(key, "private-sentinel")
    env = p4_00s.clean_environment(prepared)
    assert "private-sentinel" not in env.values()


def test_real_platformdirs_resolution_stays_in_temporary_tree(prepared: Path) -> None:
    program = (
        "import pathlib,platformdirs,sys,tempfile; "
        "from mcp_security_proxy.escalation.discovery import default_root; "
        "from mcp_security_proxy.intent.store import default_intent_dir; "
        "r=pathlib.Path(sys.argv[1]); "
        "paths=[default_intent_dir(),platformdirs.user_config_path('mcp-security-proxy'),"
        "default_root(),pathlib.Path(tempfile.gettempdir())]; "
        "sys.exit(0 if all(p.is_relative_to(r) for p in paths) else 1)"
    )
    result = subprocess.run(  # noqa: S603 -- fixed program, no shell or model
        [sys.executable, "-c", program, str(prepared)],
        env=p4_00s.clean_environment(prepared),
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")


@pytest.mark.parametrize("payload", [b"not json", b"{}", b"[]", b"x" * (p4_00s.LIMIT + 1)])
def test_bad_hook_input_is_silent_and_does_not_write(prepared: Path, payload: bytes) -> None:
    result = subprocess.run(  # noqa: S603 -- fixed interpreter/helper argv, no shell
        [sys.executable, str(Path(p4_00s.__file__)), "hook", "--root", str(prepared)],
        input=payload,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")
    assert not (prepared / "observations.jsonl").exists()


def test_hook_records_only_fixed_booleans_and_event(prepared: Path) -> None:
    session = json.loads((prepared / "manifest.json").read_text())["session"]
    payload = {
        "hook_event_name": "Elicitation",
        "session_id": session,
        "message": "PRIVATE-CODE-ABCDEF",
        "prompt": "private@example.invalid",
        "requested_schema": {"secret": "NEVER-SAVE"},
        "transcript_path": "DO-NOT-READ",
        "cwd": "DO-NOT-SAVE",
    }
    result = subprocess.run(  # noqa: S603 -- fixed interpreter/helper argv, no shell
        [sys.executable, str(Path(p4_00s.__file__)), "hook", "--root", str(prepared)],
        input=json.dumps(payload).encode(),
        env=p4_00s.clean_environment(prepared),
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")
    record = json.loads((prepared / "observations.jsonl").read_text())
    assert record == {
        "event": "Elicitation",
        "session_matches_initial": True,
        "prompt_present": True,
        "message_present": True,
        "schema_present": True,
    }
    assert (
        p4_00s.hook_summary({**payload, "session_id": "changed"}, session)[
            "session_matches_initial"
        ]
        is False
    )


def test_observation_file_has_a_fixed_size_bound(prepared: Path) -> None:
    path = prepared / "observations.jsonl"
    path.write_text("x" * 16_384)
    p4_00s.append_summary(prepared, {"event": "UserPromptSubmit"})
    assert path.stat().st_size == 16_384


def test_unprepared_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"direct child|directory name"):
        p4_00s.checked_root(str(tmp_path))


def test_login_rejection_alone_is_not_discovery_proof(
    prepared: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    responses = iter(
        [
            subprocess.CompletedProcess([], 1, '{"loggedIn":false,"authMethod":"none"}'),
            subprocess.CompletedProcess([], 1, "Not logged in"),
        ]
    )
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: next(responses))
    assert p4_00s.probe(prepared, sys.executable, False) == 1


@pytest.fixture
def probe_observations(
    prepared: Path, monkeypatch: pytest.MonkeyPatch
) -> Callable[[list[dict[str, Any]], bool], int]:
    def probe(records: list[dict[str, Any]], legacy: bool) -> int:
        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[-2:] == ["auth", "status"]:
                return subprocess.CompletedProcess(
                    argv, 1, '{"loggedIn":false,"authMethod":"none"}'
                )
            for record in records:
                p4_00s.append_summary(prepared, record)
            return subprocess.CompletedProcess(argv, 1, "Not logged in")

        monkeypatch.setattr(subprocess, "run", run)
        return p4_00s.probe(prepared, sys.executable, legacy)

    return probe


@pytest.mark.parametrize("legacy", [False, True], ids=["modern", "legacy"])
@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        pytest.param({"method": "tools/list", "form_capability": True}, 0, id="complete"),
        pytest.param({"form_capability": True}, 1, id="missing-method"),
        pytest.param({"method": "tools/call", "form_capability": True}, 1, id="wrong-method"),
        pytest.param({"method": "tools/list"}, 1, id="missing-capability"),
        pytest.param({"method": "tools/list", "form_capability": False}, 1, id="false-capability"),
        pytest.param({"method": "tools/list", "form_capability": 1}, 1, id="numeric-capability"),
        pytest.param(
            {"method": "tools/list", "form_capability": "true"}, 1, id="string-capability"
        ),
        pytest.param({"method": "tools/list", "form_capability": None}, 1, id="null-capability"),
    ],
)
def test_probe_requires_method_and_boolean_form_capability(
    probe_observations: Callable[[list[dict[str, Any]], bool], int],
    legacy: bool,
    evidence: dict[str, Any],
    expected: int,
) -> None:
    record = {
        "protocol": "2025-11-25" if legacy else "2026-07-28",
        "session_matches_initial": True,
        **evidence,
    }
    assert probe_observations([record], legacy) == expected


@pytest.mark.parametrize("legacy", [False, True], ids=["modern", "legacy"])
@pytest.mark.parametrize(
    "mismatch",
    [
        pytest.param({"protocol": "unexpected"}, id="wrong-protocol"),
        pytest.param({"session_matches_initial": False}, id="wrong-session"),
        pytest.param({"session_matches_initial": 1}, id="numeric-session"),
    ],
)
def test_probe_retains_protocol_and_exact_session_checks(
    probe_observations: Callable[[list[dict[str, Any]], bool], int],
    legacy: bool,
    mismatch: dict[str, Any],
) -> None:
    record = {
        "protocol": "2025-11-25" if legacy else "2026-07-28",
        "session_matches_initial": True,
        "method": "tools/list",
        "form_capability": True,
        **mismatch,
    }
    assert probe_observations([record], legacy) == 1


@pytest.mark.parametrize("legacy", [False, True], ids=["modern", "legacy"])
def test_probe_requires_all_evidence_in_the_same_record(
    probe_observations: Callable[[list[dict[str, Any]], bool], int], legacy: bool
) -> None:
    records = [
        {
            "protocol": "2025-11-25" if legacy else "2026-07-28",
            "session_matches_initial": True,
        },
        {"method": "tools/list", "form_capability": True},
    ]
    assert probe_observations(records, legacy) == 1


def test_owner_command_prepares_but_does_not_execute(
    prepared: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("owner preparation must never execute a client")

    monkeypatch.setattr(subprocess, "run", forbidden)
    for scenario in ("form", "terminal", "intent"):
        spec = p4_00s.owner_command(prepared, sys.executable, scenario)
        assert "--strict-mcp-config" in spec["argv"]
        assert "--bare" not in spec["argv"]  # owner hook observation must remain possible
        assert str(prepared / scenario / "mcp.json") in spec["argv"]
        assert spec["environment"]["CLAUDE_CONFIG_DIR"] == str(prepared / "claude_config_dir")
        assert "MCP_PROTOCOL_NEGOTIATION" not in spec["environment"]
        legacy = p4_00s.owner_command(prepared, sys.executable, scenario, True)
        assert legacy["environment"]["MCP_PROTOCOL_NEGOTIATION"] == "legacy"


@pytest.mark.parametrize("legacy", [False, True], ids=["modern", "legacy"])
@pytest.mark.parametrize(
    "listing", ["fresh", "escalate", "blocked", "old", "missing", "call-attempted"]
)
def test_integrated_probe_requires_fresh_proxy_listing_without_calls(
    prepared: Path, monkeypatch: pytest.MonkeyPatch, legacy: bool, listing: str
) -> None:
    path = prepared / "form/events.jsonl"
    event = {"event_type": "tools_checked", "tool_name": "send_email", "verdict": "allow"}
    if listing in ("escalate", "blocked"):
        event["verdict"] = "escalate" if listing == "escalate" else "block"
    if listing == "old":
        path.write_text(json.dumps(event) + "\n")

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert str(prepared / "form/mcp.json") in argv
        if argv[-2:] == ["auth", "status"]:
            return subprocess.CompletedProcess(argv, 1, '{"loggedIn":false,"authMethod":"none"}')
        p4_00s.append_summary(
            prepared,
            {
                "protocol": "2025-11-25" if legacy else "2026-07-28",
                "session_matches_initial": True,
                "method": "tools/list",
                "form_capability": True,
            },
        )
        if listing in ("fresh", "escalate", "blocked", "call-attempted"):
            with path.open("a") as handle:
                handle.write(json.dumps(event) + "\n")
                if listing == "call-attempted":
                    handle.write(json.dumps({"event_type": "call_checked"}) + "\n")
        return subprocess.CompletedProcess(argv, 1, "Not logged in")

    monkeypatch.setattr(subprocess, "run", run)
    assert p4_00s.probe(prepared, sys.executable, legacy, "form") == (
        0 if listing in ("fresh", "escalate") else 1
    )


@pytest.mark.parametrize("era", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("answer", ["correct", "wrong", "cancel", "decline", "timeout"])
def test_prepared_form_config_through_real_proxy_process(
    prepared: Path, era: str, answer: str
) -> None:
    config = json.loads((prepared / "form/mcp.json").read_text())["mcpServers"]["p4-proxy"]
    forms = []
    if answer == "timeout":
        policy = prepared / "form/policy.toml"
        policy.write_text(policy.read_text().replace("timeout_s = 120", "timeout_s = 0.25"))

    async def respond(ctx: Any, params: Any) -> types.ElicitResult:
        forms.append(params)
        if answer == "timeout":
            await anyio.sleep(0.5)
        code = params.message.splitlines()[0].removeprefix("Approval code: ")
        wrong = ("B" if code[0] != "B" else "C") + code[1:]
        return types.ElicitResult(
            action=answer if answer in ("cancel", "decline") else "accept",
            content={"approval_code": code if answer == "correct" else wrong},
        )

    async def scenario() -> None:
        params = StdioServerParameters(
            command=config["command"],
            args=config["args"],
            cwd=str(prepared),
            env={**p4_00s.clean_environment(prepared), **config["env"]},
        )
        with anyio.fail_after(30):
            async with Client(params, mode=era, elicitation_callback=respond) as client:
                listing = await client.list_tools()
                assert "send_email" in [tool.name for tool in listing.tools]
                result = await client.call_tool(
                    "send_email",
                    {"to": "alice@example.invalid", "subject": "fixture", "body": "synthetic"},
                )
                assert result.is_error is (answer != "correct")

    anyio.run(scenario)
    assert len(forms) == 1
    log = prepared / "form/upstream.jsonl"
    calls = [
        json.loads(line)
        for line in log.read_text().splitlines()
        if json.loads(line).get("event") == "call"
    ]
    assert len(calls) == (1 if answer == "correct" else 0)
    events = [
        json.loads(line) for line in (prepared / "form/events.jsonl").read_text().splitlines()
    ]
    checked = [event for event in events if event["event_type"] == "call_checked"]
    assert len(checked) == (1 if era == "legacy" else 2)
    if era != "legacy":
        assert checked[0]["event_id"] != checked[1]["event_id"]
        assert checked[0]["approval_ref"] == checked[1]["approval_ref"]
    if answer == "timeout":
        assert "escalation.timeout" in checked[-1]["reason_codes"]
