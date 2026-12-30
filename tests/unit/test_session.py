"""The session factory builds run's configuration and nothing else (ADR-0019 §2)."""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy import cli, session
from mcp_security_proxy.core import DefenseMode, SecurityEvent
from mcp_security_proxy.escalation import ElicitationApprover
from mcp_security_proxy.guard import REGISTRY, StubGuard
from mcp_security_proxy.marking import SpotlightMarker
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.session import (
    Session,
    SessionError,
    SessionOptions,
    build_session,
    default_policy_path,
)

POLICY = """
version = 1

[[servers]]
id = "fs"
trust = "trusted"

[[rules]]
id = "read"
server = "fs"
tool = "read_file"
impact = "read"
action = "allow"

[guard]
non_text = "forward"

[intent]

[provenance]

[approval]
"""


class _Guard(StubGuard):
    profile = REGISTRY.get(None).profile

    def __init__(self, log: list[str] | None = None) -> None:
        super().__init__()
        self.log = log if log is not None else []

    def start(self) -> None:
        self.log.append("guard.start")

    def close(self, timeout: float | None = None) -> None:
        self.log.append(f"guard.close({timeout})")


class _Sink:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []
        self.closed = False

    def emit(self, event: SecurityEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.closed = True


def _configuration(
    pipeline: DefensePipeline, ctx: Any, marker: Any, endpoint: Any
) -> dict[str, Any]:
    """Everything a session is configured with, minus per-session random values."""
    p: Any = pipeline
    return {
        "mode": ctx.mode,
        "policy": None if p._policy is None else p._policy._config,
        "policy_root": None if p._policy is None else p._policy._root,
        "pins": None if p._identity_store is None else p._identity_store.path,
        "sink": (type(p._sink), getattr(p._sink, "_path", None)),
        "approver": type(p._approver),
        "mode_source": type(p._mode_source),
        "guard": p._guard,
        "router": type(p._router),
        "thresholds": p._thresholds,
        "guard_settings": p._guard_settings,
        "inspections": None if p._inspection_store is None else p._inspection_store.path,
        "intent_source": type(p._intent_source),
        "intent_settings": p._intent_settings,
        "provenance": type(p._provenance),
        "provenance_settings": p._provenance_settings,
        "marker": type(marker),
        "endpoint": type(endpoint),
    }


@pytest.fixture
def guard(monkeypatch: pytest.MonkeyPatch) -> _Guard:
    stub = _Guard()
    monkeypatch.setattr(session, "open_guard", lambda settings: stub)
    return stub


@pytest.mark.parametrize("mode", list(DefenseMode))
def test_run_and_the_factory_build_equal_configurations(
    mode: DefenseMode, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: _Guard
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    seen: list[dict[str, Any]] = []

    def fake_run_stdio(**kwargs: Any) -> int:
        seen.append(
            _configuration(
                kwargs["pipeline"], kwargs["ctx"], kwargs["marker"], kwargs["approval_endpoint"]
            )
        )
        return 0

    monkeypatch.setattr(cli, "run_stdio", fake_run_stdio)
    argv = [
        "run",
        "--server-id",
        "fs",
        "--mode",
        mode.value,
        "--policy",
        str(policy),
        "--events",
        str(tmp_path / "events.jsonl"),
        "--pins",
        str(tmp_path / "pins.json"),
        "--inspections",
        str(tmp_path / "inspections.json"),
        "--",
        "never-launched-upstream",
    ]
    assert cli.main(argv) == 0
    built = build_session(
        SessionOptions(server_id="fs", mode=mode, policy=policy, events=tmp_path / "events.jsonl"),
        pins=tmp_path / "pins.json",
        inspections=tmp_path / "inspections.json",
    )
    try:
        assert seen == [
            _configuration(built.pipeline, built.ctx, built.marker, built.approval_endpoint)
        ]
    finally:
        built.close()


def test_defaults_match_runs_defaults() -> None:
    assert cli._default_policy_path() == default_policy_path()
    params = inspect.signature(build_session).parameters
    assert [name for name, p in params.items() if p.kind is p.KEYWORD_ONLY] == [
        "sink",
        "approver",
        "pins",
        "inspections",
        "models_dir",
        "marker",
    ]
    assert all(p.default is None for p in params.values() if p.kind is p.KEYWORD_ONLY)


def test_an_override_outside_the_allowed_list_is_a_type_error() -> None:
    options = SessionOptions(server_id="fs", mode=DefenseMode.NONE)
    with pytest.raises(TypeError):
        build_session(options, guard=object())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        build_session(options, None)  # type: ignore[misc]


def test_mode_none_needs_no_policy_and_never_marks(tmp_path: Path) -> None:
    sink = _Sink()
    built = build_session(
        SessionOptions(server_id="fs", mode=DefenseMode.NONE, policy=tmp_path / "missing.toml"),
        sink=sink,
        marker=SpotlightMarker("0" * 16),
    )
    assert built.marker is None
    assert built.pipeline._policy is None  # type: ignore[attr-defined]
    assert built.sink is sink
    built.close()
    assert not sink.closed  # a passed sink belongs to the caller


def test_overrides_reach_the_pipeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    opened: list[dict[str, Any]] = []
    stub = _Guard()

    def open_guard(settings: Any, **kwargs: Any) -> _Guard:
        opened.append(kwargs)
        return stub

    monkeypatch.setattr(session, "open_guard", open_guard)

    class Approver:
        async def request(self, *args: Any) -> Any:  # pragma: no cover - never consulted here
            raise AssertionError

    approver = Approver()
    sink = _Sink()
    marker = SpotlightMarker("0123456789abcdef")
    built = build_session(
        SessionOptions(server_id="fs", mode=DefenseMode.ADAPTIVE, policy=policy),
        sink=sink,
        approver=approver,  # type: ignore[arg-type]
        pins=tmp_path / "p.json",
        inspections=tmp_path / "i.json",
        models_dir=tmp_path / "models",
        marker=marker,
    )
    p: Any = built.pipeline
    try:
        assert opened == [{"models_dir": tmp_path / "models"}]
        assert p._sink is sink
        assert p._approver is approver
        assert p._mode_source is None  # the [approval] wiring is replaced, not combined
        assert built.approval_endpoint is None
        assert not sink.events  # no approval startup event without the controller
        assert p._identity_store.path == tmp_path / "p.json"
        assert p._inspection_store.path == tmp_path / "i.json"
        assert built.marker is marker
    finally:
        built.close()
    assert not sink.closed


def test_approval_section_wires_the_elicitation_approver(tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    sink = _Sink()
    built = build_session(
        SessionOptions(server_id="fs", mode=DefenseMode.DETERMINISTIC, policy=policy), sink=sink
    )
    try:
        assert isinstance(built.pipeline._approver, ElicitationApprover)  # type: ignore[attr-defined]
        assert sink.events  # the controller recorded its startup event
    finally:
        built.close()


def test_start_then_close_release_in_runs_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log: list[str] = []
    stub = _Guard(log)
    monkeypatch.setattr(session, "open_guard", lambda settings: stub)
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    built = build_session(
        SessionOptions(
            server_id="fs", mode=DefenseMode.ALWAYS, policy=policy, events=tmp_path / "e.jsonl"
        ),
        inspections=tmp_path / "i.json",
    )
    assert isinstance(built, Session)
    assert log == []  # the factory never starts the warm-up itself
    resources: Any = built._resources
    provenance_close = resources.provenance.close
    sink_close = resources.sink.close
    monkeypatch.setattr(
        resources.provenance, "close", lambda: (log.append("provenance"), provenance_close())
    )
    monkeypatch.setattr(resources.sink, "close", lambda: (log.append("sink"), sink_close()))
    built.start()
    built.close()
    built.close()
    assert log == ["guard.start", "provenance", "guard.close(0)", "sink"]


def test_a_failed_build_releases_what_it_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log: list[str] = []
    monkeypatch.setattr(session, "open_guard", lambda settings: _Guard(log))
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("wiring failed")

    monkeypatch.setattr(session, "DefensePipeline", broken)
    with pytest.raises(RuntimeError):
        build_session(
            SessionOptions(server_id="fs", mode=DefenseMode.ALWAYS, policy=policy),
            sink=_Sink(),
            inspections=tmp_path / "i.json",
        )
    assert log == ["guard.close(0)"]


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        ("policy", "Cannot read policy"),
        ("inspections", "cannot read tool inspection records"),
        ("guard", "local guard is unavailable; run guard doctor"),
    ],
)
def test_startup_failures_are_session_errors(
    setup: str, message: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_security_proxy.guard import RegistryError

    policy = tmp_path / "policy.toml"
    if setup != "policy":
        policy.write_text(POLICY, encoding="utf-8")
    inspections = tmp_path / "i.json"
    if setup == "inspections":
        inspections.mkdir()

    def refuse(settings: Any) -> Any:
        if setup == "guard":
            raise RegistryError("PRIVATE")
        pytest.fail("guard opened after a failed check")

    monkeypatch.setattr(session, "open_guard", refuse)
    with pytest.raises(SessionError) as excinfo:
        build_session(
            SessionOptions(server_id="fs", mode=DefenseMode.ALWAYS, policy=policy),
            inspections=inspections,
        )
    assert message in str(excinfo.value)
    assert "PRIVATE" not in str(excinfo.value)


@pytest.mark.parametrize(
    ("defaults", "wired", "verdict"),
    [
        ("", True, "escalate"),
        ('untrusted_flow = "block"\n', True, "block"),
        ('untrusted_flow = "off"\n', False, "off"),
    ],
)
def test_flow_layer_follows_the_policy_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defaults: str, wired: bool, verdict: str
) -> None:
    from mcp_security_proxy.intent.flow import LocalFlowState

    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s-1")
    text = POLICY.replace("[defaults]\n", "[defaults]\n" + defaults, 1)
    if "[defaults]" not in POLICY:
        text = POLICY + "\n[defaults]\n" + defaults
    policy = tmp_path / "policy.toml"
    policy.write_text(text, encoding="utf-8")
    built = build_session(
        SessionOptions(server_id="fs", mode=DefenseMode.DETERMINISTIC, policy=policy),
        sink=_Sink(),
    )
    p: Any = built.pipeline
    try:
        assert isinstance(p._flow, LocalFlowState) is wired
        assert p._flow_settings.untrusted_flow == verdict
    finally:
        built.close()
