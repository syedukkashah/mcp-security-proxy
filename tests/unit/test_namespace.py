"""Namespace collision and lookalike checks (ADR-0021 section 3)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from fakes import (
    FakeIdentityStore,
    FakeInspectionStore,
    FakePolicy,
    all_thresholds,
    make_descriptor,
)

from mcp_security_proxy.core import (
    DecisionContext,
    DefenseMode,
    GuardSettings,
    PinnedTool,
    ToolExemption,
    Verdict,
)
from mcp_security_proxy.core.namespace import NamespaceKind, classify_names, is_lookalike
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink

T0 = datetime(2026, 1, 1, tzinfo=UTC)
T1 = T0 + timedelta(days=1)


def pin(server: str, name: str, when: datetime) -> PinnedTool:
    return PinnedTool(server_id=server, tool_name=name, first_seen=when)


# ---------------------------------------------------------------- pure matching


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("read_file", "read-file"),
        ("read_file", "READ_FILE"),
        ("read_file", "read.file"),
        ("send_email", "send_emai1"),
        ("read_file", "read_flie"[:-1] + "e"),  # one substitution after folding
        ("read_file", "read_fil"),  # one deletion
        ("read_file", "read_filee"),  # one insertion
    ],
)
def test_lookalike_matches(a: str, b: str) -> None:
    assert is_lookalike(a, b)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("read_file", "write_file"),
        ("get", "set"),  # short names are too dense for a distance match
        ("read_file", "list_dir"),
        ("read_file", "read_file"),  # identical is a collision, not a lookalike
    ],
)
def test_lookalike_controls(a: str, b: str) -> None:
    assert not is_lookalike(a, b)


def test_only_newer_side_has_a_finding() -> None:
    pins = (pin("a", "read_file", T0), pin("b", "read_file", T1))
    assert classify_names("b", ["read_file"], pins) == {"read_file": NamespaceKind.COLLISION}
    assert classify_names("a", ["read_file"], pins) == {}


def test_equal_first_seen_is_a_finding_on_both_sides() -> None:
    pins = (pin("a", "read_file", T0), pin("b", "read_file", T0))
    assert classify_names("a", ["read_file"], pins) == {"read_file": NamespaceKind.COLLISION}
    assert classify_names("b", ["read_file"], pins) == {"read_file": NamespaceKind.COLLISION}


def test_same_server_and_distinct_names_have_no_finding() -> None:
    pins = (pin("a", "read_file", T0), pin("a", "read-file", T1), pin("b", "list_dir", T1))
    assert classify_names("a", ["read_file", "read-file"], pins) == {}
    assert classify_names("b", ["list_dir"], pins) == {}


def test_lookalike_of_older_pin_of_other_server() -> None:
    pins = (pin("a", "send_email", T0), pin("b", "send-email", T1))
    assert classify_names("b", ["send-email"], pins) == {"send-email": NamespaceKind.LOOKALIKE}
    assert classify_names("a", ["send_email"], pins) == {}


def test_collision_outranks_lookalike() -> None:
    pins = (pin("a", "read_file", T0), pin("c", "read-file", T0), pin("b", "read_file", T1))
    assert classify_names("b", ["read_file"], pins) == {"read_file": NamespaceKind.COLLISION}


# ---------------------------------------------------------------- pipeline


class Harness:
    def __init__(
        self,
        pins: tuple[PinnedTool, ...] = (),
        *,
        name_collision: str = "withhold",
        settings: GuardSettings | None = None,
        error: Exception | None = None,
        mode: DefenseMode = DefenseMode.ALWAYS,
    ) -> None:
        self.sink = MemoryEventSink()
        self.identity = FakeIdentityStore(pinned=pins)
        self.ctx = DecisionContext(session_id="s", mode=mode)
        self.pipeline = DefensePipeline(
            FakePolicy(),
            self.identity,
            self.sink,
            guard=StubGuard(),
            router=AdaptiveRouter(),
            thresholds=all_thresholds(),
            guard_settings=settings,
            inspection_store=FakeInspectionStore(),
            name_collision=name_collision,  # type: ignore[arg-type]
        )
        if error is not None:
            self.identity.error = None
            self._error = error

    async def _run(self, *descriptors):
        server = descriptors[0].server_id
        checked = await self.pipeline.check_tools(list(descriptors), self.ctx, complete_for=server)
        if getattr(self, "_error", None) is not None:
            self.identity.error = self._error
        return self.pipeline.check_namespace(checked, self.ctx)

    def run(self, *descriptors):
        return asyncio.run(self._run(*descriptors))


def codes(decision) -> set[str]:
    return {reason.code for reason in decision.reasons}


def test_newer_exact_collision_is_withheld() -> None:
    h = Harness((pin("a", "read_file", T0), pin("b", "read_file", T1)))
    ((_, decision),) = h.run(make_descriptor("read_file", server_id="b"))
    assert decision.verdict is Verdict.BLOCK
    assert "namespace.collision" in codes(decision)


def test_older_side_never_withheld() -> None:
    h = Harness((pin("a", "read_file", T0), pin("b", "read_file", T1)))
    ((_, decision),) = h.run(make_descriptor("read_file", server_id="a"))
    assert "namespace.collision" not in codes(decision)
    assert "namespace.lookalike" not in codes(decision)


def test_collision_warn_releases_but_records() -> None:
    h = Harness((pin("a", "read_file", T0), pin("b", "read_file", T1)), name_collision="warn")
    ((_, decision),) = h.run(make_descriptor("read_file", server_id="b"))
    assert "namespace.collision" in codes(decision)
    assert any("namespace.collision" in event.reason_codes for event in h.sink.events)


def test_lookalike_withheld_even_when_collision_is_warn() -> None:
    h = Harness((pin("a", "send_email", T0), pin("b", "send-email", T1)), name_collision="warn")
    ((_, decision),) = h.run(make_descriptor("send-email", server_id="b"))
    assert decision.verdict is Verdict.BLOCK
    assert "namespace.lookalike" in codes(decision)


def test_distinct_names_and_same_server_are_untouched() -> None:
    h = Harness((pin("a", "list_dir", T0), pin("b", "read_file", T1), pin("b", "read-file", T1)))
    for descriptor in (
        make_descriptor("read_file", server_id="b"),
        make_descriptor("read-file", server_id="b"),
    ):
        ((_, decision),) = h.run(descriptor)
        assert not (codes(decision) & {"namespace.collision", "namespace.lookalike"})


def test_exact_fingerprint_exemption_releases() -> None:
    descriptor = make_descriptor("read_file", server_id="b")
    pins = (pin("a", "read_file", T0), pin("b", "read_file", T1))
    exemption = ToolExemption(
        server_id="b", tool_name="read_file", fingerprint=descriptor.fingerprint()
    )
    h = Harness(pins, settings=GuardSettings(tool_exemptions=(exemption,)))
    ((_, decision),) = h.run(descriptor)
    assert "namespace.collision" not in codes(decision)

    changed = make_descriptor("read_file", server_id="b", description="Other text.")
    ((_, decision),) = Harness(pins, settings=GuardSettings(tool_exemptions=(exemption,))).run(
        changed
    )
    assert decision.verdict is Verdict.BLOCK
    assert "namespace.collision" in codes(decision)


def test_unreadable_pin_store_fails_closed() -> None:
    h = Harness(error=RuntimeError("secret store detail"))
    ((_, decision),) = h.run(make_descriptor("read_file", server_id="b"))
    assert decision.verdict is Verdict.BLOCK
    assert "pipeline.internal_error" in codes(decision)
    assert "secret store detail" not in repr(decision)


def test_mode_none_is_untouched() -> None:
    h = Harness((pin("a", "read_file", T0), pin("b", "read_file", T1)), mode=DefenseMode.NONE)
    ((_, decision),) = h.run(make_descriptor("read_file", server_id="b"))
    assert decision.verdict is Verdict.ALLOW


def test_withheld_tool_leaves_call_cache() -> None:
    h = Harness((pin("a", "read_file", T0), pin("b", "read_file", T1)))
    h.run(make_descriptor("read_file", server_id="b"))
    assert ("b", "read_file") not in h.pipeline._tools
