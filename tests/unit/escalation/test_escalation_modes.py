"""The approval-mode controller (ADR-0011 sections 1a-1d, P4-00e E4-E10)."""

from __future__ import annotations

import pytest
from escalation_fakes import Clock, Recorder, make_policy
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ApprovalMode,
    ApprovalModeCode,
    ApprovalModePolicy,
    ApprovalModeSource,
    ApprovalSettings,
    EventType,
    ImpactClass,
    Verdict,
    resolve_approval_mode,
)
from mcp_security_proxy.escalation.modes import (
    PREPARE_TTL_S,
    ApprovalModeController,
    ModeChange,
    PreparedModeChange,
    acceptance_paths,
    classify_change,
)

SECURE, TERMINAL_ONLY, IN_CHAT = (
    ApprovalMode.SECURE,
    ApprovalMode.TERMINAL_ONLY,
    ApprovalMode.IN_CHAT,
)
S, E, W, X = (
    ModeChange.STRONGER,
    ModeChange.EQUAL,
    ModeChange.WEAKER,
    ModeChange.INCOMPARABLE,
)


def controller(
    policy: ApprovalModePolicy | None = None,
    *,
    clock: Clock | None = None,
    recorder: Recorder | None = None,
) -> tuple[ApprovalModeController, Clock, Recorder]:
    clock = clock or Clock()
    recorder = recorder or Recorder()
    modes = ApprovalModeController(
        policy or make_policy(),
        record=recorder,
        session_id="proxy-session",
        server_id="proxy",
        clock=clock,
    )
    return modes, clock, recorder


def change(modes: ApprovalModeController, target: object, *, confirmed: bool = False) -> str:
    """Prepare and, if prepared, commit; returns the final result."""
    prepared = modes.prepare(target, expected_revision=modes.snapshot().revision)
    if prepared.result != "prepared":
        return prepared.result
    assert prepared.prepared is not None
    return modes.commit(prepared.prepared.prepared_id, confirmed=confirmed).result


# --------------------------------------------------------------------------- E4 comparison

# (startup explicit overrides, current mode, target mode, expected classification)
COMPARISON_TABLE: list[tuple[dict[str, object], ApprovalMode, ApprovalMode, ModeChange]] = [
    ({}, SECURE, SECURE, E),
    ({}, SECURE, TERMINAL_ONLY, S),
    ({}, SECURE, IN_CHAT, W),
    ({}, IN_CHAT, SECURE, S),
    ({}, IN_CHAT, TERMINAL_ONLY, S),
    ({}, TERMINAL_ONLY, IN_CHAT, W),
    ({}, TERMINAL_ONLY, SECURE, W),
    # An explicit empty terminal_only makes secure and in-chat the same configuration.
    ({"terminal_only": frozenset()}, SECURE, IN_CHAT, E),
    ({"terminal_only": frozenset()}, IN_CHAT, TERMINAL_ONLY, S),
    # With chat off everywhere, the three names are one configuration.
    ({"in_chat": False}, SECURE, IN_CHAT, E),
    ({"in_chat": False}, IN_CHAT, TERMINAL_ONLY, E),
    # A wider explicit terminal_only is reapplied to every target.
    ({"terminal_only": frozenset({ImpactClass.READ, ImpactClass.WRITE})}, SECURE, IN_CHAT, E),
    # oversize = "deny" blocks oversized form candidates, so each change is mixed: in-chat
    # drops the terminal path for oversized sends, terminal-only adds one for oversized reads.
    ({"oversize": "deny"}, SECURE, IN_CHAT, X),
    ({"oversize": "deny"}, SECURE, TERMINAL_ONLY, X),
    ({"oversize": "deny", "in_chat": False}, SECURE, IN_CHAT, E),
    # Without the terminal, terminal-only accepts nothing; secure still has forms.
    ({"terminal": False}, SECURE, IN_CHAT, W),
]


@pytest.mark.parametrize(
    ("explicit", "current", "target", "expected"),
    COMPARISON_TABLE,
    ids=[f"{row[1].value}->{row[2].value}{'+' if row[0] else ''}" for row in COMPARISON_TABLE],
)
def test_comparison_table_under_overrides(
    explicit: dict[str, object],
    current: ApprovalMode,
    target: ApprovalMode,
    expected: ModeChange,
) -> None:
    policy = make_policy(current, **explicit)
    assert classify_change(policy.startup, resolve_approval_mode(policy, target)) is expected


def test_terminal_only_is_unavailable_without_the_terminal() -> None:
    modes, _, _ = controller(make_policy(SECURE, terminal=False))
    assert modes.prepare(TERMINAL_ONLY, expected_revision=0).result == "denied"


def test_mixed_changes_are_incomparable_and_unexpected_differences_are_weaker() -> None:
    send_only = ApprovalSettings(terminal_only=frozenset({ImpactClass.SEND}))
    write_only = ApprovalSettings(terminal_only=frozenset({ImpactClass.WRITE}))
    assert classify_change(send_only, write_only) is X
    base = ApprovalSettings()
    for field, value in (("timeout_s", 60.0), ("max_prompts", 5), ("mode_lease_s", 30)):
        changed = base.model_copy(update={field: value})
        assert acceptance_paths(changed) == acceptance_paths(base)
        assert classify_change(base, changed) is W  # unexpected: never "equal" or "stronger"


def test_names_alone_are_not_compared() -> None:
    base = ApprovalSettings()
    relabelled = base.model_copy(update={"mode": IN_CHAT})
    assert classify_change(base, relabelled) is E


def test_unknown_impact_never_gets_a_form_path() -> None:
    for settings_ in (ApprovalSettings(terminal_only=frozenset()), ApprovalSettings()):
        assert not [p for p in acceptance_paths(settings_) if p[0] is None and p[3] == "form"]


_impacts = st.frozensets(st.sampled_from(list(ImpactClass)))
_settings = st.builds(
    lambda in_chat, terminal, only, oversize: ApprovalSettings(
        in_chat=in_chat or not terminal,  # at least one channel
        terminal=terminal,
        terminal_only=only,
        oversize=oversize,
    ),
    st.booleans(),
    st.booleans(),
    _impacts,
    st.sampled_from(["terminal", "deny"]),
)


@settings(max_examples=200, deadline=None)
@given(_settings, _settings)
def test_classification_is_consistent_and_antisymmetric(
    a: ApprovalSettings, b: ApprovalSettings
) -> None:
    pa, pb = acceptance_paths(a), acceptance_paths(b)
    result = classify_change(a, b)
    assert (result is E) == (pa == pb)
    assert (result is S) == (pb < pa)
    assert (result is W) == (pb > pa)
    mirror = {S: W, W: S, E: E, X: X}
    assert classify_change(b, a) is mirror[result]


# --------------------------------------------------------------------------- startup and source


def test_startup_snapshot_and_event() -> None:
    modes, _, recorder = controller()
    source: ApprovalModeSource = modes  # implements the core observation protocol
    assert source.snapshot() == modes.snapshot()
    snap = modes.snapshot()
    assert snap.revision == 0
    assert snap.settings == make_policy().startup
    assert (snap.fallback, snap.lease_remaining_s, snap.dispatch_blocked) == (None, None, False)
    assert not snap.custom
    (event,) = recorder.events
    assert event.event_type is EventType.APPROVAL_MODE_CONTROL
    assert (event.approval_mode_action, event.approval_mode_result) == ("startup", "applied")
    assert event.reason_codes == (ApprovalModeCode.STARTED.value,)
    assert event.tool_name is None


def test_snapshots_are_immutable_and_custom_is_reported() -> None:
    modes, _, _ = controller(make_policy(SECURE, terminal_only=frozenset()))
    snap = modes.snapshot()
    assert snap.custom  # secure without its terminal_only list must not be shown as secure
    with pytest.raises(ValueError, match="frozen"):
        snap.revision = 5  # type: ignore[misc]


# --------------------------------------------------------------------------- deny


def test_stronger_change_applies_without_confirmation() -> None:
    modes, _, recorder = controller()
    assert change(modes, TERMINAL_ONLY) == "applied"
    snap = modes.snapshot()
    assert (snap.revision, snap.settings.mode, snap.fallback) == (1, TERMINAL_ONLY, None)
    event = recorder.last()
    assert (event.approval_mode_action, event.approval_mode_result) == ("tighten", "applied")
    assert event.approval_mode_previous is not None
    assert event.approval_mode_previous.revision == 0


def test_deny_rejects_weakening_even_with_a_forged_confirmation() -> None:
    modes, clock, recorder = controller(make_policy(SECURE, downgrade="deny"))
    assert modes.prepare(IN_CHAT, expected_revision=0).result == "denied"
    assert recorder.last().verdict is Verdict.BLOCK
    assert modes.commit("forged-" + "x" * 40, confirmed=True).result == "stale"
    # Even a preparation that bypassed the policy check is refused at commit.
    modes._prepared = PreparedModeChange(
        prepared_id="p" * 43,
        target=IN_CHAT,
        before=modes.snapshot().settings,
        after=resolve_approval_mode(make_policy(), IN_CHAT),
        revision=0,
        relax=True,
        keeps_lease=False,
        expires_at=clock.now + 30,
    )
    assert modes.commit("p" * 43, confirmed=True).result == "denied"
    assert modes.snapshot().settings.mode is SECURE
    assert modes.snapshot().revision == 0


def test_tightening_is_sticky_under_deny() -> None:
    modes, _, _ = controller(make_policy(IN_CHAT, downgrade="deny"))
    assert change(modes, SECURE) == "applied"
    assert change(modes, IN_CHAT, confirmed=True) == "denied"  # back to the startup mode
    assert modes.snapshot().settings.mode is SECURE


def test_noop_and_unknown_and_stale_requests() -> None:
    modes, _, recorder = controller(make_policy(SECURE, terminal_only=frozenset()))
    assert modes.prepare(IN_CHAT, expected_revision=0).result == "noop"  # same effective
    assert modes.snapshot().settings.mode is SECURE  # the label does not change
    assert recorder.last().reason_codes == (ApprovalModeCode.UNCHANGED.value,)
    for bad in ("off", "allow-all", 7, None):
        assert modes.prepare(bad, expected_revision=0).result == "denied"
        assert "allow-all" not in recorder.last().model_dump_json()
    assert modes.prepare(TERMINAL_ONLY, expected_revision=3).result == "stale"
    assert recorder.last().reason_codes == (ApprovalModeCode.STALE.value,)
    assert modes.snapshot().revision == 0


# --------------------------------------------------------------------------- confirm and lease


def test_confirm_needs_the_flag_and_creates_a_lease() -> None:
    modes, clock, recorder = controller(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT) == "denied"  # no confirmation
    assert modes.snapshot().revision == 0
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    snap = modes.snapshot()
    assert snap.revision == 1
    assert snap.settings.mode is IN_CHAT
    assert snap.fallback is not None
    assert snap.fallback.mode is SECURE
    assert snap.lease_remaining_s == 300
    event = recorder.last()
    assert (event.approval_mode_action, event.approval_mode_result) == ("relax", "applied")
    assert event.approval_mode is not None
    assert event.approval_mode.fallback_mode is SECURE
    clock.advance(100)
    assert modes.snapshot().lease_remaining_s == 200


def test_lease_expiry_with_a_delayed_timer() -> None:
    modes, clock, recorder = controller(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    assert modes.next_deadline() == clock.now + 300
    clock.advance(1000)  # no timer fired; the next gate applies the expiry
    assert not modes.dispatch_allowed(1)
    snap = modes.snapshot()
    assert (snap.settings.mode, snap.revision, snap.fallback) == (SECURE, 2, None)
    event = recorder.last()
    assert (event.approval_mode_action, event.reason_codes) == (
        "expire",
        (ApprovalModeCode.EXPIRED.value,),
    )
    assert modes.dispatch_allowed(2)


def test_no_renewal_by_noop_or_nested_weakening() -> None:
    modes, clock, _ = controller(make_policy(TERMINAL_ONLY, downgrade="confirm"))
    assert change(modes, SECURE, confirmed=True) == "applied"
    deadline = modes.next_deadline()
    clock.advance(200)
    assert change(modes, SECURE) == "noop"  # repeating the current mode
    assert modes.next_deadline() == deadline
    assert change(modes, IN_CHAT) == "denied"  # a nested weakening needs confirmation again
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    snap = modes.snapshot()
    assert modes.next_deadline() == deadline
    assert snap.fallback is not None
    assert snap.fallback.mode is TERMINAL_ONLY  # the original fallback
    clock.advance(100)
    assert modes.snapshot().settings.mode is TERMINAL_ONLY
    # After expiry a fresh weakening needs a fresh confirmation.
    assert change(modes, IN_CHAT) == "denied"


def test_tightening_within_a_lease() -> None:
    modes, clock, _ = controller(make_policy(TERMINAL_ONLY, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    deadline = modes.next_deadline()
    clock.advance(50)
    assert change(modes, SECURE) == "applied"  # stronger, still weaker than the fallback
    snap = modes.snapshot()
    assert snap.fallback is not None
    assert modes.next_deadline() == deadline
    assert change(modes, TERMINAL_ONLY) == "applied"  # reaches the fallback: stable again
    snap = modes.snapshot()
    assert (snap.fallback, modes.next_deadline()) == (None, None)


def test_a_lease_target_must_be_covered_by_or_cover_the_fallback() -> None:
    modes, _, _ = controller(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    # Presets are totally ordered, so force a fallback (forms only, no terminal) that is
    # incomparable with terminal-only: neither restoring it nor ending the lease is safe.
    forms_only = ApprovalSettings(
        in_chat=True, terminal=False, terminal_only=frozenset(), runtime_downgrade="confirm"
    )
    target = resolve_approval_mode(make_policy(SECURE, downgrade="confirm"), TERMINAL_ONLY)
    assert classify_change(forms_only, target) is X
    assert acceptance_paths(forms_only) <= acceptance_paths(modes.snapshot().settings)
    modes._fallback = forms_only
    assert modes.prepare(TERMINAL_ONLY, expected_revision=1).result == "denied"
    assert modes.snapshot().settings.mode is IN_CHAT


# --------------------------------------------------------------------------- prepare and commit


def test_prepared_ids_are_256_bit_single_use_and_expire() -> None:
    modes, clock, recorder = controller()
    first = modes.prepare(TERMINAL_ONLY, expected_revision=0)
    assert first.prepared is not None
    prepared_id = first.prepared.prepared_id
    assert len(prepared_id) >= 43  # 32 bytes, URL-safe base64
    assert prepared_id not in repr(first.prepared)
    clock.advance(PREPARE_TTL_S)
    assert modes.commit(prepared_id).result == "stale"
    second = modes.prepare(TERMINAL_ONLY, expected_revision=0)
    assert second.prepared is not None
    assert modes.commit(second.prepared.prepared_id).result == "applied"
    assert modes.commit(second.prepared.prepared_id).result == "stale"  # single use
    for event in recorder.events:
        dumped = event.model_dump_json()
        assert prepared_id not in dumped
        assert second.prepared.prepared_id not in dumped


def test_one_live_preparation_stronger_supersedes_weaker_is_busy() -> None:
    modes, _, _ = controller(make_policy(SECURE, downgrade="confirm"))
    weaker = modes.prepare(IN_CHAT, expected_revision=0)
    assert weaker.prepared is not None
    assert modes.prepare(IN_CHAT, expected_revision=0).result == "busy"
    stronger = modes.prepare(TERMINAL_ONLY, expected_revision=0)
    assert stronger.prepared is not None
    assert modes.commit(weaker.prepared.prepared_id, confirmed=True).result == "stale"
    assert modes.commit(stronger.prepared.prepared_id).result == "applied"


def test_a_preparation_is_bound_to_its_revision() -> None:
    modes, clock, _ = controller(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    prepared = modes.prepare(TERMINAL_ONLY, expected_revision=1)
    assert prepared.prepared is not None
    clock.advance(300)  # the lease expires: revision 2
    assert modes.commit(prepared.prepared.prepared_id).result == "stale"


# --------------------------------------------------------------------------- audit


def test_audit_failure_blocks_a_weakening_and_latches() -> None:
    modes, _, recorder = controller(make_policy(SECURE, downgrade="confirm"))
    recorder.fail = True
    assert change(modes, IN_CHAT, confirmed=True) == "denied"
    snap = modes.snapshot()
    assert (snap.settings.mode, snap.revision, snap.dispatch_blocked) == (SECURE, 0, True)
    assert not modes.dispatch_allowed(0)
    recorder.fail = False
    assert change(modes, IN_CHAT, confirmed=True) == "denied"  # latched until restart
    assert modes.snapshot().dispatch_blocked


def test_audit_failure_never_delays_an_expiry_or_a_tightening() -> None:
    modes, clock, recorder = controller(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    recorder.fail = True
    clock.advance(300)
    snap = modes.snapshot()
    assert (snap.settings.mode, snap.revision, snap.dispatch_blocked) == (SECURE, 2, True)
    assert change(modes, TERMINAL_ONLY) == "applied"
    assert modes.snapshot().settings.mode is TERMINAL_ONLY


def test_startup_audit_failure_latches() -> None:
    recorder = Recorder()
    recorder.fail = True
    modes, _, _ = controller(recorder=recorder)
    assert modes.snapshot().dispatch_blocked


# --------------------------------------------------------------------------- properties

_targets = st.sampled_from([SECURE, TERMINAL_ONLY, IN_CHAT])
_operations = st.lists(
    st.one_of(
        st.tuples(st.just("change"), _targets, st.booleans()),
        st.tuples(st.just("tick"), st.sampled_from([1.0, 60.0, 299.0, 301.0])),
        st.tuples(st.just("audit"), st.booleans()),
    ),
    max_size=30,
)
_overrides = st.sampled_from(
    [
        {},
        {"terminal_only": frozenset()},
        {"terminal_only": frozenset({ImpactClass.WRITE})},
        {"in_chat": False},
        {"oversize": "deny"},
        {"terminal": False},
    ]
)


@settings(max_examples=200, deadline=None)
@given(_targets, _overrides, st.sampled_from(["deny", "confirm"]), _operations)
def test_restoration_never_weakens_and_revisions_only_grow(
    startup: ApprovalMode,
    overrides: dict[str, object],
    downgrade: str,
    operations: list[tuple[object, ...]],
) -> None:
    try:
        policy = make_policy(startup, downgrade=downgrade, **overrides)
    except ValueError:
        return  # this startup combination is invalid (for example terminal-only, no terminal)
    modes, clock, recorder = controller(policy)
    previous = modes.snapshot()
    for op in operations:
        if op[0] == "tick":
            clock.advance(float(op[1]))  # type: ignore[arg-type]
        elif op[0] == "audit":
            recorder.fail = bool(op[1])
        else:
            change(modes, op[1], confirmed=bool(op[2]))
        snap = modes.snapshot()
        assert snap.revision >= previous.revision
        if snap.revision == previous.revision:
            assert snap.settings == previous.settings
        weaker = classify_change(previous.settings, snap.settings) in (W, X)
        if weaker:  # only an audited, confirmed relaxation under "confirm" adds a path
            assert downgrade == "confirm"
            assert snap.fallback is not None
            assert not previous.dispatch_blocked
        if snap.fallback is not None:  # restoring the fallback never adds a path
            assert acceptance_paths(snap.fallback) <= acceptance_paths(snap.settings)
        if previous.dispatch_blocked:
            assert snap.dispatch_blocked
        previous = snap


def test_mixed_changes_under_oversize_deny_are_refused_as_weakening() -> None:
    # With an explicit oversize = "deny", terminal-only would add terminal approval of
    # oversized reads that secure blocks: a mixed change, so the deny default refuses it.
    modes, _, _ = controller(make_policy(SECURE, oversize="deny"))
    assert change(modes, TERMINAL_ONLY) == "denied"
    confirm, _, _ = controller(make_policy(SECURE, downgrade="confirm", oversize="deny"))
    # Under confirm it is still refused: restoring secure later would add a path.
    assert change(confirm, TERMINAL_ONLY, confirmed=True) == "denied"
