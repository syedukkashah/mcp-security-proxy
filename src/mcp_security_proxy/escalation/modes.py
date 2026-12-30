"""The approval-mode state controller (ADR-0011 sections 1a-1d, P4-00e E2 and E4-E10).

``ApprovalModeController`` implements ``core.ApprovalModeSource``. It holds the effective
approval settings of one proxy process, a monotonic revision starting at 0 and, during a lease
after a weaker change, the stronger fallback and a monotonic deadline.

* **Comparison (E4).** A change is classified on the *effective acceptance paths*: for every
  impact (unknown included), complete or oversized display and client with or without form
  support, which channel may accept the call. A subset is stronger, equal sets are a no-op,
  a superset is weaker and anything else is incomparable. Any unexpected difference outside
  the channel fields counts as weaker. Mode names are never compared.
* **Downgrades (E5).** Under ``runtime_downgrade = "deny"`` every weakening is rejected here,
  whatever the caller claims. Under ``"confirm"`` a weakening needs ``confirmed=True`` at
  commit; the flag is not proof that a person answered.
* **Lease (E6).** A weakening returns to the exact stronger configuration before it, after
  ``mode_lease_s``. A no-op never renews it; a nested weakening keeps its deadline and
  fallback; tightening to or past the fallback ends it. While a lease is active every target
  must either be covered by the fallback or cover it, so expiry never adds a permission the
  leased mode lacked. Expiry is applied at every gate (``snapshot``, ``prepare``, ``commit``,
  ``dispatch_allowed``), so a late timer cannot extend it.
* **Prepare and commit (E8).** Internal API for the P4-01c endpoint: a 256-bit single-use
  prepared ID, 30 s expiry, bound to the revision and the before/after state; one live
  preparation, a stronger one supersedes it, a competing weaker one is busy.
* **Audit (E10).** Every startup, request outcome, change and expiry is recorded through the
  injected callable as an ``APPROVAL_MODE_CONTROL`` event. A weakening is recorded first and
  applied only if recording succeeded; a tightening or an expiry applies first and is then
  recorded. Any recording failure latches ``dispatch_blocked`` until restart.

Every applied change or expiry increments the revision and notifies subscribers, which
invalidate consent from older revisions. All methods are synchronous: on the proxy's event
loop they are serialized with each other and with the approver.
"""

from __future__ import annotations

import hmac
import math
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from mcp_security_proxy.core import (
    ApprovalMode,
    ApprovalModeCode,
    ApprovalModePolicy,
    ApprovalModeSnapshot,
    ApprovalModeTelemetry,
    ApprovalSettings,
    DecisionLayer,
    EventType,
    ImpactClass,
    SecurityEvent,
    Verdict,
    resolve_approval_mode,
)

__all__ = [
    "PREPARE_TTL_S",
    "AcceptancePath",
    "ApprovalModeController",
    "ModeChange",
    "ModeOutcome",
    "PreparedModeChange",
    "acceptance_paths",
    "classify_change",
    "form_allowed",
]

PREPARE_TTL_S = 30.0

_CHANNEL_FIELDS = ("in_chat", "terminal", "terminal_only", "oversize")
# Identical across targets by construction (presets agree, explicit values are reapplied);
# a difference here is unexpected and counts as weaker.
_OTHER_FIELDS = ("timeout_s", "max_prompts", "runtime_downgrade", "mode_lease_s")
_IMPACTS: tuple[ImpactClass | None, ...] = (*ImpactClass, None)

# (impact, fits the form, client supports forms, accepting channel)
AcceptancePath = tuple[ImpactClass | None, bool, bool, Literal["form", "terminal"]]


def form_allowed(
    settings: ApprovalSettings,
    impact: ImpactClass | None,
    *,
    capable: bool,
    scope: bool = False,
) -> bool:
    """Whether a form may approve a call of ``impact`` (ADR-0011 sections 1 and 6).

    ``scope`` marks an escalation that carries ``scope.unnamed_sensitive_value`` or
    ``flow.untrusted_to_sink``: an agent client can answer a form, so such a call is
    terminal-only whatever the settings say (ADR-0023, ADR-0024). The approver routes with
    this function and ``acceptance_paths`` describes the same rule.
    """
    return (
        capable
        and not scope
        and settings.in_chat
        and impact is not None
        and impact not in settings.terminal_only
    )


def acceptance_paths(settings: ApprovalSettings) -> frozenset[AcceptancePath]:
    """Every (case, channel) in which that channel may accept an escalated call.

    The terminal is never a weaker channel than a form (a client hook or reviewer can answer a
    form, not the terminal), so wherever a form may approve and the terminal is enabled, a
    terminal approval counts as allowed too. Removing a form path is therefore a tightening
    (secure to terminal-only), and adding one a weakening (secure to in-chat).

    A scope or flow escalation (``form_allowed(..., scope=True)``) never uses a form and has no
    form to outgrow, so it accepts on the terminal exactly when ``settings.terminal`` is on. That
    is the ``fits`` terminal path already listed for every impact, so it needs no extra case.
    """
    paths: set[AcceptancePath] = set()
    for impact in _IMPACTS:
        for capable in (True, False):
            for fits in (True, False):
                if form_allowed(settings, impact, capable=capable):
                    if fits:
                        paths.add((impact, fits, capable, "form"))
                    if settings.terminal and (fits or settings.oversize == "terminal"):
                        paths.add((impact, fits, capable, "terminal"))
                elif settings.terminal:
                    paths.add((impact, fits, capable, "terminal"))
    return frozenset(paths)


class ModeChange(StrEnum):
    """How a target compares with the settings in force (E4)."""

    STRONGER = "stronger"
    EQUAL = "equal"
    WEAKER = "weaker"
    INCOMPARABLE = "incomparable"


def _others(settings: ApprovalSettings) -> tuple[object, ...]:
    return tuple(getattr(settings, field) for field in _OTHER_FIELDS)


def _covers(wider: ApprovalSettings, narrower: ApprovalSettings) -> bool:
    """Whether ``wider`` allows every path ``narrower`` allows, all else equal."""
    return _others(wider) == _others(narrower) and acceptance_paths(narrower) <= acceptance_paths(
        wider
    )


def classify_change(current: ApprovalSettings, target: ApprovalSettings) -> ModeChange:
    """Classify ``target`` against ``current`` on effective paths; unexpected is weaker."""
    if _others(current) != _others(target):
        return ModeChange.WEAKER
    now, then = acceptance_paths(current), acceptance_paths(target)
    if now == then:
        return ModeChange.EQUAL
    if then < now:
        return ModeChange.STRONGER
    if then > now:
        return ModeChange.WEAKER
    return ModeChange.INCOMPARABLE


@dataclass(frozen=True, slots=True)
class PreparedModeChange:
    """A reviewed mode change waiting for commit (E8). ``prepared_id`` is a secret nonce."""

    prepared_id: str
    target: ApprovalMode
    before: ApprovalSettings
    after: ApprovalSettings
    revision: int
    relax: bool  # a weakening: needs confirmation at commit
    keeps_lease: bool  # the change happens inside an existing lease and keeps it
    expires_at: float

    def __repr__(self) -> str:  # keep the nonce out of any accidental output
        return f"PreparedModeChange(target={self.target.value}, relax={self.relax})"


ModeResult = Literal["prepared", "applied", "denied", "noop", "stale", "busy"]


@dataclass(frozen=True, slots=True)
class ModeOutcome:
    """The answer to a control request; ``prepared`` only when ``result == "prepared"``."""

    result: ModeResult
    snapshot: ApprovalModeSnapshot
    prepared: PreparedModeChange | None = None


def _pure_preset(target: ApprovalMode) -> ApprovalSettings:
    return resolve_approval_mode(ApprovalModePolicy(startup=ApprovalSettings()), target)


class ApprovalModeController:
    """The running proxy's approval mode; implements ``core.ApprovalModeSource``."""

    def __init__(
        self,
        policy: ApprovalModePolicy,
        *,
        record: Callable[[SecurityEvent], None],
        session_id: str,
        server_id: str,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._policy = policy
        self._record = record
        self._session_id = session_id
        self._server_id = server_id
        self._clock = clock
        self._wall_clock = wall_clock
        self._current = policy.startup
        self._revision = 0
        self._fallback: ApprovalSettings | None = None
        self._lease_deadline: float | None = None
        self._prepared: PreparedModeChange | None = None
        self._dispatch_blocked = False
        self._subscribers: list[Callable[[int], None]] = []
        self._emit("startup", "applied", ApprovalModeCode.STARTED, previous=None)

    # ------------------------------------------------------------------ observation

    def snapshot(self) -> ApprovalModeSnapshot:
        """The mode in force now; applies any due expiry first."""
        self._expire_if_due()
        return self._snapshot()

    def subscribe(self, callback: Callable[[int], None]) -> None:
        """Call ``callback(new_revision)`` after every applied change or expiry."""
        self._subscribers.append(callback)

    def dispatch_allowed(self, revision: int) -> bool:
        """The final gate: expiry applied, no audit latch, and ``revision`` still current."""
        self._expire_if_due()
        return not self._dispatch_blocked and revision == self._revision

    def next_deadline(self) -> float | None:
        """When a timer should next call ``snapshot`` (the lease deadline), if any."""
        return self._lease_deadline

    # ------------------------------------------------------------------ control

    def prepare(self, target: object, *, expected_revision: int) -> ModeOutcome:
        """Review a change to ``target`` against the state at ``expected_revision``.

        Returns ``prepared`` (commit it with the prepared ID), or ``noop``, ``denied``,
        ``stale`` or ``busy``. Unknown target text is denied and never echoed.
        """
        self._expire_if_due()
        try:
            if not isinstance(target, str):
                raise ValueError("unknown target")  # never echoed
            mode = ApprovalMode(target)
            after = resolve_approval_mode(self._policy, mode)
        except ValueError:  # unknown or unavailable target (a ValidationError is one too)
            return self._refuse("denied", ApprovalModeCode.DENIED)
        if expected_revision != self._revision:
            return self._refuse("stale", ApprovalModeCode.STALE)
        change = classify_change(self._current, after)
        if change is ModeChange.EQUAL:
            self._emit("request", "noop", ApprovalModeCode.UNCHANGED, previous=None)
            return ModeOutcome("noop", self._snapshot())
        relax = change is not ModeChange.STRONGER
        keeps_lease = False
        if self._fallback is not None:
            if _covers(self._fallback, after):
                keeps_lease = False  # reaches or passes the fallback: becomes stable
            elif _covers(after, self._fallback):
                keeps_lease = True
            else:  # restoring the fallback later would add a path: refuse
                return self._refuse("denied", ApprovalModeCode.DENIED)
        elif relax and not _covers(after, self._current):
            return self._refuse("denied", ApprovalModeCode.DENIED)  # incomparable
        if relax and (self._current.runtime_downgrade != "confirm" or self._dispatch_blocked):
            return self._refuse("denied", ApprovalModeCode.DENIED)
        now = self._clock()
        live = self._prepared
        if live is not None and now < live.expires_at and relax:
            return self._refuse("busy", ApprovalModeCode.DENIED)  # a stronger one supersedes
        prepared = PreparedModeChange(
            prepared_id=secrets.token_urlsafe(32),
            target=mode,
            before=self._current,
            after=after,
            revision=self._revision,
            relax=relax,
            keeps_lease=keeps_lease,
            expires_at=now + PREPARE_TTL_S,
        )
        self._prepared = prepared
        return ModeOutcome("prepared", self._snapshot(), prepared)

    def commit(
        self, prepared_id: str, *, confirmed: bool = False, expected_revision: int | None = None
    ) -> ModeOutcome:
        """Apply a prepared change once. A weakening needs ``confirmed`` and ``"confirm"``."""
        self._expire_if_due()
        prepared = self._prepared
        if (
            prepared is None
            or not isinstance(prepared_id, str)
            or not hmac.compare_digest(prepared_id.encode(), prepared.prepared_id.encode())
        ):
            return self._refuse("stale", ApprovalModeCode.STALE)
        self._prepared = None  # single use, whatever happens next
        if (
            self._clock() >= prepared.expires_at
            or prepared.revision != self._revision
            or (expected_revision is not None and expected_revision != self._revision)
            or prepared.before != self._current
        ):
            return self._refuse("stale", ApprovalModeCode.STALE)
        if prepared.relax:
            return self._relax(prepared, confirmed=confirmed)
        return self._tighten(prepared)

    # ------------------------------------------------------------------ transitions

    def _relax(self, prepared: PreparedModeChange, *, confirmed: bool) -> ModeOutcome:
        # Enforced here even if the preparation was forged or the policy check was skipped.
        if self._current.runtime_downgrade != "confirm" or not confirmed or self._dispatch_blocked:
            return self._refuse("denied", ApprovalModeCode.DENIED)
        before = self._snapshot()
        fallback: ApprovalSettings = self._current
        deadline: float = self._clock() + self._current.mode_lease_s
        if self._fallback is not None and self._lease_deadline is not None:
            # A nested weakening keeps the original fallback and deadline.
            fallback, deadline = self._fallback, self._lease_deadline
        after = self._build(prepared.after, self._revision + 1, fallback, deadline)
        event = self._event("relax", "applied", ApprovalModeCode.CHANGED, after, before)
        try:
            self._record(event)
        except Exception:  # audit first: an unrecorded weakening is never applied
            self._dispatch_blocked = True
            return ModeOutcome("denied", self._snapshot())
        self._apply(prepared.after, fallback, deadline)
        return ModeOutcome("applied", self._snapshot())

    def _tighten(self, prepared: PreparedModeChange) -> ModeOutcome:
        before = self._snapshot()
        if prepared.keeps_lease:
            self._apply(prepared.after, self._fallback, self._lease_deadline)
        else:
            self._apply(prepared.after, None, None)
        self._emit("tighten", "applied", ApprovalModeCode.CHANGED, previous=before)
        return ModeOutcome("applied", self._snapshot())

    def _expire_if_due(self) -> None:
        if self._fallback is None or self._lease_deadline is None:
            return
        if self._clock() < self._lease_deadline:
            return
        before = self._snapshot(now=self._lease_deadline)
        self._apply(self._fallback, None, None)  # revoke first, then try to record
        self._emit("expire", "applied", ApprovalModeCode.EXPIRED, previous=before)

    def _apply(
        self,
        settings: ApprovalSettings,
        fallback: ApprovalSettings | None,
        deadline: float | None,
    ) -> None:
        self._current = settings
        self._fallback = fallback
        self._lease_deadline = deadline
        self._revision += 1
        self._prepared = None  # bound to the old revision
        for callback in self._subscribers:
            callback(self._revision)

    # ------------------------------------------------------------------ snapshots and audit

    def _custom(self, settings: ApprovalSettings) -> bool:
        """Whether explicit fields changed the preset, so its name alone would mislead."""
        preset = _pure_preset(settings.mode)
        fields = (*_CHANNEL_FIELDS, "timeout_s", "max_prompts")
        return any(getattr(settings, field) != getattr(preset, field) for field in fields)

    def _build(
        self,
        settings: ApprovalSettings,
        revision: int,
        fallback: ApprovalSettings | None,
        deadline: float | None,
        now: float | None = None,
    ) -> ApprovalModeSnapshot:
        remaining: int | None = None
        if fallback is not None and deadline is not None:
            left = deadline - (self._clock() if now is None else now)
            remaining = min(900, max(0, math.ceil(left)))
        return ApprovalModeSnapshot(
            settings=settings,
            revision=revision,
            custom=self._custom(settings),
            fallback=fallback if remaining is not None else None,
            lease_remaining_s=remaining,
            dispatch_blocked=self._dispatch_blocked,
        )

    def _snapshot(self, now: float | None = None) -> ApprovalModeSnapshot:
        return self._build(self._current, self._revision, self._fallback, self._lease_deadline, now)

    def _refuse(self, result: ModeResult, code: ApprovalModeCode) -> ModeOutcome:
        self._emit("request", "denied", code, previous=None)
        return ModeOutcome(result, self._snapshot())

    def _emit(
        self,
        action: Literal["startup", "tighten", "relax", "expire", "request"],
        result: Literal["applied", "denied", "noop"],
        code: ApprovalModeCode,
        *,
        previous: ApprovalModeSnapshot | None,
    ) -> None:
        """Record an event about the state now; a failure latches dispatch closed."""
        try:
            self._record(self._event(action, result, code, self._snapshot(), previous))
        except Exception:
            self._dispatch_blocked = True

    def _event(
        self,
        action: Literal["startup", "tighten", "relax", "expire", "request"],
        result: Literal["applied", "denied", "noop"],
        code: ApprovalModeCode,
        current: ApprovalModeSnapshot,
        previous: ApprovalModeSnapshot | None,
    ) -> SecurityEvent:
        return SecurityEvent(
            timestamp=self._wall_clock(),
            session_id=self._session_id,
            event_type=EventType.APPROVAL_MODE_CONTROL,
            server_id=self._server_id,
            verdict=Verdict.BLOCK if result == "denied" else Verdict.ALLOW,
            layer=DecisionLayer.ESCALATION,
            reason_codes=(code.value,),
            approval_mode=_telemetry(current),
            approval_mode_previous=None if previous is None else _telemetry(previous),
            approval_mode_action=action,
            approval_mode_result=result,
        )


def _telemetry(snapshot: ApprovalModeSnapshot) -> ApprovalModeTelemetry:
    return ApprovalModeTelemetry(
        settings=snapshot.settings,
        revision=snapshot.revision,
        custom=snapshot.custom,
        fallback_mode=None if snapshot.fallback is None else snapshot.fallback.mode,
        lease_remaining_s=snapshot.lease_remaining_s,
    )
