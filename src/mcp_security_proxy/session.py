"""The session factory: one proxy session's layers, wired once for every caller (ADR-0019 §2).

``run`` builds its session here, and the in-process evaluation harness calls the same factory,
so the evaluated pipeline is the shipped pipeline. Callers may override only the arguments of
:func:`build_session`: the event sink, the approver, the pin and inspection store paths, the
guard model directory and the marking boundary. Every default reproduces ``run``.

Nothing here starts the upstream, reads the client's messages or configures logging; the
transport and the command line own those. ``run`` configures logging after the startup checks
pass and before :meth:`Session.start`, as it always has.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

import platformdirs

from mcp_security_proxy.core import (
    DEFAULT_MAX_RESULT_BYTES,
    ApprovalModePolicy,
    ApprovalModeSource,
    Approver,
    DecisionContext,
    DefenseMode,
    EventSink,
    FlowSettings,
    FlowState,
    GuardSettings,
    IntentSettings,
    IntentSource,
    ProvenanceSettings,
    ResultMarker,
    SecretTaint,
    marks_results,
    uses_guard,
)
from mcp_security_proxy.escalation import (
    ApprovalModeController,
    ApprovalTable,
    ElicitationApprover,
)
from mcp_security_proxy.escalation.endpoint import ApprovalEndpoint, new_instance
from mcp_security_proxy.escalation.protocol import ControlService
from mcp_security_proxy.escalation.terminal import TerminalApprover
from mcp_security_proxy.guard import ArtifactError, LocalGuard, RegistryError, open_guard
from mcp_security_proxy.marking import new_marker
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.inspections import InspectionStoreError, JsonInspectionStore
from mcp_security_proxy.policy.loader import PolicyError, load_policy
from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.policy.review import review_store_beside
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.router.indicators import MetadataIndicatorScanner
from mcp_security_proxy.telemetry import JsonlEventSink, default_events_path

if TYPE_CHECKING:
    from mcp_security_proxy.intent.provenance import LocalProvenance

__all__ = ["Session", "SessionError", "SessionOptions", "build_session", "default_policy_path"]


def default_policy_path() -> Path:
    """The policy file ``run`` reads when no ``--policy`` is given."""
    return platformdirs.user_config_path("mcp-security-proxy", appauthor=False) / "policy.toml"


def _validate_provenance_settings(settings: ProvenanceSettings | None) -> None:
    if settings is None:
        return
    from mcp_security_proxy.intent.provenance import compile_exemptions

    try:
        compile_exemptions(settings)
    except ValueError:
        raise PolicyError("Invalid provenance configuration") from None


@dataclass(frozen=True)
class SessionOptions:
    """What every session needs: the ``run`` arguments that are not the upstream command."""

    server_id: str
    mode: DefenseMode
    policy: Path | None = None  # None: default_policy_path(); unused in mode none
    events: Path | None = None  # None: the default sanitized events path; unused with a sink


class SessionError(Exception):
    """A startup check failed before anything started; the message is one fixed line.

    Raised for an invalid policy, unreadable tool inspection records or an unavailable local
    guard. The message carries no file contents or upstream text.
    """


class Session:
    """One session's wired layers and the resources the factory opened for it.

    ``approval_endpoint`` is the optional terminal approval endpoint (ADR-0011 §1d); the
    transport enters and leaves it. :meth:`start` begins background work; :meth:`close`
    releases what the factory opened, in the order ``run`` always has: provenance, then the
    local guard, then the event sink. A sink passed to :func:`build_session` belongs to the
    caller and is not closed here.
    """

    def __init__(
        self,
        *,
        pipeline: DefensePipeline,
        ctx: DecisionContext,
        marker: ResultMarker | None,
        approval_endpoint: ApprovalEndpoint | None,
        sink: EventSink,
        resources: _Resources,
        max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
    ) -> None:
        self.max_result_bytes = max_result_bytes
        self.pipeline = pipeline
        self.ctx = ctx
        self.marker = marker  # None in mode none: no marking (ADR-0006 §7)
        self.approval_endpoint = approval_endpoint
        self.sink = sink
        self._resources = resources

    def start(self) -> None:
        """Start the local guard's background warm-up, if any; never waits for readiness."""
        if self._resources.guard is not None:
            self._resources.guard.start()

    def close(self) -> None:
        """Release the session's resources; later calls do nothing."""
        self._resources.release()


class _Resources:
    """Resources the factory opened, released in a fixed order even after a partial build."""

    def __init__(self) -> None:
        self.provenance: LocalProvenance | None = None
        self.guard: LocalGuard | None = None
        self.sink: JsonlEventSink | None = None
        self._released = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        try:
            if self.provenance is not None:
                self.provenance.close()
        finally:
            try:
                if self.guard is not None:
                    # Do not hold client shutdown for in-flight inference.
                    self.guard.close(timeout=0)
            finally:
                if self.sink is not None:
                    self.sink.close()


def build_session(
    options: SessionOptions,
    *,
    sink: EventSink | None = None,
    approver: Approver | None = None,
    pins: Path | None = None,
    inspections: Path | None = None,
    models_dir: Path | None = None,
    marker: ResultMarker | None = None,
) -> Session:
    """Load the policy, open the stores and the guard, and wire the pipeline (ADR-0019 §2).

    The checks run in ``run``'s order, before anything is created that needs releasing: the
    policy is loaded and the pin store selected (mode ``none`` needs neither), then the tool
    inspection records are validated and the local guard's static checks run (guard modes
    only). A failed check raises :class:`SessionError`.

    Overrides, each defaulting to what ``run`` does:

    * ``sink``: record events here instead of a new JSONL file at ``options.events``.
    * ``approver``: use this approver instead of the policy's ``[approval]`` wiring (the
      approval mode controller, the terminal approver and its endpoint are then not built).
      Without it and without an ``[approval]`` section, every ``ESCALATE`` blocks.
    * ``pins``, ``inspections``: the pin and tool inspection store paths (``None``: the default
      paths).
    * ``models_dir``: where the local guard looks for model files (guard modes only).
    * ``marker``: the result marker, for a seeded boundary (modes that mark results only; mode
      ``none`` never marks).
    """
    # The client link is distinct from the proxy UUID below and is captured once per session.
    client_session_id = os.environ.get("CLAUDE_CODE_SESSION_ID")
    policy: PolicyEngine | None = None
    pin_store: JsonPinStore | None = None
    session_marker: ResultMarker | None = None
    local_guard: LocalGuard | None = None
    inspection_store: JsonInspectionStore | None = None
    settings = GuardSettings()
    approval: ApprovalModePolicy | None = None  # no [approval]: every ESCALATE blocks
    intent_settings: IntentSettings | None = None
    intent_source: IntentSource | None = None
    provenance_settings = None
    metadata_indicator: Literal["withhold", "warn"] = "withhold"
    name_collision: Literal["withhold", "warn"] = "withhold"
    taint_ledger: SecretTaint | None = None
    secret_echo: Literal["escalate", "block"] = "escalate"  # noqa: S105 - an action
    unnamed_sensitive: Literal["escalate", "allow"] = "escalate"
    flow_state: FlowState | None = None
    flow_settings = FlowSettings()
    max_result_bytes = DEFAULT_MAX_RESULT_BYTES
    if marks_results(options.mode):
        policy_path = options.policy if options.policy is not None else default_policy_path()
        try:
            # Relative path constraints resolve against the working directory, which the
            # upstream inherits (cwd=None).
            config = load_policy(policy_path)
            policy = PolicyEngine(config, root=Path.cwd())
            settings = config.guard or GuardSettings()
            metadata_indicator = config.defaults.metadata_indicator
            name_collision = config.defaults.name_collision
            max_result_bytes = config.defaults.max_result_bytes
            approval = config.approval.mode_policy() if config.approval is not None else None
            intent_settings = config.intent
            provenance_settings = config.provenance
            secret_echo = config.defaults.secret_echo
            unnamed_sensitive = config.defaults.unnamed_sensitive
            flow_settings = config.defaults.flow_settings()
            if flow_settings.untrusted_flow != "off":
                # ADR-0024: per-proxy taint always; the shared session marker (no content) only
                # when the client links the session (ADR-0013 section 4).
                from mcp_security_proxy.intent.flow import LocalFlowState

                flow_state = LocalFlowState(client_session_id)
            from mcp_security_proxy.intent.taint import SecretLedger

            taint_ledger = SecretLedger(config.defaults.secret_ledger_capacity)
            _validate_provenance_settings(provenance_settings)
            if intent_settings is not None:
                # Import and read the shared hook store only when explicitly enabled by policy.
                from mcp_security_proxy.intent.source import LocalIntentSource

                intent_source = LocalIntentSource(intent_settings, client_session_id)
        except PolicyError as exc:
            raise SessionError(str(exc)) from None
        pin_store = JsonPinStore(pins)  # selects the path only; no disk access yet
        # A fresh session boundary unless the caller seeds one (ADR-0007).
        session_marker = marker if marker is not None else new_marker()

    if uses_guard(options.mode):
        try:
            inspection_store = JsonInspectionStore(inspections)
            inspection_store.validate()
        except InspectionStoreError:
            raise SessionError("cannot read tool inspection records") from None
        try:
            # Static checks before upstream startup.
            local_guard = (
                open_guard(settings)
                if models_dir is None
                else open_guard(settings, models_dir=models_dir)
            )
        except (RegistryError, ArtifactError):
            raise SessionError("local guard is unavailable; run guard doctor") from None

    resources = _Resources()
    resources.guard = local_guard
    try:
        session_id = uuid.uuid4().hex  # once per session, never from the client
        provenance = None
        if provenance_settings is not None:
            from mcp_security_proxy.intent.provenance import LocalProvenance

            provenance = LocalProvenance(provenance_settings, session_id)
            resources.provenance = provenance
        if sink is None:
            events_path = (
                options.events
                if options.events is not None
                else default_events_path(session_id, datetime.now(UTC))
            )
            sink = resources.sink = JsonlEventSink(events_path)
        controller: ApprovalModeController | None = None
        mode_source: ApprovalModeSource | None = None
        endpoint: ApprovalEndpoint | None = None
        if approver is None and approval is not None:
            # ADR-0011 sections 1a-1d: the control events go through the session's event sink;
            # the startup event is recorded here. Forms reach the client through per-request
            # channels built by the transport; the terminal shares this controller and table.
            controller = ApprovalModeController(
                approval,
                record=sink.emit,
                session_id=session_id,
                server_id=options.server_id,
            )
            mode_source = controller
            table = ApprovalTable()
            terminal = TerminalApprover(controller, table)
            if approval.startup.terminal:
                instance = new_instance()
                service = ControlService(
                    terminal,
                    controller,
                    approval,
                    instance_id=instance.instance_id,
                    token=instance.token,
                )
                endpoint = ApprovalEndpoint(service, instance)
            approver = ElicitationApprover(controller, terminal=terminal, table=table)
        pipeline = DefensePipeline(
            policy,
            pin_store,
            sink,
            approver=approver,
            mode_source=mode_source,
            guard=local_guard,
            router=AdaptiveRouter() if options.mode is DefenseMode.ADAPTIVE else None,
            thresholds=local_guard.profile.default_thresholds if local_guard is not None else None,
            guard_settings=settings,
            inspection_store=inspection_store,
            metadata_scanner=MetadataIndicatorScanner(),
            metadata_indicator=metadata_indicator,
            intent_source=intent_source,
            intent_settings=intent_settings,
            provenance=provenance,
            provenance_settings=provenance_settings,
            name_collision=name_collision,
            taint=taint_ledger,
            secret_echo=secret_echo,
            unnamed_sensitive=unnamed_sensitive,
            flow=flow_state,
            flow_settings=flow_settings,
            review_store=review_store_beside(pin_store.path) if pin_store is not None else None,
        )
    except BaseException:
        resources.release()
        raise
    return Session(
        pipeline=pipeline,
        ctx=DecisionContext(session_id=session_id, mode=options.mode),
        marker=session_marker,
        approval_endpoint=endpoint,
        sink=sink,
        resources=resources,
        max_result_bytes=max_result_bytes,
    )
