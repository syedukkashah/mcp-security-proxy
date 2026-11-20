"""Approval through real SDK connections, in both protocol eras (ADR-0011)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from transport_harness import ERAS, SENTINEL_ARG, Era, FixtureUpstream, proxied

from mcp_security_proxy.core import (
    ApprovalChannelKind,
    ApprovalMode,
    ApprovalModePolicy,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSettings,
    DefenseMode,
    EscalationCode,
    EventType,
    GuardSettings,
)
from mcp_security_proxy.escalation import ApprovalModeController, ElicitationApprover
from mcp_security_proxy.transport.approval import INPUT_KEY, ModernChannel, form_capable

ARGUMENTS = {"text": SENTINEL_ARG}


def code_of(params: types.ElicitRequestFormParams) -> str:
    return params.message.splitlines()[0].removeprefix("Approval code: ")


def answer(params: types.ElicitRequestFormParams, action: str = "accept") -> types.ElicitResult:
    return types.ElicitResult.model_validate(
        {"action": action, "content": {"approval_code": code_of(params)}}
    )


async def accept_form(context: Any, params: Any) -> types.ElicitResult:
    return answer(params)


def form_of(result: types.InputRequiredResult) -> types.ElicitRequestFormParams:
    assert set(result.input_requests) == {INPUT_KEY}
    params = result.input_requests[INPUT_KEY].params
    assert isinstance(params, types.ElicitRequestFormParams)
    assert SENTINEL_ARG in params.message
    assert params.requested_schema == {
        "type": "object",
        "properties": {
            "approval_code": {
                "type": "string",
                "title": "Approval code",
                "minLength": 6,
                "maxLength": 6,
            }
        },
        "required": ["approval_code"],
    }
    return params


def calls(handle: Any) -> list[Any]:
    return [event for event in handle.events if event.event_type is EventType.CALL_CHECKED]


async def ask(handle: Any, **kwargs: Any) -> Any:
    return await handle.session.call_tool("ask", ARGUMENTS, allow_input_required=True, **kwargs)


async def retry(handle: Any, pending: types.InputRequiredResult, **kwargs: Any) -> Any:
    return await ask(
        handle,
        request_state=pending.request_state,
        input_responses={INPUT_KEY: answer(form_of(pending))},
        **kwargs,
    )


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_approval_runs_exactly_one_call_and_keeps_subjects_out_of_events(
    tmp_path: Path, client_era: Era, caplog: pytest.LogCaptureFixture
) -> None:
    upstream = FixtureUpstream()
    approver = ElicitationApprover(ApprovalSettings())
    forms = []

    async def respond(context: Any, params: Any) -> types.ElicitResult:
        forms.append(params)
        assert SENTINEL_ARG in params.message
        return answer(params)

    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=approver,
        elicitation_callback=respond,
    ) as p:
        await p.session.list_tools()
        result = await ask(p)
        state = None
        if client_era == "modern":
            assert isinstance(result, types.InputRequiredResult)
            assert not upstream.calls
            assert calls(p)[0].approval_outcome is ApprovalOutcome.PENDING
            state = result.request_state
            form_of(result)
            result = await retry(p, result)
        assert isinstance(result, types.CallToolResult)
        assert not result.is_error
        assert upstream.calls == ["ask"]
        assert len(forms) == (1 if client_era == "handshake" else 0)
        assert approver._questions["test-session"] == 1
        assert calls(p)[-1].approval_outcome is ApprovalOutcome.APPROVED
        assert len(calls(p)) == (1 if client_era == "handshake" else 2)
        if state is not None:
            assert calls(p)[0].approval_ref == calls(p)[1].approval_ref
            assert state not in p.events_json()
        assert SENTINEL_ARG not in p.events_json()
        assert SENTINEL_ARG not in caplog.text
        if client_era == "handshake":
            assert code_of(forms[0]) not in p.events_json()


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
@pytest.mark.parametrize("action", ["decline", "cancel", "wrong_code", "extra_field"])
async def test_bad_answers_never_dispatch_or_fall_back(
    tmp_path: Path, client_era: Era, action: str
) -> None:
    upstream = FixtureUpstream()
    shown = []

    def response(params: Any) -> types.ElicitResult:
        shown.append(params)
        if action in ("decline", "cancel"):
            return answer(params, action)
        content = {"approval_code": code_of(params)}
        content["extra" if action == "extra_field" else "approval_code"] = "wrong"
        return types.ElicitResult(action="accept", content=content)

    async def respond(context: Any, params: Any) -> types.ElicitResult:
        return response(params)

    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(ApprovalSettings()),
        elicitation_callback=respond,
    ) as p:
        await p.session.list_tools()
        result = await ask(p)
        if client_era == "modern":
            result = await ask(
                p,
                request_state=result.request_state,
                input_responses={INPUT_KEY: response(form_of(result))},
            )
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert not upstream.calls
        assert len(shown) == 1
        assert calls(p)[-1].approval_outcome is ApprovalOutcome.DENIED
        assert "escalation.denied" in calls(p)[-1].reason_codes


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
@pytest.mark.parametrize(("configured", "capable"), [(False, True), (True, False), (False, False)])
async def test_approval_requires_configuration_and_a_request_capability(
    tmp_path: Path, client_era: Era, configured: bool, capable: bool
) -> None:
    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(ApprovalSettings()) if configured else None,
        elicitation_callback=accept_form if capable else None,
    ) as p:
        await p.session.list_tools()
        result = await ask(p)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert not upstream.calls
        assert "escalation.unavailable" in calls(p)[-1].reason_codes
        assert len(calls(p)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_a_policy_block_never_shows_a_form(tmp_path: Path, client_era: Era) -> None:
    upstream = FixtureUpstream()

    async def forbidden(context: Any, params: Any) -> types.ElicitResult:
        pytest.fail("a deterministic block must never ask for approval")

    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(ApprovalSettings()),
        elicitation_callback=forbidden,
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("danger", ARGUMENTS, allow_input_required=True)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert not upstream.calls
        assert calls(p)[0].approval_outcome is None


@pytest.mark.anyio
@pytest.mark.parametrize("change", ["replay", "arguments", "state", "descriptor", "mode"])
async def test_modern_answer_is_bound_and_single_use(tmp_path: Path, change: str) -> None:
    upstream = FixtureUpstream()
    modes = ApprovalModeController(
        ApprovalModePolicy(startup=ApprovalSettings()),
        record=lambda event: None,
        session_id="test-session",
        server_id="fx",
    )
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era="modern",
        approver=ElicitationApprover(modes),
        mode_source=modes,
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        pending = await ask(p)
        assert isinstance(pending, types.InputRequiredResult)
        params = form_of(pending)
        state = pending.request_state
        arguments = ARGUMENTS
        if change == "replay":
            result = await retry(p, pending)
            assert not result.is_error
        elif change == "arguments":
            arguments = {"text": "changed"}
        elif change == "state":
            state = "forged-state"
        elif change == "descriptor":
            upstream.tools = [
                tool.model_copy(update={"description": "changed"}) for tool in upstream.tools
            ]
            await p.session.list_tools()
        else:
            prepared = modes.prepare(ApprovalMode.TERMINAL_ONLY, expected_revision=0)
            assert prepared.prepared is not None
            assert modes.commit(prepared.prepared.prepared_id).result == "applied"
        result = await p.session.call_tool(
            "ask",
            arguments,
            allow_input_required=True,
            request_state=state,
            input_responses={INPUT_KEY: answer(params)},
        )
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert upstream.calls == (["ask"] if change == "replay" else [])
        assert len(calls(p)) == (3 if change == "replay" else 2)
        assert SENTINEL_ARG not in p.events_json()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "malformed", ["no_response", "no_state", "oversized_state", "extra_response"]
)
async def test_malformed_modern_answer_is_a_denial_without_a_new_question(
    tmp_path: Path, malformed: str
) -> None:
    upstream = FixtureUpstream()
    approver = ElicitationApprover(ApprovalSettings())
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era="modern",
        approver=approver,
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        pending = await ask(p)
        response = answer(form_of(pending))
        state = pending.request_state
        responses = {INPUT_KEY: response}
        if malformed == "no_response":
            responses = None
        elif malformed == "no_state":
            state = None
        elif malformed == "oversized_state":
            state = "x" * 257
        else:
            responses["other"] = response
        result = await ask(p, request_state=state, input_responses=responses)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert not upstream.calls
        assert approver._questions["test-session"] == 1


@pytest.mark.anyio
async def test_modern_capability_is_read_on_every_request(tmp_path: Path, monkeypatch: Any) -> None:
    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era="modern",
        approver=ElicitationApprover(ApprovalSettings()),
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        pending = await ask(p)
        stamp = p.session._stamp

        def no_forms(data: Any, options: Any) -> None:
            stamp(data, options)
            data["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = {}

        monkeypatch.setattr(p.session, "_stamp", no_forms)
        result = await retry(p, pending)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert not upstream.calls


@pytest.mark.anyio
async def test_handshake_wait_times_out_and_releases_the_form_slot(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    shown = anyio.Event()

    async def hang(context: Any, params: Any) -> types.ElicitResult:
        shown.set()
        await anyio.sleep_forever()

    approver = ElicitationApprover(ApprovalSettings(timeout_s=0.03))
    async with proxied(
        upstream.connector(),
        tmp_path,
        approver=approver,
        elicitation_callback=hang,
    ) as p:
        await p.session.list_tools()
        with anyio.fail_after(2):
            result = await ask(p)
        assert shown.is_set()
        assert result.is_error
        assert not upstream.calls
        assert calls(p)[0].approval_outcome is ApprovalOutcome.TIMEOUT
        assert approver._slot is None


@pytest.mark.anyio
async def test_cancelled_handshake_call_withdraws_the_question(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    shown = anyio.Event()

    async def hang(context: Any, params: Any) -> types.ElicitResult:
        shown.set()
        await anyio.sleep_forever()

    approver = ElicitationApprover(ApprovalSettings())
    async with proxied(
        upstream.connector(),
        tmp_path,
        approver=approver,
        elicitation_callback=hang,
    ) as p:
        await p.session.list_tools()
        task = asyncio.create_task(ask(p))
        with anyio.fail_after(2):
            await shown.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with anyio.fail_after(2):
            while approver._slot is not None:
                await anyio.sleep(0)
        assert not upstream.calls


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_upstream_readiness_precedes_the_final_approval_gate(
    tmp_path: Path, client_era: Era, monkeypatch: Any
) -> None:
    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(ApprovalSettings()),
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        steps = []
        prepare, check, send = (
            p.proxy.upstream.prepare_call,
            p.proxy._pipeline.check_call,
            p.proxy.upstream.call_tool,
        )

        async def ready() -> None:
            steps.append("ready")
            await prepare()

        async def checked(*args: Any, **kwargs: Any) -> Any:
            steps.append("check")
            return await check(*args, **kwargs)

        async def sent(*args: Any, **kwargs: Any) -> Any:
            assert kwargs["prepared"] is True
            steps.append("send")
            return await send(*args, **kwargs)

        monkeypatch.setattr(p.proxy.upstream, "prepare_call", ready)
        monkeypatch.setattr(p.proxy._pipeline, "check_call", checked)
        monkeypatch.setattr(p.proxy.upstream, "call_tool", sent)
        result = await ask(p)
        if client_era == "modern":
            result = await retry(p, result)
        assert not result.is_error
        assert steps == (["ready", "check"] if client_era == "modern" else []) + [
            "ready",
            "check",
            "send",
        ]


@pytest.mark.parametrize(
    ("capabilities", "expected"),
    [
        (None, False),
        ({}, False),
        ({"elicitation": {}}, True),
        ({"elicitation": {"url": {}}}, False),
        ({"elicitation": {"form": {}}}, True),
    ],
)
def test_form_capability_shapes(capabilities: Any, expected: bool) -> None:
    parsed = None if capabilities is None else types.ClientCapabilities.model_validate(capabilities)
    assert form_capable(parsed) is expected


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_terminal_pending_is_a_fixed_block_even_for_a_form_capable_client(
    tmp_path: Path, client_era: Era
) -> None:
    class PendingTerminal:
        async def request(self, subject: Any, ctx: Any, **kwargs: Any) -> ApprovalResult:
            assert kwargs["reserve_question"]()
            return ApprovalResult(
                outcome=ApprovalOutcome.PENDING,
                code=EscalationCode.PENDING,
                channel=ApprovalChannelKind.TERMINAL,
                approval_ref="a" * 32,
                mode_revision=kwargs["mode_revision"],
            )

    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(
            ApprovalSettings(in_chat=False),
            terminal=PendingTerminal(),
        ),
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        result = await ask(p)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert result.content == [
            types.TextContent(
                text="Approval is pending. Run mcp-security-proxy approve in another terminal, "
                "then repeat the tool call after approval."
            )
        ]
        assert not upstream.calls
        assert calls(p)[0].approval_channel is ApprovalChannelKind.TERMINAL
        assert SENTINEL_ARG not in result.model_dump_json()


@pytest.mark.anyio
async def test_modern_pending_expires_before_the_answer(tmp_path: Path) -> None:
    now = [0.0]
    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era="modern",
        approver=ElicitationApprover(ApprovalSettings(), clock=lambda: now[0]),
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        pending = await ask(p)
        now[0] = 121.0
        result = await retry(p, pending)
        assert result.is_error
        assert not upstream.calls
        assert calls(p)[-1].approval_outcome is ApprovalOutcome.TIMEOUT


@pytest.mark.anyio
@pytest.mark.parametrize("mode", [DefenseMode.ALWAYS, DefenseMode.ADAPTIVE])
async def test_human_wait_is_excluded_from_the_guarded_upstream_budget(
    tmp_path: Path, mode: DefenseMode
) -> None:
    upstream = FixtureUpstream()

    async def delayed(context: Any, params: Any) -> types.ElicitResult:
        await anyio.sleep(0.15)
        return answer(params)

    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=mode,
        approver=ElicitationApprover(ApprovalSettings()),
        elicitation_callback=delayed,
        guard_settings=GuardSettings(request_deadline_s=0.1, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()
        result = await ask(p)
        assert not result.is_error
        assert upstream.calls == ["ask"]
        assert len(calls(p)) == 1
        assert calls(p)[0].approval_wait_ms >= 100


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_a_control_audit_failure_prevents_upstream_dispatch(
    tmp_path: Path, client_era: Era
) -> None:
    def fail_record(event: Any) -> None:
        raise OSError("private-audit-sentinel")

    modes = ApprovalModeController(
        ApprovalModePolicy(startup=ApprovalSettings()),
        record=fail_record,
        session_id="test-session",
        server_id="fx",
    )
    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(modes),
        mode_source=modes,
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", ARGUMENTS, allow_input_required=True)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert not upstream.calls
        assert "escalation.dispatch_blocked" in calls(p)[0].reason_codes
        assert "private-audit-sentinel" not in p.events_json()


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
@pytest.mark.parametrize("when", ["readiness", "form", "send"])
async def test_mode_change_respects_the_upstream_handoff_boundary(
    tmp_path: Path, client_era: Era, when: str, monkeypatch: Any
) -> None:
    modes = ApprovalModeController(
        ApprovalModePolicy(startup=ApprovalSettings()),
        record=lambda event: None,
        session_id="test-session",
        server_id="fx",
    )

    def tighten() -> None:
        prepared = modes.prepare(ApprovalMode.TERMINAL_ONLY, expected_revision=0)
        assert prepared.prepared is not None
        assert modes.commit(prepared.prepared.prepared_id).result == "applied"

    async def respond(context: Any, params: Any) -> types.ElicitResult:
        if when == "form":
            tighten()
        return answer(params)

    upstream = FixtureUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era=client_era,
        approver=ElicitationApprover(modes),
        mode_source=modes,
        elicitation_callback=respond,
    ) as p:
        await p.session.list_tools()
        if when == "readiness":
            prepare = p.proxy.upstream.prepare_call

            async def ready() -> None:
                await prepare()
                tighten()

            monkeypatch.setattr(p.proxy.upstream, "prepare_call", ready)
        elif when == "send":
            session = p.proxy.upstream._session
            assert session is not None
            send = session.call_tool

            async def started(*args: Any, **kwargs: Any) -> Any:
                # The SDK send has begun: later changes do not retract this call.
                tighten()
                return await send(*args, **kwargs)

            monkeypatch.setattr(session, "call_tool", started)
        result = await ask(p)
        if isinstance(result, types.InputRequiredResult):
            if when == "form":
                tighten()
            result = await retry(p, result)
        assert isinstance(result, types.CallToolResult)
        assert bool(result.is_error) is (when != "send")
        assert upstream.calls == (["ask"] if when == "send" else [])
        assert modes.snapshot().revision == 1


@pytest.mark.anyio
@pytest.mark.parametrize("change", ["tighten", "lease_expiry"])
async def test_invalidated_modern_pending_is_not_delivered(
    tmp_path: Path, change: str, monkeypatch: Any
) -> None:
    now = [0.0]
    modes = ApprovalModeController(
        ApprovalModePolicy(
            startup=ApprovalSettings(
                runtime_downgrade="confirm",
                mode_lease_s=30,
            )
        ),
        record=lambda event: None,
        session_id="test-session",
        server_id="fx",
        clock=lambda: now[0],
    )
    if change == "lease_expiry":
        prepared = modes.prepare(ApprovalMode.IN_CHAT, expected_revision=0)
        assert prepared.prepared is not None
        assert modes.commit(prepared.prepared.prepared_id, confirmed=True).result == "applied"
    initial_revision = modes.snapshot().revision
    recorded = []
    original_ask = ModernChannel.ask

    def invalidate() -> None:
        if change == "lease_expiry":
            now[0] = 31.0  # The final gate must enforce expiry even without the timer.
        else:
            prepared = modes.prepare(
                ApprovalMode.TERMINAL_ONLY,
                expected_revision=initial_revision,
            )
            assert prepared.prepared is not None
            assert modes.commit(prepared.prepared.prepared_id).result == "applied"

    async def race(channel: ModernChannel, form: Any) -> None:
        await original_ask(channel, form)
        recorded.append(form)
        # The form task completes, then the state changes before its awaiting request resumes.
        asyncio.get_running_loop().call_soon(invalidate)

    monkeypatch.setattr(ModernChannel, "ask", race)
    upstream = FixtureUpstream()
    approver = ElicitationApprover(modes, clock=lambda: now[0])
    async with proxied(
        upstream.connector(),
        tmp_path,
        client_era="modern",
        approver=approver,
        mode_source=modes,
        elicitation_callback=accept_form,
    ) as p:
        await p.session.list_tools()
        result = await ask(p)
        assert isinstance(result, types.CallToolResult)
        assert result.is_error
        assert "escalation.stale" in result.content[0].text
        assert "escalation.pending" not in result.content[0].text
        assert len(recorded) == 1
        assert not approver._table.is_pending(recorded[0].approval_id)
        assert not upstream.calls
        (event,) = calls(p)
        assert event.approval_mode.revision == initial_revision + 1
        assert "escalation.stale" in event.reason_codes
        assert SENTINEL_ARG not in result.model_dump_json()
        assert recorded[0].approval_id not in p.events_json()
        assert code_of(recorded[0]) not in p.events_json()
