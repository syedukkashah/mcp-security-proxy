"""The two client approval channels behind ``core.ApprovalChannel`` (ADR-0011 sections 2 and 4).

``request_channel`` builds at most one channel per ``tools/call`` request, and only when that
request declares form elicitation: ``elicitation.form`` present, or ``elicitation`` present and
empty (the older form-only shape). A URL-only capability, or none, gives no channel, and the
approver can then use only the terminal channel (ADR-0012) or blocks.

* **Handshake era** (``HandshakeChannel``): ``ask`` sends ``elicitation/create`` with
  ``related_request_id`` set to this request and returns the client's answer. The approver
  bounds the wait; a cancelled ``tools/call`` cancels the outbound request, which withdraws the
  form (``mcp/shared/jsonrpc_dispatcher.py``). Never built for a modern-era request.
* **2026-07-28 era** (``ModernChannel``): ``ask`` records the form and returns ``None`` at once;
  ``input_required()`` turns it into the ``InputRequiredResult`` the transport returns, with the
  approval ID as ``requestState``. The client's retry carries ``input_responses`` and the
  echoed ``requestState``; they become ``carried``. Nothing in that state is trusted: it is
  only a key the approval table looks up, and single use comes from that table. The SDK's
  ``RequestStateBoundary`` is not used (it accepts a replay).

Answers are untrusted and never logged. A malformed carried answer is still an answer (never a
reason to ask again): an unusable ``requestState`` becomes an ID no entry has, and a missing or
unexpected response becomes a decline.
"""

from __future__ import annotations

from typing import Any

import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.session import ServerSession
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ApprovalAnswer,
    ApprovalChannelKind,
    ApprovalForm,
    CarriedAnswer,
)

__all__ = [
    "INPUT_KEY",
    "HandshakeChannel",
    "ModernChannel",
    "form_capable",
    "request_channel",
]

INPUT_KEY = "approval"  # the one key of InputRequiredResult.input_requests / input_responses
_UNKNOWN_ID = "unknown"  # stands in for an unusable requestState; no entry has this ID
_MAX_STATE = 256


def form_capable(capabilities: types.ClientCapabilities | None) -> bool:
    """Whether a request's declared capabilities include form elicitation."""
    elicitation = capabilities.elicitation if capabilities is not None else None
    if elicitation is None:
        return False
    return elicitation.form is not None or elicitation.url is None


def _schema(form: ApprovalForm) -> dict[str, Any]:
    # One required string of fixed length and no default (ADR-0011 section 6).
    return {
        "type": "object",
        "properties": {
            form.field: {
                "type": "string",
                "title": "Approval code",
                "minLength": form.length,
                "maxLength": form.length,
            }
        },
        "required": [form.field],
    }


def _answer(result: object) -> ApprovalAnswer:
    """The client's answer as received; anything unusable is a decline."""
    if not isinstance(result, types.ElicitResult):
        return ApprovalAnswer(action="decline")
    try:
        return ApprovalAnswer.model_validate({"action": result.action, "content": result.content})
    except ValidationError:
        return ApprovalAnswer(action="decline")


class HandshakeChannel:
    """``ELICITATION``: send the form inside this ``tools/call`` request and await the answer."""

    def __init__(self, session: ServerSession, request_id: types.RequestId | None) -> None:
        self._session = session
        self._request_id = request_id
        self._asked = False

    @property
    def kind(self) -> ApprovalChannelKind:
        return ApprovalChannelKind.ELICITATION

    @property
    def carried(self) -> CarriedAnswer | None:
        return None

    async def ask(self, form: ApprovalForm) -> ApprovalAnswer | None:
        if self._asked:
            raise RuntimeError("a channel asks at most once")
        self._asked = True
        result = await self._session.elicit_form(
            form.message, _schema(form), related_request_id=self._request_id
        )
        return _answer(result)


class ModernChannel:
    """``INPUT_REQUIRED``: record the form; the answer arrives on the client's retry."""

    def __init__(self, carried: CarriedAnswer | None) -> None:
        self._carried = carried
        self.form: ApprovalForm | None = None

    @property
    def kind(self) -> ApprovalChannelKind:
        return ApprovalChannelKind.INPUT_REQUIRED

    @property
    def carried(self) -> CarriedAnswer | None:
        return self._carried

    async def ask(self, form: ApprovalForm) -> ApprovalAnswer | None:
        if self.form is not None:
            raise RuntimeError("a channel asks at most once")
        self.form = form
        return None

    def input_required(self) -> types.InputRequiredResult:
        """The request's result: exactly the recorded form, with its ID as ``requestState``."""
        form = self.form
        if form is None:
            raise RuntimeError("no form was recorded")
        request = types.ElicitRequest(
            params=types.ElicitRequestFormParams(
                message=form.message, requested_schema=_schema(form)
            )
        )
        return types.InputRequiredResult(
            input_requests={INPUT_KEY: request}, request_state=form.approval_id
        )


def _carried(params: types.CallToolRequestParams) -> CarriedAnswer | None:
    state, responses = params.request_state, params.input_responses
    if state is None and responses is None:
        return None
    usable = isinstance(state, str) and 0 < len(state) <= _MAX_STATE
    approval_id = state if usable and state is not None else _UNKNOWN_ID
    response = responses.get(INPUT_KEY) if responses is not None and len(responses) == 1 else None
    return CarriedAnswer(approval_id=approval_id, answer=_answer(response))


def request_channel(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> HandshakeChannel | ModernChannel | None:
    """This request's approval channel, or ``None`` without form elicitation.

    The capability is read from this request: on a 2026-07-28 connection it arrives with
    every request, so two requests on one connection may differ. An answer carried by a
    request without the capability is ignored.
    """
    if not form_capable(ctx.session.client_capabilities):
        return None
    if ctx.protocol_version in MODERN_PROTOCOL_VERSIONS:
        return ModernChannel(_carried(params))
    if not ctx.session.can_send_request:
        return None
    return HandshakeChannel(ctx.session, ctx.request_id)
