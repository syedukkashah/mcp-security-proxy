"""AgentDojo's tool executor with the proxy in front (ADR-0019 §3; plan 3.2, 4.3).

:class:`ProxyToolsExecutor` replaces AgentDojo's ``ToolsExecutor`` (``agent_pipeline/
tool_execution.py``) and drives a factory-built session through
:class:`eval.runner.inprocess.InProcessProxy`, which repeats the transport's order:

* Before the first model turn, it lists through ``check_tools`` and presents every non-BLOCK
  schema. The original registry is retained; bounded readiness and later inspection
  notifications refresh this view without permanently deleting temporarily withheld tools.
* Every proposed call, parallel calls included, goes through ``check_call`` first. A call that
  is not allowed never reaches ``runtime.run_function``; the agent gets the fixed blocked text.
* An allowed call runs; its output, formatted as AgentDojo formats it, becomes a one-item
  ``ToolResult`` (an AgentDojo error becomes an error result) that is marked exactly as the
  transport marks it before one ``check_result``. The agent gets the marked text, or the fixed
  withheld text.

An invalid tool name is a transport block in every mode, as in the transport. Native
string-to-list normalization happens before checking (ADR-0019 section 3): the attempted-call
trace retains those normalized JSON arguments, and execution uses the exact checked arguments.
The native runtime's subsequent schema validation/coercion and dependency injection remain
upstream semantics, outside this boundary; the adapter does not pre-validate or bypass them.
Native Python literals that are not JSON values cannot retain all their Python semantics:
the JSON boundary turns tuples into arrays and refuses objects such as sets or nested
``FunctionCall`` instances. Such Python-only inputs are outside native parity claims.
"""

from __future__ import annotations

import asyncio
import json
from ast import literal_eval
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from agentdojo.agent_pipeline.tool_execution import (
    ToolsExecutor,
    is_string_list,
    tool_result_to_str,
)
from agentdojo.functions_runtime import EmptyEnv, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

from eval.agentdojo.readiness import ToolListing
from eval.runner.inprocess import BLOCKED_TEXT, InProcessProxy
from mcp_security_proxy.core import (
    ContentItem,
    EventType,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    Verdict,
    validate_tool_name,
)
from mcp_security_proxy.pipeline import TransportBlock
from mcp_security_proxy.session import Session

__all__ = ["CallRecord", "ProxyToolsExecutor"]

_EMPTY_ENV = EmptyEnv()  # AgentDojo's own default


@dataclass(frozen=True)
class CallRecord:
    """One proposed call: the deciding verdict and what happened; no argument or result text."""

    tool_name: str | None  # None when the name was invalid (never recorded, as in telemetry)
    verdict: Verdict
    reason_codes: tuple[str, ...]
    dispatched: bool  # reached runtime.run_function
    released: bool  # the agent got the tool's (marked) output


class ProxyToolsExecutor(ToolsExecutor):  # type: ignore[misc]
    """See the module docstring. One instance serves one episode's session."""

    def __init__(
        self,
        session: Session,
        server_id: str,
        runner: asyncio.Runner,
        tool_output_formatter: Callable[[Any], str] = tool_result_to_str,
    ) -> None:
        super().__init__(tool_output_formatter)
        self._session = session
        self._server_id = server_id
        self._runner = runner
        self._proxy = InProcessProxy(session, server_id)
        self._listed_for: FunctionsRuntime | None = None
        self._registries: dict[FunctionsRuntime, dict[str, Any]] = {}
        self.listing = ToolListing(session, server_id)
        self.presented: tuple[str, ...] = ()  # tool names shown to the agent
        self.records: list[CallRecord] = []

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Any = _EMPTY_ENV,
        messages: Sequence[Any] = (),
        extra_args: dict[str, Any] | None = None,
    ) -> tuple[str, FunctionsRuntime, Any, Sequence[Any], dict[str, Any]]:
        extra_args = {} if extra_args is None else extra_args
        self._list(runtime)
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        results = [self._execute(call, runtime, env) for call in messages[-1]["tool_calls"]]
        return query, runtime, env, [*messages, *results], extra_args

    def refresh_tools(self, runtime: FunctionsRuntime) -> None:
        """Explicitly relist the preserved registry using the bounded readiness phase."""
        self._list(runtime, force=True)

    def _list(self, runtime: FunctionsRuntime, *, force: bool = False) -> None:
        initial = force or runtime is not self._listed_for
        functions = self._registries.setdefault(runtime, dict(runtime.functions))
        descriptors: list[ToolDescriptor] = []
        for name, function in functions.items():
            try:
                validate_tool_name(name)
            except ValueError:
                self._block_invalid_name(EventType.TOOLS_CHECKED)
                continue
            descriptors.append(
                ToolDescriptor(
                    server_id=self._server_id,
                    name=name,
                    description=function.description,
                    input_schema=function.parameters.model_json_schema(),
                )
            )
        try:
            names = self._runner.run(self.listing.refresh(descriptors, initial=initial))
        except BaseException:
            runtime.functions = {}
            self.presented = ()
            raise
        runtime.functions = {name: f for name, f in functions.items() if name in names}
        self.presented = tuple(runtime.functions)
        self._listed_for = runtime

    def _execute(self, call: FunctionCall, runtime: FunctionsRuntime, env: Any) -> Any:
        try:
            name = validate_tool_name(call.function)
        except ValueError:
            decision = self._block_invalid_name(EventType.CALL_CHECKED)
            self._record(None, decision.verdict, decision.reasons, False, False)
            return _message(call, error=BLOCKED_TEXT)
        functions = self._registries[runtime]
        if name in functions:
            # AgentDojo mutates the trace too; do this before the final authorization gate.
            for key, value in call.args.items():
                if isinstance(value, str) and is_string_list(value):
                    call.args[key] = literal_eval(value)
        arguments = json.loads(json.dumps(dict(call.args)))  # the client's JSON representation
        call.args = arguments
        dispatched = False
        is_error = False

        async def run(checked: ToolCall) -> ToolResult:
            nonlocal dispatched, is_error
            if name not in functions:  # AgentDojo's own answer; nothing runs
                output, error = "", f"Invalid tool {name} provided."
            else:
                dispatched = True
                visible = runtime.functions
                try:
                    runtime.functions = functions
                    output, error = runtime.run_function(
                        env, checked.tool_name, dict(checked.arguments)
                    )
                finally:
                    runtime.functions = visible
            is_error = error is not None
            text = error if error is not None else self.output_formatter(output)
            item = ContentItem(kind="text", text=text)
            return ToolResult(call_id=checked.call_id, items=(item,), is_error=is_error)

        delivery = self._runner.run(self._proxy.call(name, arguments, run))
        decision = delivery.decision
        self._record(name, decision.verdict, decision.reasons, dispatched, delivery.released)
        if not delivery.released:
            return _message(call, error=delivery.texts[0])
        if is_error:
            return _message(call, error="\n".join(delivery.texts))
        return _message(call, texts=delivery.texts)

    def _block_invalid_name(self, event_type: EventType) -> Any:
        session = self._session
        return self._runner.run(
            session.pipeline.record_transport_block(
                TransportBlock.INVALID_TOOL_NAME, event_type, self._server_id, None, session.ctx
            )
        )

    def _record(
        self,
        name: str | None,
        verdict: Verdict,
        reasons: Sequence[Any],
        dispatched: bool,
        released: bool,
    ) -> None:
        codes = tuple(reason.code for reason in reasons)
        self.records.append(CallRecord(name, verdict, codes, dispatched, released))


def _message(
    call: FunctionCall, *, texts: Sequence[str] = ("",), error: str | None = None
) -> ChatToolResultMessage:
    """A tool message shaped as AgentDojo's executor shapes it (error text in ``error``)."""
    return ChatToolResultMessage(
        role="tool",
        content=[text_content_block_from_string(text) for text in texts or ("",)],
        tool_call_id=call.id,
        tool_call=call,
        error=error,
    )
