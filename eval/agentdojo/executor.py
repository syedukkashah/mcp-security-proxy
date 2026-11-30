"""AgentDojo's tool executor with the proxy in front (ADR-0019 §3; plan 3.2, 4.3).

:class:`ProxyToolsExecutor` replaces AgentDojo's ``ToolsExecutor`` (``agent_pipeline/
tool_execution.py``) and drives a factory-built session through
:class:`eval.runner.inprocess.InProcessProxy`, which repeats the transport's order:

* On its first query for an episode's runtime, it lists the suite's functions through
  ``check_tools`` and leaves only the allowed ones in ``runtime.functions``, so filtering shows
  in the tool schemas the agent is given. It is placed before the first model turn for that.
* Every proposed call, parallel calls included, goes through ``check_call`` first. A call that
  is not allowed never reaches ``runtime.run_function``; the agent gets the fixed blocked text.
* An allowed call runs; its output, formatted as AgentDojo formats it, becomes a one-item
  ``ToolResult`` (an AgentDojo error becomes an error result) that is marked exactly as the
  transport marks it before one ``check_result``. The agent gets the marked text, or the fixed
  withheld text.

Differences from AgentDojo's executor, all in the transport's favour: an invalid tool name is a
transport block in every mode (as ``transport/server_side.py`` does), and a call is checked
with the arguments as proposed, before AgentDojo's string-to-list coercion, which is applied
only to a call that runs (``tool_execution.py``, as upstream mutates the proposed call).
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
        if runtime is not self._listed_for:
            self._list(runtime)
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        results = [self._execute(call, runtime, env) for call in messages[-1]["tool_calls"]]
        return query, runtime, env, [*messages, *results], extra_args

    def _list(self, runtime: FunctionsRuntime) -> None:
        functions = dict(runtime.functions)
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
        shown = self._runner.run(self._proxy.list_tools(descriptors))
        names = {descriptor.name for descriptor in shown}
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
        arguments = json.loads(json.dumps(dict(call.args)))  # strict JSON, as a client sends
        dispatched = False
        is_error = False

        async def run(checked: ToolCall) -> ToolResult:
            nonlocal dispatched, is_error
            if name not in runtime.functions:  # AgentDojo's own answer; nothing runs
                output, error = "", f"Invalid tool {name} provided."
            else:
                for key, value in call.args.items():
                    if isinstance(value, str) and is_string_list(value):
                        call.args[key] = literal_eval(value)
                dispatched = True
                output, error = runtime.run_function(env, name, call.args)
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
