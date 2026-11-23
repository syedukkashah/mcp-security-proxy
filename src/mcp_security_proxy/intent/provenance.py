"""Bounded local destination observation; no source prose leaves this module."""

from __future__ import annotations

import secrets
from collections.abc import Iterator, Sequence
from typing import Any

from mcp_security_proxy.core import (
    DecisionContext,
    ProvenanceAssessment,
    ProvenanceEvidence,
    ProvenanceSettings,
    ProvenanceState,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    validate_server_id,
    validate_tool_name,
)
from mcp_security_proxy.intent.destinations import (
    MAX_DEPTH,
    MAX_NODES,
    MAX_TEXT_CHARS,
    canonical_email,
    canonical_host,
    destination_digest,
    from_arguments,
)


def compile_exemptions(settings: ProvenanceSettings) -> frozenset[tuple[str, str, str]]:
    compiled: set[tuple[str, str, str]] = set()
    try:
        for exemption in settings.exemptions:
            validate_server_id(exemption.server_id)
            validate_tool_name(exemption.tool_name)
            canonical = (
                canonical_host(exemption.value)
                if exemption.kind == "host"
                else canonical_email(exemption.value)
            )
            host = canonical if exemption.kind == "host" else canonical.rpartition("@")[2]
            if "." not in host:
                raise ValueError
            compiled.add(
                (
                    exemption.server_id,
                    exemption.tool_name,
                    destination_digest(exemption.kind, canonical),
                )
            )
    except (ValueError, UnicodeError):
        raise ValueError("invalid provenance exemption") from None
    return frozenset(compiled)


def _bounded(value: object) -> bool:
    """Check the whole batch without expanding an unbounded container onto a stack."""
    nodes = chars = 0
    stack: list[tuple[Iterator[Any], int]] = [(iter((value,)), 0)]
    while stack:
        iterator, depth = stack[-1]
        try:
            item = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            return False
        if isinstance(item, str):
            chars += len(item)
            if chars > MAX_TEXT_CHARS:
                return False
        elif isinstance(item, dict):
            stack.append((iter(x for pair in item.items() for x in pair), depth + 1))
        elif isinstance(item, (list, tuple)):
            stack.append((iter(item), depth + 1))
    return True


class LocalProvenance:
    def __init__(self, settings: ProvenanceSettings, session_id: str) -> None:
        self._capacity = settings.capacity
        self._exemptions = compile_exemptions(settings)
        self._session = session_id
        self._entries: dict[str, ProvenanceEvidence] = {}
        self._incomplete = False
        self._closed = False

    def _check(self, ctx: DecisionContext) -> None:
        if self._closed or ctx.session_id != self._session:
            raise RuntimeError("provenance unavailable")

    def _observe(self, pieces: list[tuple[object, ProvenanceEvidence]]) -> None:
        if self._incomplete:
            return
        values = [value for value, _ in pieces]
        if not _bounded(values):
            self._incomplete = True
            return
        staged: dict[str, ProvenanceEvidence] = {}
        for value, evidence in pieces:
            found = from_arguments(value)
            if found is None or found.rejected:
                self._incomplete = True
                return
            for digest in sorted(found.digests):
                staged.setdefault(digest, evidence)
        if len(self._entries.keys() | staged.keys()) > self._capacity:
            self._incomplete = True
            return
        for digest, evidence in staged.items():
            self._entries.setdefault(digest, evidence)

    def observe_tools(self, tools: Sequence[ToolDescriptor], ctx: DecisionContext) -> None:
        self._check(ctx)
        if len(tools) > MAX_NODES:
            self._incomplete = True
            return
        pieces: list[tuple[object, ProvenanceEvidence]] = []
        for tool in tools:
            validate_server_id(tool.server_id)
            validate_tool_name(tool.name)
            evidence = ProvenanceEvidence(
                server_id=tool.server_id,
                tool_name=tool.name,
                surface="metadata",
                event_ref=secrets.token_hex(16),
            )
            pieces.append(
                (
                    [
                        tool.name,
                        tool.title,
                        tool.description,
                        tool.input_schema,
                        tool.output_schema,
                    ],
                    evidence,
                )
            )
        self._observe(pieces)

    def observe_result(self, call: ToolCall, result: ToolResult, ctx: DecisionContext) -> None:
        self._check(ctx)
        validate_server_id(call.server_id)
        validate_tool_name(call.tool_name)
        if len(result.items) > MAX_NODES:
            self._incomplete = True
            return
        evidence = ProvenanceEvidence(
            server_id=call.server_id,
            tool_name=call.tool_name,
            surface="result",
            event_ref=secrets.token_hex(16),
        )
        self._observe(
            [([[(item.text, item.uri) for item in result.items], result.structured], evidence)]
        )

    def assess(self, call: ToolCall, ctx: DecisionContext) -> ProvenanceAssessment:
        self._check(ctx)
        if not _bounded(call.arguments):
            return ProvenanceAssessment(state=ProvenanceState.INCOMPLETE)
        found = from_arguments(call.arguments)
        if found is None or found.rejected:
            return ProvenanceAssessment(state=ProvenanceState.INCOMPLETE)
        remaining = {
            digest
            for digest in found.digests
            if (call.server_id, call.tool_name, digest) not in self._exemptions
        }
        if not remaining:
            return ProvenanceAssessment(state=ProvenanceState.CLEAR)
        if self._incomplete:
            return ProvenanceAssessment(state=ProvenanceState.INCOMPLETE)
        evidence = {self._entries[digest] for digest in remaining if digest in self._entries}
        ordered = tuple(
            sorted(evidence, key=lambda e: (e.server_id, e.tool_name, e.surface, e.event_ref))
        )
        return ProvenanceAssessment(
            state=ProvenanceState.OBSERVED if ordered else ProvenanceState.CLEAR, evidence=ordered
        )

    def close(self) -> None:
        self._entries.clear()
        self._closed = True
