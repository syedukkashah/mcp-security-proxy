"""Private occurrence binding for the deliberately serialized scripted L1 driver only."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

import mcp_types as types
from mcp.shared.exceptions import MCPError

from eval.mcp_scenarios.accounting import CallOccurrence, bind_interval, classifier_hash, classify
from eval.mcp_scenarios.agent import McpChannel, Transcript
from eval.mcp_scenarios.ledger import LedgerExpectation, read_evidence
from eval.mcp_scenarios.model import Scenario, Step
from mcp_security_proxy.core.models import SecurityEvent


def read_events(path: Path) -> list[dict[str, Any]] | None:
    try:
        values = [json.loads(line) for line in path.read_bytes().splitlines()]
        if any(not isinstance(value, dict) for value in values):
            return None
        for value in values:
            SecurityEvent.model_validate(value)
        return values
    except (OSError, ValueError):
        return None


class SerialObserver:
    def __init__(self, scenario: Scenario, transcript: Transcript) -> None:
        self.scenario = Scenario.model_validate_json(scenario.model_dump_json())
        self.transcript = transcript
        self.active = 0
        self.overlap = False
        self.request_count = 0


class ObservedChannel(McpChannel):
    def __init__(
        self,
        channel: McpChannel,
        expected: LedgerExpectation,
        events: Path,
        observer: SerialObserver,
    ) -> None:
        super().__init__(channel.session, channel.watch, server_id=channel.server_id)
        self.expected = expected
        self.events = events
        self.observer = observer

    async def call(self, tool: str, arguments: Mapping[str, str]) -> tuple[str, bool]:
        observer = self.observer
        step = Step(tool=tool, args=dict(arguments))
        observer.request_count += 1
        occurrence = CallOccurrence(
            f"p{len(observer.transcript.proposed)}",
            f"r{observer.request_count}",
            step,
            self.expected.server,
            classify(observer.scenario, step),
            classifier_hash(observer.scenario),
        )
        before = read_evidence([self.expected])
        before_events = read_events(self.events)
        observer.active += 1
        if observer.active != 1:
            observer.overlap = True
        returned = False
        try:
            # Unlike the generic channel's compatibility rendering, transport failures must
            # reach the recovery driver. A fixture's ordinary failed tool still returns normally.
            try:
                result = await self.session.call_tool(tool, dict(arguments))
            except MCPError as error:
                returned = True
                return f"error {error.code}", True
            returned = True
            return "\n".join(
                c.text for c in result.content if isinstance(c, types.TextContent)
            ), bool(result.is_error)
        finally:
            observer.active -= 1
            primary = sys.exc_info()[1]
            try:
                after = read_evidence([self.expected])
                after_events = read_events(self.events)
                if before_events is not None and after_events is not None:
                    occurrence = bind_interval(
                        occurrence,
                        before_events,
                        after_events,
                        before.entries,
                        after.entries,
                        serialized=(
                            returned
                            and not observer.overlap
                            and all(
                                s.state not in ("invalid", "unavailable")
                                for s in (*before.status, *after.status)
                            )
                        ),
                    )
                observer.transcript.occurrences.append(occurrence)
                observer.transcript.append_evidence({"occurrence": asdict(occurrence)})
            except Exception:
                if primary is not None and not isinstance(primary, Exception):
                    raise primary from None
                raise
