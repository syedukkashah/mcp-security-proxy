"""Authenticated strict protocol v2; all state operations run without awaiting on one loop."""

from __future__ import annotations

import hmac
import math
from typing import cast

from mcp_security_proxy.core import ApprovalMode, ApprovalModePolicy, resolve_approval_mode
from mcp_security_proxy.escalation.modes import ApprovalModeController, ModeChange, classify_change
from mcp_security_proxy.escalation.terminal import TerminalApprover

VERSION = 2
_COMMON = {"version", "token", "instance_id", "op"}
_INPUTS: dict[str, dict[str, type]] = {
    "list": {"cursor": int},
    "inspect": {"entry_id": str},
    "grant": {"entry_id": str, "basis": str, "revision": int},
    "mode_status": {},
    "mode_prepare": {"target": str, "revision": int},
    "mode_commit": {"prepared_id": str, "revision": int, "confirmed": bool},
}


class ControlService:
    """No I/O or logging; a bearer token supplements verified OS ownership."""

    def __init__(
        self,
        terminal: TerminalApprover,
        modes: ApprovalModeController,
        policy: ApprovalModePolicy,
        *,
        instance_id: str,
        token: str,
    ) -> None:
        self.terminal, self.modes, self.policy = terminal, modes, policy
        self.instance_id, self._token = instance_id, token

    def status(self) -> dict[str, object]:
        snap = self.modes.snapshot()
        targets: list[dict[str, object]] = []
        for mode in ApprovalMode:
            try:
                after = resolve_approval_mode(self.policy, mode)
            except ValueError:
                targets.append({"mode": mode.value, "availability": "invalid"})
                continue
            change = classify_change(snap.settings, after)
            allowed = change in {ModeChange.STRONGER, ModeChange.EQUAL} or (
                change is ModeChange.WEAKER
                and snap.settings.runtime_downgrade == "confirm"
                and not snap.dispatch_blocked
            )
            # During a lease the eventual restoration must remove paths, never add them.
            if (
                snap.fallback is not None
                and classify_change(after, snap.fallback)
                not in {
                    ModeChange.STRONGER,
                    ModeChange.EQUAL,
                }
                and classify_change(snap.fallback, after)
                not in {ModeChange.STRONGER, ModeChange.EQUAL}
            ):
                allowed = False
            targets.append(
                {
                    "mode": mode.value,
                    "availability": "available" if allowed else "denied",
                    "change": change.value,
                    "settings": after.model_dump(mode="json"),
                }
            )
        return {
            "result": "ok",
            "instance_id": self.instance_id,
            "startup": self.policy.startup.model_dump(mode="json"),
            **snap.model_dump(mode="json"),
            "overrides": sorted(self.policy.explicit_fields),
            "targets": targets,
        }

    def handle(self, request: dict[str, object]) -> dict[str, object]:
        # Reject non-ASCII credentials safely, including lone surrogates; never echo data.
        token = request.get("token")
        if (
            not isinstance(token, str)
            or not token.isascii()
            or not hmac.compare_digest(token, self._token)
        ):
            return {"result": "unauthorized"}
        op = request.get("op")
        if (
            type(request.get("version")) is not int
            or request["version"] != VERSION
            or request.get("instance_id") != self.instance_id
            or not isinstance(op, str)
            or op not in _INPUTS
        ):
            return {"result": "invalid"}
        schema = _INPUTS[op]
        if set(request) != _COMMON | schema.keys():
            return {"result": "invalid"}
        for key, kind in schema.items():
            value = request[key]
            if (
                type(value) is not kind
                or (isinstance(value, str) and not 0 < len(value) <= 128)
                or (type(value) is int and not 0 <= value <= 2**53)
            ):
                return {"result": "invalid"}
        if not self.terminal.available:
            return {"result": "unavailable"}
        snap = self.modes.snapshot()
        if op == "mode_status":
            return self.status()
        if op == "list":
            entries = self.terminal.table.terminal_entries()
            cursor = cast(int, request["cursor"])
            rows: list[dict[str, object]] = []
            for entry in entries[cursor : cursor + 20]:
                if entry.revision != snap.revision:
                    continue
                rows.append(
                    {
                        "entry_id": entry.approval_id,
                        "revision": entry.revision,
                        "summary": [s[:180] for s in (entry.display or "").split("\n", 3)[:3]],
                        "remaining_s": max(
                            0, math.ceil(entry.deadline - self.terminal.table.now())
                        ),
                        "state": entry.state.value,
                    }
                )
            return {
                "result": "ok",
                "entries": rows,
                "next": cursor + 20 if cursor + 20 < len(entries) else None,
                "revision": snap.revision,
            }
        if op == "inspect":
            return self.terminal.inspect(str(request["entry_id"]))
        if op == "grant":
            return self.terminal.grant(
                str(request["entry_id"]), str(request["basis"]), cast(int, request["revision"])
            )
        if op == "mode_prepare":
            outcome = self.modes.prepare(
                request["target"], expected_revision=cast(int, request["revision"])
            )
            response: dict[str, object] = {"result": outcome.result, "status": self.status()}
            if outcome.prepared is not None:
                prepared = outcome.prepared
                fallback = (
                    snap.fallback
                    if prepared.keeps_lease
                    else (prepared.before if prepared.relax else None)
                )
                response.update(
                    {
                        "prepared_id": prepared.prepared_id,
                        "revision": prepared.revision,
                        "before": prepared.before.model_dump(mode="json"),
                        "after": prepared.after.model_dump(mode="json"),
                        "change": classify_change(prepared.before, prepared.after).value,
                        "confirmation_required": prepared.relax,
                        "lease_s": snap.lease_remaining_s
                        if prepared.keeps_lease
                        else (prepared.before.mode_lease_s if prepared.relax else None),
                        "fallback": fallback.model_dump(mode="json") if fallback else None,
                    }
                )
            return response
        outcome = self.modes.commit(
            str(request["prepared_id"]),
            confirmed=request["confirmed"] is True,
            expected_revision=cast(int, request["revision"]),
        )
        return {"result": outcome.result, "status": self.status()}
