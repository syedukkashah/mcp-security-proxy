"""Verified endpoint connection before token disclosure, and exact-instance discovery."""

from __future__ import annotations

import time
from pathlib import Path

from mcp_security_proxy.escalation.discovery import Instance, PrivateFiles, candidates
from mcp_security_proxy.escalation.ipc_frames import receive, send
from mcp_security_proxy.escalation.ipc_posix import PosixSocket
from mcp_security_proxy.escalation.ipc_windows import WindowsPipe


class ControlClient:
    def __init__(self, instance: Instance) -> None:
        self.instance = instance

    def request(self, op: str, *, timeout: float = 2.0, **values: object) -> dict[str, object]:
        # Re-read the exact discovery record every time; no fallback/retarget after restart.
        files = PrivateFiles()
        if Instance.read(files, self.instance.directory) != self.instance:
            raise OSError("Selected proxy instance changed")
        deadline = time.monotonic() + timeout
        connection = (
            WindowsPipe.connect(files.windows, self.instance.endpoint, deadline=deadline)
            if files.windows
            else PosixSocket.connect(Path(self.instance.endpoint), deadline=deadline)
        )
        with connection:
            # Both connect implementations validate OS endpoint identity before returning.
            send(
                connection,
                {
                    "version": 2,
                    "token": self.instance.token,
                    "instance_id": self.instance.instance_id,
                    "op": op,
                    **values,
                },
                deadline=deadline,
            )
            return receive(connection, deadline=deadline)


def reachable(root: Path | None = None) -> list[tuple[ControlClient, dict[str, object]]]:
    """Bound individual connections and aggregate foreground discovery time."""
    found: list[tuple[ControlClient, dict[str, object]]] = []
    deadline = time.monotonic() + 3.0
    for instance in candidates(root):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        client = ControlClient(instance)
        try:
            status = client.request("mode_status", timeout=min(0.5, remaining))
        except (OSError, ValueError, EOFError):
            continue
        if status.get("result") == "ok" and status.get("instance_id") == instance.instance_id:
            found.append((client, status))
    return found
