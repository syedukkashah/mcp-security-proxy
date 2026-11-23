"""The terminal channel refuses platforms where peer identity cannot be established."""

import socket
import sys

import pytest

from mcp_security_proxy.escalation.ipc_posix import verify_peer


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX peer credentials")
def test_missing_peer_identity_api_fails_closed(monkeypatch):
    monkeypatch.delattr(socket, "SO_PEERCRED", raising=False)
    with pytest.raises(OSError, match="IPC peer identity unavailable"):
        verify_peer(object())
