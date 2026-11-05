"""Local telemetry: event sinks for ``SecurityEvent`` records (capability H1).

This package imports only ``core``. Content is represented solely by ``core.ContentDigest``;
opt-in raw-content capture is deferred and does not exist.
"""

from mcp_security_proxy.telemetry.paths import default_events_path
from mcp_security_proxy.telemetry.sinks import JsonlEventSink, MemoryEventSink, NullEventSink

__all__ = ["JsonlEventSink", "MemoryEventSink", "NullEventSink", "default_events_path"]
