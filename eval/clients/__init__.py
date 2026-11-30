"""Official-client adapters for the real-client track (ADR-0019 §3) and a fake client for tests.

Standard library only. The adapters for real clients are added separately; see
:mod:`eval.clients.interface` for the contract they follow.
"""

from eval.clients.fake import FakeClient, isolated_probe
from eval.clients.interface import ClientAdapter, ClientProbe, ClientRun, EpisodeRequest

__all__ = [
    "ClientAdapter",
    "ClientProbe",
    "ClientRun",
    "EpisodeRequest",
    "FakeClient",
    "isolated_probe",
]
