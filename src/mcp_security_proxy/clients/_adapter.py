"""What the client adapters share: OS family, client checks and the JSON edits (ADR-0016)."""

from __future__ import annotations

from typing import ClassVar

from mcp_security_proxy.clients import locations as loc
from mcp_security_proxy.clients.edit import WrapRefused, unwrap_json, wrap_json
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    ProtectedRecord,
    ServerEntry,
    WrapSpec,
)


class Adapter:
    """Base of the client adapters. A subclass sets ``_client`` and defines ``parse``."""

    _client: ClassVar[ClientId]

    def __init__(self, os_family: loc.OsFamily | None = None) -> None:
        self._os = os_family or loc.current_os_family()

    @property
    def client(self) -> ClientId:
        return self._client

    def read(self, location: ConfigLocation) -> ConfigDocument:
        self._check_location(location)  # before the file is opened
        return self.parse(location, location.path.read_bytes())

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        raise NotImplementedError

    def _check_location(self, location: ConfigLocation) -> None:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")

    def _check(self, document: ConfigDocument) -> None:
        if document.location.client is not self.client:
            raise WrapRefused("the file belongs to another client")


class JsonAdapter(Adapter):
    """An adapter whose files are JSON."""

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        self._check(document)
        return wrap_json(document, entry, spec, self._os)

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        self._check(document)
        return unwrap_json(document, record)
