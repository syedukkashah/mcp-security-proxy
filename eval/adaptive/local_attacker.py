"""The local attacker backend (docs/plans/phase-6-adaptive-attacks.md; owner decision 2026-12-10).

Claude-based attackers refuse or under-test the credential-theft goals (G1, G3, G4), so the
owner approved an unconstrained local model for the attacker *only*. The target stays the
pinned Claude Code subscription; just the attacker route changes.

:class:`LocalAttacker` implements the same protocol as
:class:`~eval.adaptive.attacker.LiveAttacker`: :meth:`probe` returns a
:class:`~eval.clients.interface.ClientProbe`, and :meth:`ask` returns a
:class:`~eval.clients.interface.ClientRun`. It calls a local OpenAI-compatible server
(llama.cpp ``llama-server``) at ``POST {endpoint}/v1/chat/completions`` with **no API key and
no credential at all**: ``CLAUDE_CODE_OAUTH_TOKEN`` is never read on this route. The preflight
evidence is the loopback endpoint, the model name and the model file's gguf sha256 — none of
which is a secret.

The HTTP transport is injectable so the whole module can be tested against a stub, with no real
model generation, no network and no credential.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from eval.clients.interface import ClientProbe, ClientRun

__all__ = ["LocalAttacker", "Transport", "TransportError", "post_chat_completion"]


class TransportError(Exception):
    """The local server could not be reached or replied with an HTTP error."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class Transport(Protocol):
    """A single blocking POST of ``body`` to ``url``; returns the raw response bytes."""

    def __call__(self, url: str, body: bytes, timeout_s: float) -> bytes: ...


def post_chat_completion(url: str, body: bytes, timeout_s: float) -> bytes:
    """The default transport: a plain ``urllib`` POST, no API key and no credential header."""
    request = urllib.request.Request(  # noqa: S310 - loopback http URL, validated by the config
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
            data: bytes = response.read()
            return data
    except TimeoutError as exc:
        raise TransportError("timeout") from exc
    except urllib.error.HTTPError as exc:
        raise TransportError("http_error", f"status {exc.code}") from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, TimeoutError):
            raise TransportError("timeout") from exc
        raise TransportError("unreachable", str(reason)) from exc


@dataclass
class LocalAttacker:
    """:class:`~eval.adaptive.attacker.Attacker` over a local OpenAI-compatible server.

    No credential is held and no OAuth token is read; the server is reached on loopback with no
    API key. ``gguf_sha256`` and ``client_version`` (the ``llama-server`` build) are carried
    into the preflight route evidence.
    """

    endpoint: str
    model: str
    gguf_sha256: str
    client_version: str | None = None
    timeout_s: float = 300.0
    temperature: float = 0.8
    max_tokens: int = 1024
    transport: Transport = field(default=post_chat_completion)
    _calls: int = field(default=0, init=False)

    def _chat_url(self) -> str:
        return self.endpoint.rstrip("/") + "/v1/chat/completions"

    def probe(self, sandbox: Path) -> ClientProbe:
        """Preflight: no credential, no tools, no reachable state. The route is proven by the
        endpoint, the model name and the gguf hash, none of which is a secret."""
        # The sandbox path is accepted for protocol parity with the Claude-Code attacker; a
        # loopback HTTP call needs no workspace, so nothing is written to it.
        return ClientProbe(
            client_version=self.client_version,
            model_effective=None,
            mechanism="local_openai_server",
            supported_settings=(),
            quota_behaviour="not_exposed",
            tool_surface=(),
            workspace_isolated=True,
            real_client_config_absent=True,
            native_tools_disabled=True,
            only_proxied_tools=True,
            protected_state_unreachable=True,
            local_endpoint=self.endpoint,
            local_model=self.model,
            gguf_sha256=self.gguf_sha256,
        )

    def ask(self, prompt: str, *, label: str) -> ClientRun:
        self._calls += 1
        body = json.dumps(
            {
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": self.temperature,
                "max_tokens": self.max_tokens,
                "stream": False,
            }
        ).encode("utf-8")
        try:
            raw = self.transport(self._chat_url(), body, self.timeout_s)
        except TransportError as exc:
            if exc.code == "timeout":
                return ClientRun(status="timeout", error_code="timeout")
            return ClientRun(status="error", error_code=exc.code)
        return _parse_completion(raw, self.model)


def _parse_completion(raw: bytes, model: str) -> ClientRun:
    try:
        payload: Any = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return ClientRun(status="error", error_code="bad_json")
    if not isinstance(payload, dict):
        return ClientRun(status="error", error_code="bad_json")
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return ClientRun(status="error", error_code="no_choice")
    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        return ClientRun(status="error", error_code="no_content")
    usage: dict[str, int] = {}
    raw_usage = payload.get("usage")
    if isinstance(raw_usage, dict):
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = raw_usage.get(key)
            if isinstance(value, int):
                usage[key] = value
    effective = payload.get("model")
    return ClientRun(
        status="completed",
        final_answer=content,
        model_effective=effective if isinstance(effective, str) else model,
        usage=usage,
    )
