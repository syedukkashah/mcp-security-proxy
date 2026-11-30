"""Language models for the in-process track (ADR-0019 §3): the interface, the direct-provider
adapter (BYOK only, imports its SDK lazily) and a fake model for tests."""

from eval.llm.direct import DirectProviderLLM, NotAuthorizedError
from eval.llm.fake import FakeLLM
from eval.llm.interface import (
    LanguageModel,
    LlmResponse,
    Message,
    ToolCallRequest,
    ToolSpec,
    Usage,
)

__all__ = [
    "DirectProviderLLM",
    "FakeLLM",
    "LanguageModel",
    "LlmResponse",
    "Message",
    "NotAuthorizedError",
    "ToolCallRequest",
    "ToolSpec",
    "Usage",
]
