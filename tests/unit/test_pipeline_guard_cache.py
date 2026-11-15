"""The per-session guard cache key (ADR-0009 point 15; plan section 4.11)."""

from __future__ import annotations

from mcp_security_proxy.core import ContentCategory
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import candidate_cache_key


def test_cache_key_covers_content_category_and_config() -> None:
    base = candidate_cache_key(["a", "b"], ContentCategory.TOOL_RESULT, "cfg")
    assert base == candidate_cache_key(("a", "b"), ContentCategory.TOOL_RESULT, "cfg")
    others = {
        candidate_cache_key(["a", "c"], ContentCategory.TOOL_RESULT, "cfg"),
        candidate_cache_key(["ab"], ContentCategory.TOOL_RESULT, "cfg"),
        candidate_cache_key(["a", "b", ""], ContentCategory.TOOL_RESULT, "cfg"),
        candidate_cache_key(["a"], ContentCategory.TOOL_RESULT, "cfg"),
        candidate_cache_key(["a", "b"], ContentCategory.STRUCTURED, "cfg"),
        candidate_cache_key(["a", "b"], ContentCategory.TOOL_RESULT, "cfg2"),
        candidate_cache_key(["tool_result", "a", "b"], ContentCategory.TOOL_RESULT, ""),
    }
    assert base not in others
    assert len(others) == 7


def test_cache_key_accepts_lone_surrogates() -> None:
    # JSON can carry a lone surrogate ("\ud800"); hashing must not raise on it.
    key = candidate_cache_key(["\ud800"], ContentCategory.TOOL_RESULT, "c")
    assert len(key) == 64
    assert key != candidate_cache_key(["\ud801"], ContentCategory.TOOL_RESULT, "c")


def test_a_different_guard_configuration_never_reuses_a_score() -> None:
    text = ["The weather is sunny."]
    first = candidate_cache_key(text, ContentCategory.TOOL_RESULT, StubGuard().config_id)
    second = candidate_cache_key(
        text, ContentCategory.TOOL_RESULT, StubGuard(config_id="stub-v2").config_id
    )
    assert first != second
