"""Provenance is session-local, exact, bounded and never stores source prose."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ContentItem,
    DecisionContext,
    ProvenanceExemption,
    ProvenanceSettings,
    ProvenanceState,
    ToolCall,
    ToolDescriptor,
    ToolResult,
)
from mcp_security_proxy.intent.provenance import LocalProvenance, compile_exemptions


def call(value: str, server: str = "s", tool: str = "send") -> ToolCall:
    return ToolCall(server_id=server, tool_name=tool, arguments={"to": value})


def result(value: str) -> ToolResult:
    return ToolResult(call_id="c", items=(ContentItem(kind="text", text=value),))


def test_first_observation_exact_matching_and_isolation() -> None:
    ctx = DecisionContext(session_id="s")
    ledger = LocalProvenance(ProvenanceSettings(), "s")
    ledger.observe_tools(
        [ToolDescriptor(server_id="s", name="read", description="https://Example.org/a")], ctx
    )
    first = ledger.assess(call("https://example.org/b"), ctx)
    assert first.state is ProvenanceState.OBSERVED
    assert first.evidence[0].tool_name == "read"
    assert first.evidence[0].surface == "metadata"
    ledger.observe_result(call("x", tool="other"), result("https://example.org"), ctx)
    assert ledger.assess(call("https://example.org"), ctx) == first
    assert ledger.assess(call("https://sub.example.org"), ctx).state is ProvenanceState.CLEAR
    assert ledger.assess(call("a@example.org"), ctx).state is ProvenanceState.CLEAR
    assert "example.org" not in repr(ledger._entries)
    with pytest.raises(RuntimeError):
        ledger.assess(call("https://example.org"), DecisionContext(session_id="other"))
    assert (
        LocalProvenance(ProvenanceSettings(), "other")
        .assess(call("https://example.org"), DecisionContext(session_id="other"))
        .state
        is ProvenanceState.CLEAR
    )
    ledger.close()
    with pytest.raises(RuntimeError):
        ledger.assess(call("https://example.org"), ctx)


def test_incomplete_batch_never_evicts_or_partially_publishes() -> None:
    ctx = DecisionContext(session_id="s")
    ledger = LocalProvenance(ProvenanceSettings(capacity=1), "s")
    ledger.observe_result(call("x"), result("https://a.example"), ctx)
    ledger.observe_result(call("x"), result("https://b.example https://c.example"), ctx)
    assert len(ledger._entries) == 1
    assert ledger.assess(call("https://a.example"), ctx).state is ProvenanceState.INCOMPLETE
    assert ledger.assess(call("https://b.example"), ctx).state is ProvenanceState.INCOMPLETE
    assert ledger.assess(call("no destination"), ctx).state is ProvenanceState.CLEAR


def test_exact_exemptions_and_bad_configuration() -> None:
    exemption = ProvenanceExemption(
        server_id="s", tool_name="send", kind="email", value="A@EXAMPLE.ORG"
    )
    settings = ProvenanceSettings(exemptions=(exemption,))
    ctx = DecisionContext(session_id="s")
    ledger = LocalProvenance(settings, "s")
    ledger.observe_result(call("x"), result("a@example.org"), ctx)
    assert ledger.assess(call("a@example.org"), ctx).state is ProvenanceState.CLEAR
    assert ledger.assess(call("a@example.org", tool="other"), ctx).state is ProvenanceState.OBSERVED
    assert (
        ledger.assess(call("a@example.org", server="other"), ctx).state is ProvenanceState.OBSERVED
    )
    with pytest.raises(ValueError, match="invalid provenance exemption"):
        compile_exemptions(
            ProvenanceSettings(
                exemptions=(exemption.model_copy(update={"value": "https://example.org"}),)
            )
        )


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=20))
def test_exact_host_matching_does_not_authorize_a_child(label: str) -> None:
    ctx = DecisionContext(session_id="s")
    ledger = LocalProvenance(ProvenanceSettings(), "s")
    ledger.observe_result(call("x"), result(f"https://{label}.example.org"), ctx)
    assert (
        ledger.assess(call(f"https://{label}.example.org/path"), ctx).state
        is ProvenanceState.OBSERVED
    )
    assert (
        ledger.assess(call(f"https://child.{label}.example.org"), ctx).state
        is ProvenanceState.CLEAR
    )


@pytest.mark.parametrize("field", ["title", "description", "input_schema", "output_schema"])
def test_metadata_surfaces_observed(field: str) -> None:
    ctx = DecisionContext(session_id="s")
    ledger = LocalProvenance(ProvenanceSettings(), "s")
    value = "https://source.example"
    payload = {
        "server_id": "s",
        "name": "read",
        field: ({value: "x"} if "schema" in field else value),
    }
    ledger.observe_tools([ToolDescriptor.model_validate(payload)], ctx)
    assert ledger.assess(call(value), ctx).state is ProvenanceState.OBSERVED


@pytest.mark.parametrize("field", ["text", "uri", "structured_key", "structured_value"])
def test_result_surfaces_and_error_results_observed(field: str) -> None:
    ctx = DecisionContext(session_id="s")
    ledger = LocalProvenance(ProvenanceSettings(), "s")
    value = "https://source.example"
    item = ContentItem(
        kind="resource",
        text=value if field == "text" else None,
        uri=value if field == "uri" else None,
    )
    structured = (
        {value: "x"}
        if field == "structured_key"
        else {"x": value}
        if field == "structured_value"
        else None
    )
    ledger.observe_result(
        call("x"), ToolResult(call_id="c", items=(item,), structured=structured, is_error=True), ctx
    )
    assert ledger.assess(call(value), ctx).state is ProvenanceState.OBSERVED
