"""The starter policy offered when no policy exists (ADR-0016 decision 11, ADR-0005 note)."""

from __future__ import annotations

import asyncio
import re
import tomllib
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ApprovalMode,
    DecisionContext,
    DecisionLayer,
    PinnedTool,
    ToolCall,
    ToolDescriptor,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.core.identifiers import SERVER_ID_PATTERN
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.loader import parse_policy
from mcp_security_proxy.policy.starter import render_starter_policy
from mcp_security_proxy.telemetry import MemoryEventSink

CTX = DecisionContext(session_id="starter")
VALID_IDS = st.lists(st.from_regex(SERVER_ID_PATTERN, fullmatch=True), min_size=1, max_size=12)

EXPECTED_ONE = """\
# Starter policy for the proxy (format: docs/decisions/0005-policy-file-format.md).
#
# This policy has no rules yet, so every tool of the servers below asks for your
# approval before it runs. When a call is waiting, run this in another terminal:
#
#     mcp-security-proxy approve
#
# Rules can later allow a tool by where it sends data and by its arguments (for
# example, only files inside one folder), never by the tool's name alone.
# Examples: examples/policy.example.toml. Approval settings: docs/approval.md.
version = 1

[defaults]
# A tool that no rule covers asks for approval. The built-in default is "block"
# (the tool is not listed at all); this starter has no rules yet, so it asks
# instead. Until you review a tool, the model sees only neutral text built from
# its schema, never the server's own description (ADR-0026).
unknown_tool = "escalate"
# A tool whose description changed is blocked until you accept the change.
changed_tool = "block"
# The largest tool result accepted from a server, in bytes (1 KiB to 64 MiB, default
# 4 MiB). A bigger result is refused: the client gets the fixed upstream-failure error.
# max_result_bytes = 4194304
# A server's own hints may raise a tool's risk, never lower it.
hint_raises_to = "escalate"

# One entry per protected server. "untrusted" is the safe setting.
[[servers]]
id = "fs"
trust = "untrusted"

# Example rule, commented out; remove the leading "# " to use it. A sensitive
# value that your request did not name asks for approval.
# [[rules]]
# id = "send-example"
# server = "*"
# tool = "send_*"
# impact = "send"
# action = "escalate"
#
# [[rules.sensitive]]
# argument = "to"
# kind = "recipient"
#
# [[rules.sensitive]]
# argument = "url"
# kind = "url"
#
# [[rules.sensitive]]
# argument = "path"
# kind = "path"
#
# [[rules.sensitive]]
# argument = "document_id"
# kind = "identifier"

[approval]
# Approve calls in a terminal (mcp-security-proxy approve), never in the chat.
mode = "terminal-only"
in_chat = false
"""


def _assert_starter(text: str, ids: list[str]) -> None:
    config = parse_policy(text)
    assert config.version == 1
    assert [server.id for server in config.servers] == sorted(set(ids))
    assert all(server.trust == "untrusted" for server in config.servers)
    assert config.rules == []
    assert "rules" not in tomllib.loads(text)
    defaults = tomllib.loads(text)["defaults"]
    assert defaults == {
        "unknown_tool": "escalate",
        "changed_tool": "block",
        "hint_raises_to": "escalate",
    }
    assert config.approval is not None
    startup = config.approval.mode_policy().startup
    assert startup.mode is ApprovalMode.TERMINAL_ONLY
    assert startup.in_chat is False
    assert startup.terminal is True
    assert config.approval.explicit_fields == {"in_chat"}


def _assert_no_paths_or_allow(text: str) -> None:
    assert '"allow"' not in text
    assert not re.search(r'^\s*action\s*=\s*"allow"', text.replace("# ", ""), re.MULTILINE)
    assert "\\" not in text
    assert "~" not in text
    assert re.search(r"[A-Za-z]:[\\/]", text) is None  # Windows drive path
    assert re.search(r"(?<![\w.])/", text) is None  # POSIX absolute path


# --------------------------------------------------------------------------- rendering


def test_one_id_renders_exactly_the_expected_bytes() -> None:
    text = render_starter_policy(["fs"])
    assert text == EXPECTED_ONE
    _assert_starter(text, ["fs"])


def test_commented_example_rule_parses_once_uncommented() -> None:
    text = render_starter_policy(["fs"])
    assert tomllib.loads(text).get("rules") is None
    lines = text.splitlines()
    example = lines[lines.index("# [[rules]]") : lines.index("[approval]")]
    uncommented = "version = 1\n" + "\n".join(
        line.removeprefix("#").removeprefix(" ") for line in example
    )
    (rule,) = parse_policy(uncommented).rules
    assert [(s.argument, s.kind.value) for s in rule.sensitive] == [
        ("to", "recipient"),
        ("url", "url"),
        ("path", "path"),
        ("document_id", "identifier"),
    ]


def test_many_ids_parse_and_each_gets_one_untrusted_entry() -> None:
    ids = ["mail", "fs", "github.tools", "a-1", "Z_9"]
    text = render_starter_policy(ids)
    _assert_starter(text, ids)
    assert text.count("[[servers]]") == len(ids)


def test_output_is_byte_stable_with_lf_and_one_trailing_newline() -> None:
    text = render_starter_policy(["b", "a"])
    assert "\r" not in text
    assert text.endswith("\n")
    assert not text.endswith("\n\n")
    assert text == render_starter_policy(["a", "b"])
    assert text.encode("utf-8") == render_starter_policy(("a", "b", "a")).encode("utf-8")


def test_duplicates_collapse_and_ids_are_sorted() -> None:
    text = render_starter_policy(["mail", "fs", "mail", "fs"])
    assert [s.id for s in parse_policy(text).servers] == ["fs", "mail"]
    assert text == render_starter_policy(["fs", "mail"])


def test_output_contains_no_absolute_path_and_no_allow_action() -> None:
    _assert_no_paths_or_allow(render_starter_policy(["fs", "mail"]))


# --------------------------------------------------------------------------- refusal


@pytest.mark.parametrize(
    "bad",
    ["", "-leading", ".leading", "has space", "x" * 65, "new\nline", "ünicode", "a/b", "C:\\x"],
)
def test_invalid_id_raises_a_fixed_message_without_the_value(bad: str) -> None:
    with pytest.raises(ValueError, match=r"^invalid server ID") as caught:
        render_starter_policy(["fs", bad])
    message = str(caught.value)
    if bad:
        assert bad not in message


def test_non_string_id_is_refused() -> None:
    with pytest.raises(ValueError, match="invalid server ID"):
        render_starter_policy(["fs", 7])  # type: ignore[list-item]


@pytest.mark.parametrize("empty", [[], ()])
def test_empty_list_is_refused(empty: list[str]) -> None:
    with pytest.raises(ValueError, match="at least one server ID"):
        render_starter_policy(empty)


def test_a_bare_string_is_not_split_into_characters() -> None:
    with pytest.raises(TypeError):
        render_starter_policy("fs")


# --------------------------------------------------------------------------- behaviour


class _NewIdentityStore:
    """Every descriptor is seen for the first time."""

    def check(self, descriptor: ToolDescriptor) -> TrustStatus:
        return TrustStatus.NEW

    def repin(self, descriptor: ToolDescriptor) -> None:
        raise AssertionError("the starter policy never repins")

    def pinned_tools(self) -> tuple[PinnedTool, ...]:
        return ()


def _engine(text: str) -> PolicyEngine:
    return PolicyEngine(parse_policy(text), root=Path("/work"), windows_paths=False)


def test_uncovered_tool_on_a_starter_server_escalates_in_the_engine() -> None:
    engine = _engine(render_starter_policy(["fs"]))
    tool = ToolDescriptor(server_id="fs", name="write_file", description="Writes a file.")
    call = ToolCall(server_id="fs", tool_name="write_file", arguments={"path": "a.txt"})
    for decision in (
        engine.evaluate_tool(tool, TrustStatus.NEW, CTX),
        engine.evaluate_call(call, tool, TrustStatus.PINNED, CTX),
    ):
        assert decision.verdict is Verdict.ESCALATE
        assert [reason.code for reason in decision.reasons] == ["policy.unknown_tool"]


def test_without_an_approver_the_pipeline_blocks_the_uncovered_call() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(
        _engine(render_starter_policy(["fs"])), _NewIdentityStore(), sink, approver=None
    )
    tool = ToolDescriptor(server_id="fs", name="write_file", description="Writes a file.")
    call = ToolCall(server_id="fs", tool_name="write_file", arguments={"path": "a.txt"})

    [(_, listed)] = asyncio.run(pipeline.check_tools([tool], CTX, complete_for="fs"))
    decision = asyncio.run(pipeline.check_call(call, CTX))

    assert listed.verdict is Verdict.ESCALATE
    assert decision.verdict is Verdict.BLOCK
    assert decision.layer is DecisionLayer.ESCALATION
    assert [r.code for r in decision.reasons] == ["policy.unknown_tool", "escalation.unavailable"]


@given(VALID_IDS)
def test_any_list_of_valid_ids_renders_a_valid_starter_policy(ids: list[str]) -> None:
    text = render_starter_policy(ids)
    _assert_starter(text, ids)
    _assert_no_paths_or_allow(text)
    assert text == render_starter_policy(list(reversed(ids)))
