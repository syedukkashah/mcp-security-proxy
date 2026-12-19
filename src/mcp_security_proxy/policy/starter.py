"""Render the starter policy offered when no policy exists yet (ADR-0016 decision 11).

The starter keeps ADR-0005's deny-by-default: it has no rules at all, so every tool of a listed
server is uncovered and escalates to approval in a terminal (``[approval] mode =
"terminal-only"``, see docs/approval.md and ADR-0015). Allow rules by tool name alone are the
heuristic ADR-0005 rejects, so the starter never guesses any.

The output is deterministic: IDs are validated, deduplicated and sorted, and the text uses LF
line endings with one trailing newline. It contains no machine paths and never echoes an
invalid ID.
"""

from __future__ import annotations

from collections.abc import Sequence

from mcp_security_proxy.core.identifiers import validate_server_id

__all__ = ["render_starter_policy"]

_HEADER = """\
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
"""

_SERVER = """\
[[servers]]
id = "{server_id}"
trust = "untrusted"
"""

_RULES_EXAMPLE = """\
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
"""

_APPROVAL = """\
[approval]
# Approve calls in a terminal (mcp-security-proxy approve), never in the chat.
mode = "terminal-only"
in_chat = false
"""


def render_starter_policy(server_ids: Sequence[str]) -> str:
    """Return the starter policy TOML for ``server_ids``.

    Every ID must pass ``validate_server_id``; the ``ValueError`` it raises has a fixed message
    that never contains the rejected value. Duplicates collapse and the IDs are sorted, so the
    same set of IDs always renders the same bytes. An empty list is refused: a policy without
    servers protects nothing.
    """
    if isinstance(server_ids, str):
        raise TypeError("server_ids must be a sequence of server IDs, not a single string")
    ids = sorted({validate_server_id(server_id) for server_id in server_ids})
    if not ids:
        raise ValueError("the starter policy needs at least one server ID")
    # Validated IDs contain only [A-Za-z0-9._-], so they need no TOML escaping.
    servers = "\n".join(_SERVER.format(server_id=server_id) for server_id in ids)
    return f"{_HEADER}{servers}\n{_RULES_EXAMPLE}\n{_APPROVAL}"
