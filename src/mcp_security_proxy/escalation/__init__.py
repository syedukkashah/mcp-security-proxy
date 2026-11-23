"""Approval of escalated calls (ADR-0011): form text, typed code, approval table, approvers.

Imports only ``core`` and the standard library. Never logs arguments, codes or answers. The
terminal channel (ADR-0012) uses ``TerminalApprover`` behind ``TerminalFallback``.
``ApprovalModeController`` holds the runtime approval mode (ADR-0011 sections 1a-1d).
"""

from mcp_security_proxy.escalation.approver import (
    DenyApprover,
    ElicitationApprover,
    NoTerminal,
    TerminalFallback,
)
from mcp_security_proxy.escalation.code import ALPHABET, CODE_LENGTH, code_matches, new_code
from mcp_security_proxy.escalation.modes import (
    ApprovalModeController,
    ModeChange,
    ModeOutcome,
    PreparedModeChange,
    acceptance_paths,
    classify_change,
)
from mcp_security_proxy.escalation.prompt import FIELD_NAME, build_prompt
from mcp_security_proxy.escalation.table import ApprovalTable, EntryState
from mcp_security_proxy.escalation.terminal import TerminalApprover

__all__ = [
    "ALPHABET",
    "CODE_LENGTH",
    "FIELD_NAME",
    "ApprovalModeController",
    "ApprovalTable",
    "DenyApprover",
    "ElicitationApprover",
    "EntryState",
    "ModeChange",
    "ModeOutcome",
    "NoTerminal",
    "PreparedModeChange",
    "TerminalApprover",
    "TerminalFallback",
    "acceptance_paths",
    "build_prompt",
    "classify_change",
    "code_matches",
    "new_code",
]
