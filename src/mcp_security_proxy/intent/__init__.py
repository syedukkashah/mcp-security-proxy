"""Optional intent capture: destinations only, raise-only (ADR-0013).

Imports only ``core``, the standard library and ``platformdirs``; no SDK, guard, network,
asynchronous or process modules (enforced by the architecture test).
"""

from mcp_security_proxy.intent.destinations import Found, from_arguments, from_prompt
from mcp_security_proxy.intent.hook import CLAUDE_CODE, run_hook_command, run_user_prompt_hook
from mcp_security_proxy.intent.source import LocalIntentSource
from mcp_security_proxy.intent.store import IntentStore, default_intent_dir

__all__ = [
    "CLAUDE_CODE",
    "Found",
    "IntentStore",
    "LocalIntentSource",
    "default_intent_dir",
    "from_arguments",
    "from_prompt",
    "run_hook_command",
    "run_user_prompt_hook",
]
