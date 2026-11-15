"""Adaptive router (ADR-0008): a pure decision table over deterministic indicators.

Imports only ``core`` and the standard library. No I/O, no model, no logging of text.
"""

from mcp_security_proxy.router.indicators import Indicators, scan
from mcp_security_proxy.router.table import REASON_CODES, AdaptiveRouter

__all__ = ["REASON_CODES", "AdaptiveRouter", "Indicators", "scan"]
