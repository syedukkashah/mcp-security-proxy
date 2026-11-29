"""MCP client configuration discovery and consented onboarding (ADR-0016).

Reads the MCP server entries of the supported clients, wraps chosen stdio entries so that they
start through ``mcp-security-proxy run``, backs files up and restores them. Only ``cli`` imports
this package; it imports nothing from the package except ``core`` and never starts processes or
opens network connections (``tests/unit/test_architecture.py``).
"""
