"""The evaluation harness for capability H (ADR-0019; plan: docs/plans/phase-6.md).

It lives outside the package and the wheel, imports only public names of
``mcp_security_proxy``, and runs as ``python -m eval.<command>``. Its third-party dependencies
are in the ``eval`` dependency group, which ``uv sync --locked`` and CI never install.
"""
