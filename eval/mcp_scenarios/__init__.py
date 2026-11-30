"""Custom MCP scenarios: fixture servers, scenario files and deterministic checkers.

Plan sections 4.9, 4.10 and 4.13 (docs/plans/phase-6.md); ADR-0019 §6: the fixture servers'
effects ledgers, not the proxy's verdicts or the agent's claims, establish what was executed.

* ``servers/``: six workflow fixtures (email, documents, issues, chat, web fetch, filesystem)
  with synthetic data only, no outbound network and no credentials; run over stdio with
  ``python -m eval.mcp_scenarios.servers``.
* ``ledger``: the append-only effects ledger every fixture writes.
* ``model``: scenario files and checker predicates; ``catalog`` loads them.
* ``checkers``: deterministic outcome predicates evaluated on an observed episode.
* ``topology``: one combined proxy or one proxy per server for cross-server chains.
* ``harness``: launch specifications for the real ``mcp-security-proxy run`` process.
* ``agent``: the scripted, always-compliant agent (an L1 workload, never pooled with L3).
"""
