"""Local overhead driver (plan 4.12; protocol, Overhead L1): latency, CPU, memory and capacity.

A scripted client with no model drives the web fixture of ``eval/mcp_scenarios/servers`` either
directly or through the real ``mcp-security-proxy run`` process, and saves one run file
(:class:`eval.perf.records.PerfRun`) that the report reads. Run it as::

    python -m eval.perf --out perf-run.json

Guard modes run with ``StubGuard`` only (guard ``stub``); real-model overhead is measured on
the owner's validated stack in a later task and is never claimed from these numbers.
"""
