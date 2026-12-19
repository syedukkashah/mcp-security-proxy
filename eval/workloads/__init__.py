"""Workloads for ``python -m eval.run``: scenarios, a client and a scorer bound to a runner.

:mod:`.l1` drives the scripted agent through the real proxy (no model); :mod:`.l3` drives an
official client (Claude Code) through the same proxy, scenarios and scorers. Both resolve the
run file's cases against the development scenarios (:mod:`.scenarios`) and score from the
fixture effects ledger (ADR-0019 §6).
"""
