"""The evaluation runner (ADR-0019; plan 3.1, 4.4, 4.5, 4.9, 4.11).

Run-file validation (:mod:`.config`), the preflight record (:mod:`.preflight`), the manifest
and record writing (:mod:`.manifest`), episode order (:mod:`.schedule`), the resumable
sequential runner (:mod:`.engine`), minimal child environments (:mod:`.isolation`),
``python -m eval.run`` (:mod:`.cli`) and the in-process session driver (:mod:`.inprocess`).
"""
