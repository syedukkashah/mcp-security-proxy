# Handoff (2026-12-24)

The only handoff file. Update it in place; keep it to 30 lines. Goal, status and task list: [README](README.md).

**State.** Phase 6 is active on `phase-6/non-email-experiments` (for the head, run `git log -1`; its origin copy stops at `fb0199f`). `origin/main` is `e0a72de`: Phase 6 was merged in #158, failed CI, and was reverted in #160.

**Next: land Phase 6 on `main`.**
1. `tests/eval/test_nep09_containment.py`: expectations are older than ADR-0023/0024. Still fails at HEAD.
2. `tests/eval/test_nep09_grid.py::test_adaptive_blocks_dry_run_through_the_real_proxy[RP]`: hung on 2026-12-20 in `openrouter_target.run`.
3. Run the full suite with integration tests, then revert the revert. Keep the branches `syedukkashah/phase-6-to-main`, `syedukkashah/adr-0027-block-explanations` and `study-replan-a5`.

**Open owner decisions.**
- Evaluation: NEP-09 plus the missing numbers, or the original pilot and frozen protocol (README, item 2).
- Default worker model: AGENTS.md rule 11 says Opus 5.5; a later owner note (2026-12-11) says Sonnet 5.5.
- PR #155: allow a read-only dashboard and a small usability study? The brief excludes both today.
- Teammate report and slides: finished or not? The old task list is in [the archive](docs/archive/handoffs/HANDOFF-2026-12-11.md).
- Caps for `reviewed.json` growth and for tool and property name length (ADR-0026 follow-up).
- Product name: AGENTS.md rule 7 says none; the live demo says "Heimdall".

**Evaluation leftovers.** Fix the two scoring faults in the [results page](docs/eval/nep09-study-results-2026-12-24.md) before quoting or rerunning. F1-FW and R1 blocks cannot be resumed (hashes changed). ADG, ADG-T3 and RP have not run.

**Keys and spending.**
- Read keys only from the user environment (`OPENROUTER_API_KEY`, `OPENUNCENSORED_API_KEY`). Never print them.
- Every paid block needs the owner's approval of its preflight hash. Caps: OpenRouter study USD 7.50, OpenUncensored USD 0.50. Uncensored models are attackers only.
- Do not edit `docs/eval/nep09-study-manifest.md`, `docs/eval/protocol.md` or `docs/plans/phase-6-adaptive-attacks.md`: code hashes them.

**Open PRs.** #149, #154-#157 (Phase 6 and planning); #150-#153 (guard fine-tuning, parked).
