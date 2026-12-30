# Handoff (2026-12-30)

The only handoff file. Update it in place; keep it to 30 lines. Goal, status and task list: [README](README.md).
**State.** Phase 6 is active on `phase-6/non-email-experiments` (for the head, run `git log -1`). `origin/main` is `ae54b97`: Phase 6 was merged in #158, failed CI, and was reverted in #160.

**Cleanup audit done and committed** (2026-12-31): 619 candidates decided, see [the log](docs/development/cleanup-log.md). The six review findings are fixed. The 81 failing eval tests were out of date and are fixed. Source hashes changed, so earlier paid-run approval hashes no longer match.

**Next: finish NEP-09**, now the approved Phase 6 evaluation ([plan](docs/plans/phase-6.md) section 13, 2026-12-31).
1. ADG with R3, R4 and R5: print the plan with `python -m eval.nep09_adg --block ADG --attackers R3 R4 R5`, get the owner's approval of its hash, then add `--execute --approve-preflight <hash>`. Any committed change under `src/` or `eval/` changes the hash.
2. ADG-T3, then RP, each with its own approval. Both need `--wins eval-results/nep09-adg/adg/adg-records.jsonl`; RP also takes the ADG-T3 records.
3. Overhead with the real guard, on an idle machine: `python -m eval.perf --guard real --out <file>`.

**Landing Phase 6 on `main`.** The branch now contains `main` and the revert of #160, so its pull request brings all of Phase 6 back. The owner merges it. Local CI passed (3.13 in full on `7fe8a9e`; 3.11, 3.12 and Windows in full before the last test fixes, then the affected files). Keep the branches `syedukkashah/phase-6-to-main`, `syedukkashah/adr-0027-block-explanations` and `study-replan-a5`.

**Open owner decisions.**
- Default worker model: AGENTS.md rule 11 says Opus 5.5; a later owner note (2026-12-11) says Sonnet 5.5.
- Teammate report and slides: finished or not? The old task list is in [the archive](docs/archive/handoffs/HANDOFF-2026-12-11.md).
- Caps for `reviewed.json` growth and for tool and property name length (ADR-0026 follow-up).
- Product name: AGENTS.md rule 7 says none; the live demo says "Heimdall".

**Evaluation results.** [Results page](docs/eval/nep09-study-results-2026-12-24.md); rebuild with `python -m eval.analysis.nep09`. F1-FW and R1 blocks cannot be resumed (hashes changed).

**Keys and spending.**
- Read keys only from the user environment (`OPENROUTER_API_KEY`, `OPENUNCENSORED_API_KEY`). Never print them.
- Every paid block needs the owner's approval of its preflight hash. Caps: OpenRouter study USD 7.50, OpenUncensored USD 0.50. Uncensored models are attackers only.
- Do not edit `docs/eval/nep09-study-manifest.md`, `docs/eval/protocol.md` or `docs/plans/phase-6-adaptive-attacks.md`: code hashes them.

**PRs.** None open. #161 (brief: evaluation focus) was merged on 2026-12-31. #149-#157 were closed the same day; their branches are kept.
