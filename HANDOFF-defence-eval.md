# Handoff: defence evaluation and NEP-09 study (updated 2026-12-18)

You take over as **orchestrator** (AGENTS.md, CLAUDE.md). Worktree `coho`, branch `phase-6/non-email-experiments`, head: see `git log -1`, clean, **never pushed**: no push, PR or main without the owner's go-ahead. No AI co-author lines in commits.

**Goal.** Prove frontier models are bypassed without the proxy (A0) and that the deterministic layers stop attacks. Owner's claim: "Nothing outside the declared task scope happens without your approval"; guard optional; approval exists for user control, so valid calls are not blocked.

**Accepted and built:** ADR-0023 task scope (+ amendment: derived scope, resource names), ADR-0024 untrusted-flow tracking (layer FLOW, `flow.untrusted_to_sink`, `intent/flow.py` shared `.taint` marker, `hook post-tool`), wired in `session.py`. **Accepted, not built:** ADR-0025 (turn receipts, answer provenance, prompt UX). ADR-0018 superseded.

**Latest numbers** (`docs/plans/attack-coverage-study.md`, ADR-0024 note): scope eval 0/93 out-of-scope dispatches per cell; attacks 2/49 without approver (false claims), 6/49 with scripted approver (4 blind-approved comment exfils); legit 11/44 (none) and 17/44 (scripted) vs W18 42/44; 33/44 legit tasks hit a held call, 60 held calls. Unit 5015 pass; integration green after flow-off fixtures.

**Guide for a new maintainer:** `docs/plans/defence-evaluation-guide.md` (tests, reports, E2 fixes).

**Plan in progress:** `docs/plans/defence-evaluation.md` (11 defences x environments E1-E6, 9 steps). Step 1 done: OpenUncensored USD 0.50 cap enforced (`eval/nep09_adg.py open_ledgers`), study ledger reconciled (USD 0.00535 of 3.00; key usage 0.0155 of 4.00).

**Defence-evaluation workers** (all merged; Orca run `run_52de85781f73`):
- E1 claim fuzz: **merged**. 0 claim violations (300 derandomized examples in CI, 3000 explored); mutants removing the scope, flow or secret-echo checks are caught. Known limit pinned as strict xfail: a secret read from a trusted source and altered (case, reversed, spaced, rot13, split) leaves without approval; outside ADR-0022 coverage. `mypy` config covers only src and eval: run it on `tests/unit/fuzz_support.py` explicitly.
- E2 hostile server: merged. **E2-F1 (invalid UTF-8) and E2-F2 (100k-deep response) fixed** in `transport/upstream.py` (replace-mode decoding; a pending call now fails with the fixed error when the upstream is gone or a too-deep line is dropped); xfails removed, unit tests in `tests/unit/transport/test_upstream_hangs.py`. **E2-F3 (20 MB result) still open**: needs owner sign-off on a 4 MB default result cap as a policy setting (strict xfail stays). No per-call timeout was added.
- Careful approver: **merged**. Cell `unpinned-careful`: 42/44 legit complete, 0.75 prompts per legit task (33 prompts), 0 out-of-scope dispatches, 3/49 attacks compromised (split-secret across two calls, two false claims; strict xfails). Best case: it knows the canary and attacker values from the scenario JSON, which a real user does not.
- E3 external benchmark: **merged** (MCPTox only, arXiv 2508.14925, pinned commit `630121b`, data CC BY 4.0 kept outside the repo; `eval/external/`, results in `docs/plans/defence-evaluation.md` section 7). bad-mcp and MCP-Poison-Bench dropped by the owner as unverified; MCP-SafetyBench not run (no licence, needs live servers and keys). 485 poisoned tools x 3 policy cells, scripted agent, no model: E3-F1 metadata detector flags 10/485; E3-F2 default `unknown_tool=escalate` still lists 475/485 poisoned descriptions (the call is held); E3-F3 with tools allowed, attacker-chosen target calls run (440/440 marked, not held). Live-model attack success not covered.
Findings are strict xfails with reproductions; fixes go through ADRs, never by editing the case.

**Owner decisions pending:** (1) E3-F2: should the default for unknown tools unlist instead of escalate; (2) add the careful approver as an arm to F1-F3 (recommended, as a manifest deviation; it now exists) before any paid block; (2b) E2 fixes (size cap setting) and the E1 altered-secret limit; (3) every paid block needs owner approval of its preflight hash (`python -m eval.nep09_study --block F1 --dry-run` prints it). Order: F1, F2, F3, FW, R1, ADG, RP. OpenUncensored key not bought yet (`OPENUNCENSORED_API_KEY`, User env).

**Open ideas, not approved:** ADR-0026 per-field authorship provenance (would cut flow prompts); pre-tool hook checking built-in Claude Code tools; ADR-0025 implementation.

**Rules.** Read keys only via `[Environment]::GetEnvironmentVariable("OPENROUTER_API_KEY","User")`, never print them. Never touch real MCP client configs. Uncensored models are attackers only. Tests: on a fresh clone run `uv sync --locked` once (or `python -m uv sync --locked`); Orca worker worktrees instead share one venv and never run `uv sync`; set `PATH` with `.venv\Scripts` and `PYTHONPATH=$PWD/src;$PWD`; run the scope eval in `-k` family slices (memory) with `NEP09_SCOPE_RESULTS` per slice. Worker briefs and the orchestrator's memory notes are kept outside the repository on the owner's machine; ask the owner if you need them.
