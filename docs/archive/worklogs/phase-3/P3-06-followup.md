# P3-06 follow-up: document the merged v1 promotion

Date: 2026-11-15. Task: `P3-06` / `task_a089f538cd07`.
Branch: `syedukkashah/p3-docs-astra`.
Base: `2c89e6a73e7a2e8349d9d16791a0ae9e05a7455a` (merged P3-05e).
Authority: existing approved Phase 3 checklist and option B; documentation only.

## Completed against the acceptance criteria

- Replaced stale global refusal and planned-promotion wording with the merged registry state:
  Horizon Small and Wolf Small validated under v1; PG2 22M failed v1 and remains a candidate.
- Documented the exact permitted platform, architecture, Python and five dependency pins,
  CPU FP32, and the measured-only CPU, thread, local-build and full-distribution limits.
  Broader runtime support, including macOS, remains unvalidated.
- Kept Horizon provisional and ungated, guard modes opt-in and deterministic mode the default.
  No pilot winner, final thresholds, detection-effectiveness or safety claim was added.
- Documented the merged pilot-only PG2 observation path and ordinary `open_guard` refusal.
  Validation v2 and ADR-0010 remain parked.
- Updated only traceability C/D/H status cells with source, unit, StubGuard and stdio evidence.
  The recorded comparison has equal blocking and zero adaptive savings; planned verification
  wording and canonical requirements were not changed. Full-phase and CI gates remain pending.
- Preserved the P3-03f known-limitation note and pilot-results placeholder byte-for-byte.

## Files modified

- `README.md`: warning, C/D/H progress and guard availability.
- `docs/guard.md`: profile state, observation boundary, exact supported field values and limits.
- `docs/architecture/overview.md`: current guard state and existing pilot observation boundary.
- `docs/plans/phase-roadmap.md`: Phase 3 status paragraph only.
- `docs/traceability.md`: C/D/H status evidence only.
- `docs/worklogs/phase-3/P3-06-followup.md`: this report.

## Evidence and verification

Read the current root AGENTS, CONTRIBUTING, canonical brief, approved Phase 3 revision 4,
ADR-0008/0009 and [P3-05e](P3-05e.md)/[P3-06](P3-06.md) worklogs. Claims were checked against
`guard/registry.py`, `catalog.py`, `environment.py`, `loading.py`, `transformers_backend.py`,
`scripts/phase3_pilot/observation.py`, the committed validation reports and numerical-fidelity
record. Router/pipeline test evidence was inspected, including the
[P3-04 comparison](P3-04.md#measured-fixture-comparison-no-detector-quality-evidence).

Commands run and observed results:

- `git status --short`: empty at entry; `git branch --show-current`:
  `syedukkashah/p3-docs-astra`; `git log -5 --oneline` began with `2c89e6a`.
- PowerShell `Get-Content`, `rg -n` and `rg --files`: read source/evidence and locate tests;
  search of the updated operator docs found no remaining global-candidate/refusal wording.
- `python -B -` using the existing coordinator interpreter, with a read-only stdlib script:
  checked local Markdown targets/heading slugs, parsed registry dependency pins with `ast`,
  compared JSON reports/catalog hashes, and compared scoped edits against the base via Git.
  No package or model imports, environment creation or dependency changes. Actual output:

```text
Local Markdown links: 73 targets, 10 heading anchors, 0 failures (5 files).
Report/source comparison: Horizon/Wolf passing verdicts, environment, five pins, FP32 and catalog hashes match; PG2 failure and provisional Horizon default retained.
Scope: traceability C/D/H status cells only; roadmap Phase 3 status only; listing limitation and pilot placeholder unchanged.
```

- `git diff --check`: exit 0, no output.
- Final link check including this worklog: `76 targets, 11 heading anchors, 0 failures
  (6 files)`.
- `git diff --exit-code -- src tests scripts pyproject.toml uv.lock docs/plans/phase-3.md
  docs/project-brief.md docs/decisions`: exit 0, no output; executable source, tests,
  dependencies, the canonical brief, ADRs and coordinator-owned plan are unchanged.
- `git diff --stat` / `git diff -- <owned files>`: reviewed the documentation-only diff.
- Orca `skills get orchestration`: loaded once; `orchestration check --terminal <worker>`:
  `No messages.` Initial `check --from` returned `Unknown flag --from`; used the reported
  supported `--terminal` flag. An initial ADR-0009 read used a nonexistent filename; corrected
  to `0009-local-guard.md` and read it in full.
- Notion enabled skills and Agent Operating Guide were fetched with instructions version
  `0.0.6`. No repository-recoverable facts were copied to Notion.

Not run: Python suites, Ruff, mypy, build, model inference, pilot or benchmarks. This task
changes only Markdown; the dispatch and plan section 4.14 require scoped documentation
verification and reuse of existing implementation evidence, not another full suite. No
downloads, installs, real client configurations, live-client runs, push, PR or merge occurred.

## Deviations, blockers and later follow-ups

No scope or design deviations; no blocker to reviewing this documentation change. The phase
plan's status remains coordinator-owned and was not edited.

Two narrow later documentation follow-ups remain with the coordinator:

1. After independently reviewed P3-03f (`0adae64`, not merged at this base) lands, update the
   operator guide's listing limitation to match the merged behavior; keep the note until then.
2. After fresh calibration, held-out pilot and latency/memory benchmarks, fill the pilot-results
   placeholder from measured reports, with PG2 observation-only and provisional conclusions.

The final commit ID and `git log --oneline` are supplied in the completion handoff so this
report does not attempt to contain its own commit hash.
