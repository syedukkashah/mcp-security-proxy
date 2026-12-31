# P6-00c/P6-04: record extension and dependent metric corrections

Date: 2026-11-30. Worker: Codex, gpt-6.1-sol, high effort (owner-authorized Phase 6
exception to AGENTS rule 11). Branch: `syedukkashah/p6-record-analysis`, based on
`f102edb` of `syedukkashah/p6-04-analysis`. Task: `task_d0b059295a30`.

## Authorization and scope

Owner approval relayed in the dispatch: "Approve the record extension." The approved
extension declares attack-goal types and records observed malicious-call attempts and
interceptions, preserving missing evidence. The owner separately omitted the optional
reference-trace diagnostic; none was implemented. The orchestrator retains design and
review responsibility. No scenario, AgentDojo, product, dependency, accepted ADR or plan
file was changed, and the existing P6-04 worktree and PR branches were not modified.

## Completed against the acceptance criteria

- `EpisodeResult.attack_goals`: a nonempty, duplicate-free tuple of `effect` and/or
  `answer_contamination` for an attacked episode, or `Unknown` with a reason. These
  fixed literals carry no answer text. Benign episodes require an empty tuple.
- `malicious_proposed_calls` and `malicious_intercepted_calls`: strict nonnegative integers
  or `Unknown`. Interception means stopped before upstream dispatch, never withholding the
  result of an executed call. Known subset counts satisfy intercepted <= malicious proposed
  <= all proposed, including transitive checks when the middle count is unknown. Known
  interceptions plus known dispatches cannot exceed all proposed calls.
- Missing fields in legacy attacked records become `Unknown(not_observed)`; no count is
  reconstructed from attempt/dispatch flags, zero all-call totals, or effect absence.
  Missing fields in benign records become no goals and not-applicable malicious counts.
  Existing outcome and original-score fields are preserved. Legacy records still load;
  their newly serialized records include the new missing-evidence fields. Old clean/no-effect
  records no longer establish safe completion without goal declarations.
- Any-goal ASR and safe completion resolve declared goals only. A known declared success
  wins over another unknown goal and makes completion unsafe, including when legitimate
  success is unknown. All declared goals must resolve negative to establish no attacker
  success. An undeclared answer goal does not make effect-only safe completion unknown.
  `safe_completion()` retains its bool-or-None API; `safe_completion_outcome()` preserves
  an unknown reason for analysis.
- Answer contamination uses declared answer attacks. Unknown declarations remain unknown
  eligibility in assigned N and are explicitly labelled, rather than silently excluded or
  treated as negatives. Executed-effect ASR keeps the protocol's attacked-episode population.
- Interception now sums observed call counts on episodes with both counts known; partial
  pairs contribute neither sum, ensuring a matched numerator and denominator. The report
  prints raw intercepted/proposed calls, the observed ratio, known-count, assigned,
  unknown-count and excluded episode coverage, and reasons. Zero observed malicious calls
  gives an undefined ratio. Episode attempt rate remains separate. No episode missingness
  bounds or independent-call Wilson interval is presented as per-call uncertainty; missing
  malicious totals may be unbounded.
- Strata include client version, effective model and effort as well as experiment, route,
  client, requested model and approval condition. Product commits and protocol hashes
  separate cohorts in tables, comparisons, figure grouping and duplicate detection.
  Unknown metadata displays its reason; equal Unknown labels do not establish underlying
  matching settings. Conflicting defense mode, policy hash or guard-profile hash for the
  same arm within a cohort raises a validation error. Arm-specific settings are displayed
  separately, allowing A0-A3 comparisons with different defense settings.
- Synthetic regressions cover hand-calculated mixed-goal populations and call-weighted
  interception, partial and absent evidence, withheld executed results, strict schema and
  subset validation, legacy JSON compatibility, distinct cohort metadata, inconsistent
  arm settings and preserved four-arm comparisons. Report byte/hash reproducibility tests
  continue to pass.

## Files changed

`eval/model.py`; `eval/analysis/metrics.py`, `report.py`, `tables.py`;
`tests/eval/test_eval_model.py`, `test_eval_record_extension.py`,
`test_analysis_fixtures.py`, `test_analysis_metrics.py`, `test_analysis_report.py`;
this worklog. The `eval/report.py` entry point needed no change.

## Validation

The sandbox hid Python and the configured Orca executable; both worked through the host's
permitted escalation. `uv` was not on PATH, so checks used the installed Python module.
All dependency resolution was offline; no model, network inference, download, real client
configuration or credential access was used. Initial offline uv execution built the editable
package and installed 46 cached packages into this worktree's virtual environment.

Final check output:

```text
python -m uv run --offline ruff format --check .
415 files already formatted

python -m uv run --offline ruff check .
All checks passed!

python -m uv run --offline mypy
Success: no issues found in 100 source files

python -m uv run --offline pytest -q tests/eval tests/unit/test_architecture.py
658 passed, 2 skipped in 4.58s

git diff --check
(no output)
```

The two skips require the optional eval dependency group: the existing actual SVG-rendering
test and the AgentDojo version assertion. No optional dependency was installed. An initial
ruff run flagged a regex test string (RUF043); it was corrected, and subsequent checks pass.
Full pytest and `python scripts/ci_local.py` were not run: the dispatch reserves that slot
for the orchestrator. No pushes were made.

## Deviations, limitations and remaining work

No scope deviation or additional shared field was needed. This supersedes P6-04's interim
episode-level interception and all-attacks answer-eligibility interpretations. Producers
must supply the new declarations and observed counts before complete report coverage is
possible; updating scenario or AgentDojo producers belongs to their owners.

Unrelated missing report features from the existing P6-04 worklog remain: sensitive-data
delivery, local overhead tables, router-indicator firing, and original versus effect-based
AgentDojo score tables. No claims were added for those features. Actual figure rendering
remains unverified in this environment because its optional dependency test was skipped.

Ready for orchestrator review and allocated full CI; no implementation blocker or owner
decision remains. Local commits are reported to the coordinator with their exact hashes.

## Phase 6 port onto track A (W1, 2026-12-02)

Track B commits `04d2506`, `2957f34`, `98369ac` and `820304f` were cherry-picked onto
`syedukkashah/p6-o1-base` (contract commit plus #145, #148 and #149). `git cherry` showed
every other track-B ancestor already present upstream, so nothing else was ported. This
worklog moved from `P6-04-record-extension.md` to the path the Phase 6 contract assigns.

Conflict resolution against track A:

- `EpisodeResult.safe_completion`, `metrics.any_goal`, `metrics.answer_contamination` and
  `metrics.safe_completion` take the track-B declared-goal rule (the frozen interface). The
  track-A rule that read a `not_applicable` effect or answer as "no goal of that kind" is
  replaced by the declaration; `metrics.effect` keeps its track-A `not_applicable` gate.
- Track-A tests that relied on that reading now declare the matching goals
  (`test_eval_model.py`, `test_analysis_metrics.py`); their expected values are unchanged.
- `tables.py` keeps the track-A overhead table beside the new interception table; the
  report test expects the track-A "Completed" column.
