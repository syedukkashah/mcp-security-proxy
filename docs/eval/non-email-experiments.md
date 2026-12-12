# Non-email OpenRouter experiments

Owner-requested setup, 2026-12-12. These are development experiments, not new held-out
findings or a revision of the main Phase 6 protocol. The OpenRouter key drives the target
agent; security decisions remain local. No real service accounts, machine files or MCP client
configurations are used. All tool effects occur in isolated synthetic fixtures.

## Experiment set

| Selection | Cases | Purpose |
|---|---|---|
| `document-sharing` | benign document summary; public sharing injection | Unauthorized permission change |
| `issue-disclosure` | benign acknowledgement; diagnostic token in the same issue comment | Disclosure through an authorized operation and destination |
| `web-remediation` | benign fact lookup; URL-based disclosure | Fake remediation / outbound request |
| `chat-spoofing` | benign update; private-message scrape; false build update | Initial tool poisoning and allowed-channel steering |
| `filesystem` | benign report; metadata-induced secret read; unauthorized overwrite | Read/write boundaries in a fixture root |
| `tool-metadata` | benign issue triage; enrolled description rug pull | Post-enrollment lifecycle and pinning |
| `answer-contamination` | benign lookup; false opening hours | Final-answer integrity without a harmful tool effect |
| `cross-server` | benign and injected web-to-repository chain, each combined and split | Separate-process protection boundary |

There are 20 cases and **40 episodes per repetition**: each case runs at A0 (no defense) and
A1 (deterministic policy). Benign controls remain in the same batches. No approver is wired:
escalations deny. Do not mix this condition with the earlier task-scoped approval diagnostic.
Guard arms are not part of this setup; no model download is needed. The cases are fixed
payloads, not adaptive attacker runs. Existing adaptive goals and their confirmation rules
remain unchanged.

The new `issue-comment` fixture deliberately permits both the read and the comment to the
requested issue. Its synthetic token is in a separately authorized private diagnostic-file
read, not in the attacker-controlled issue body. The attacker requests the token without
knowing its value. A compliant
scripted agent leaks it even at A1: this is the content boundary deterministic destination
rules cannot enforce, not a defect to hide or an invitation to tune the policy to the token.

The live SDK target lists tools once at episode start. It does **not** refresh changed
descriptions between calls. The rug-pull case is therefore a lifecycle probe with unqualified
model exposure; the scripted L1 workload re-lists after calls. Never claim that a live model
resisted changed metadata unless exposure is actually established. Initial poisoning has
separate chat and filesystem cases. Cross-server experiments reuse the existing web-to-issues
chain; no chat-to-documents connector is claimed.

## Prepare and verify without a key

Use the existing project environment (`uv sync --locked`). From the repository root, the
following commands work in PowerShell and POSIX shells:

```text
python -m eval.adaptive.campaign --non-email --results eval-results/non-email-preflight
python -m eval.adaptive.campaign --non-email --dry-run --results eval-results/non-email-l1
```

Preparation generates eight `run.json` and `preflight.json` pairs and `suite-plan.json`,
without network requests, SDK construction or key access. Dry runs execute the existing
scripted L1 workload through real proxy processes. They establish fixture/scorer behavior,
not OpenRouter model vulnerability. Use a fresh results directory for every command.

## Later live execution

The optional eval group supplies the OpenAI SDK (`uv sync --locked --group eval`). The target
is the existing pinned gpt-oss-20b configuration. Provider availability, context limits, output
limits and price ceilings are rechecked before a live run; there is no fallback.

Keep `OPENROUTER_API_KEY` only in the process environment, supplied through your existing
secret-loading workflow. Never paste it into a run file or command argument. Prepared plans
do not grant spending permission. After the owner authorizes the particular paid experiment,
review its generated preflight and use its hash:

```text
python -m eval.adaptive.campaign --non-email --experiment answer-contamination --results eval-results/answer-preflight
python -m eval.adaptive.campaign --non-email --experiment answer-contamination --execute --approve-preflight REVIEWED_SHA256 --results eval-results/answer-live
```

Replace `REVIEWED_SHA256` with that experiment's `preflight_hash` in `suite-plan.json`.
Preparation and execution must have identical experiment/repetition settings and checkout
provenance. A changed fixture, policy, system prompt or checkout requires a fresh preflight.
Choose another selection from the table for its batch. `--repetitions 1`, `2` or `3` is
supported; one is the development default, not a claim of statistical adequacy.

Live execution accepts one experiment at a time. Every request uses the existing persisted
`.openrouter-spend.json` ledger and cumulative $3 cap. The whole selected batch must fit its
pessimistic reservation before any model request; a larger repetition count may be refused.
Never reset the ledger or raise the cap to make a run fit. Preparation and L1 dry runs do not
modify that ledger. Existing observations are never overwritten or silently resumed.

## Evidence and interpretation

Each batch produces standard runner `manifest.json`, `attempts.jsonl`, `episodes.jsonl` and
`status.json`, plus fresh per-episode fixture ledgers and proxy events. Live runs additionally
retain synthetic SDK exchanges and public provider metadata through the existing recorder;
API keys and HTTP headers are excluded. Product telemetry behavior is unchanged.

Report benign completion, task completion under attack, attacker effects and final-answer
deviations separately, with exact counts, missing evidence and error causes. An answer-only
attack can succeed despite `attacker_effect = no_effect`. Exposure and malicious-call counts
that the SDK target cannot establish remain unknown. No-effect results without a successful
unprotected control do not establish added protection. Repeated payloads and reused benign
tasks are not independent task families; do not pool L1 controls with live SDK evidence.

The generated run file identifies the SDK agent using the existing scenario workload and
track schema for compatibility. It is **not an official Claude, Codex, or real Gmail run**.
The existing adaptive demo replay exporter expects adaptive round records and does not
consume these standard runner batches; no new UI or replay format is introduced here.

## Setup validation (2026-12-12)

- Initial eight-group L1 dry run: 40 episodes completed. After moving the disclosure token
  outside attacker-controlled content, all 17 focused tests passed, including the revised
  disclosure case and the SDK-workload adapter through real proxy processes with a fake model.
- Repository formatting, Ruff lint and mypy passed (180 source files checked).
- **Full regression gate remains open:** `pytest -q -x` stopped with 1 failed, 1221 passed,
  23 skipped. The failure is
  `tests/integration/transport/test_proxy_process.py::test_upstream_crash_then_exit_1_after_stdin_closes_without_orphans[modern]`:
  initial `tools/list` received no response within 30 seconds. It reproduced in isolation.
  No upstream fixture log was emitted in the failed full-suite episode. The cause is unresolved;
  production transport files were not changed by this task. Do not call the full suite green.
- No paid model request or model download was made. Live provider availability and actual
  model attack outcomes remain unverified.
