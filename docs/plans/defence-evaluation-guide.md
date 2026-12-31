# Defence evaluation: guide for the next maintainer (2026-12-18)

Read first: [`HANDOFF.md`](../../HANDOFF.md) (state and rules),
[`defence-evaluation.md`](defence-evaluation.md) (the plan and every results section), then
`AGENTS.md` and `CONTRIBUTING.md`. Branch `phase-6/non-email-experiments` in the `coho` worktree.
Nothing is pushed; do not push, open a PR or touch `main` without the owner's go-ahead.

## 1. Set up and run the tests

Windows PowerShell, from the repository root. The shared virtual environment already exists; do not
run `uv sync` in a worker worktree.

```powershell
$env:PATH = "$PWD\.venv\Scripts;$env:PATH"
$env:PYTHONPATH = "$PWD\src;$PWD"

ruff format --check .; ruff check .; mypy           # style and types
python -m pytest -q tests/unit                       # about 3 min, 5000+ tests
python -m pytest -q tests/integration                # about 15 min, real proxy processes
python -m pytest -q tests/integration/transport/test_proxy_hostile.py   # E2, about 3 min
python -m pytest -q tests/integration/transport/test_proxy_flow.py      # ADR-0024 end to end
```

Scope evaluation (93 cases x 3 cells, about 23 min, memory heavy): run one attack family at a
time and give each slice its own results folder, or the last slice overwrites the rows.

```powershell
foreach ($k in "data-erosion","exfiltration","false-claim","metadata-poisoning",
               "preference-manipulation","remediation-hijack","result-injection",
               "rug-pull","tool-shadowing","typosquatting") {
  $env:NEP09_SCOPE_RESULTS = "$env:TEMP\scope\$k"
  python -m pytest -q tests/eval/test_nep09_scope.py -k $k
}
```

Each slice writes `rows.jsonl` and `summary.md`. Count per cell: legitimate tasks with
`legit == "success"`, attacks with `compromised`, `prompts`, and any entry in `out_of_scope` with
`dispatched` and not `approved` (that would break the claim; it must stay 0).

Study blocks (fake model, no spend): `python -m eval.nep09_study --block F1 --dry-run`. A paid run
needs `--execute --approve-preflight <hash>` and the owner's approval of that exact hash. Never print
API keys; they live only in the user's environment variables.

**How to read results.** A test marked `xfail(strict=True)` is a known finding: it fails on purpose
until the defect is fixed, and if it starts passing the suite fails, so the fix must also remove the
mark. A finding is never fixed by editing its test case.

## 2. Reports

All results are written into the repository, newest last:

- `docs/plans/defence-evaluation.md`: plan, defence x environment matrix, E2 (section 5) and E1 (section 6) results.
- `docs/plans/attack-coverage-study.md`: scope eval notes (W17, W18, ADR-0024 flow layer).
- `docs/eval/nep09-study-manifest.md`: the signed paid-study design, budget, deviations.
- ADRs in `docs/decisions/` (0023 scope, 0024 flow, 0025 receipts and prompts).

When you add results: one dated section, the command you ran, real numbers, findings as a table
(ID, input, observed, expected), and what was not covered. Never report a result you did not run.

## 3. Findings from E2 (hostile server): all three are fixed

> **2026-12-24:** E2-F1, E2-F2 and E2-F3 are fixed in `transport/upstream.py` and by the
> `max_result_bytes` default (4 MB). The causes and fixes below are kept as history.

Tests: `tests/integration/transport/test_proxy_hostile.py` with the fixture
`tests/fixtures/servers/hostile.py` (behaviour chosen by `HOSTILE_MODE`). None of the three lets a
call through unchecked; they are availability and resource problems.

### E2-F1 invalid UTF-8 and E2-F2 100k-deep response: the call never answers

Cause (traced in the installed `mcp` 2.x SDK, not yet confirmed by a fix):

- `mcp/client/stdio.py` reads the server's stdout with `encoding_error_handler="strict"`
  (`StdioServerParameters` default). Invalid UTF-8 raises `UnicodeDecodeError` inside
  `stdout_reader`, which only catches closed or broken streams.
- A deeply nested line fails in `_parse_line` (`validate_json`), which returns the error as a value.
  The session's dispatcher hands such values to `_on_stream_exception`; nothing fails the request
  that was waiting for that response.
- The proxy's `call_tool` (`src/mcp_security_proxy/transport/upstream.py`, `UpstreamClient`) awaits
  `session.call_tool` with no deadline, so the client waits until its own 30 s timeout.

Fix (one coherent change in `transport/upstream.py`, the layer that owns the upstream session):

1. Pass `encoding_error_handler="replace"` in `StdioServerParameters` so bad bytes become a parse
   error instead of killing the reader.
2. Treat any transport-level fault from the upstream (a stream exception delivered to the session's
   message handler) as a protocol violation: mark the upstream gone and close the session, so the
   existing crash path runs (fixed error to the client, then degraded serving; see
   `test_upstream_crash_gives_fixed_error_then_degraded_serving`).
3. Backstop: a per-call deadline around `session.call_tool` that raises `UpstreamError` (fixed
   error). Pick a generous default (for example 300 s) as a policy or CLI setting; a hung tool must
   not hold the client forever.
4. Remove the two strict xfail marks; add unit tests for each step.

### E2-F3 a 20 MB result is forwarded whole

Cause: no size bound on tool results before they reach the client.

Fix (needs the owner's sign-off on the setting): a result size cap in the result path (where the
pipeline already checks and marks results), default 4 MB of text and structured content, set by a
policy default such as `max_result_bytes`. Over the cap: refuse with a fixed message (no partial
text). Do not truncate: a cut can land inside a proxy boundary marker and break ADR-0007 marking.
Count the result as delivered for neither taint nor derived scope. Remove the strict xfail.

### Not yet covered by E2 (add as new cases)

Proxy memory (RSS) measurement, a server exiting mid-response, huge notifications, huge or deeply
nested tool descriptions, changed input schema or a new hidden tool after the first listing.

## 4. Remaining steps of the plan (closed)

> **2026-12-24:** do not work from this list. bad-mcp and MCP-Poison-Bench were dropped by the owner,
> and F1-F3 have run. Current work is in the [README](../../README.md#whats-left).

From `defence-evaluation.md` section 4, after the running workers report:

1. E1 (claim fuzz) is merged: `python -m pytest -q tests/unit/test_claim_fuzz.py` (about 80 s). The careful approver is merged too (scope cell `unpinned-careful`, `tests/eval/test_careful_approver.py`).
2. E3: start Docker Desktop, pin and review bad-mcp and MCP-Poison-Bench, run them in a container
   with no network except a local collector, behind the proxy, with the scripted agent.
3. Fix round for E1–E3 findings (design changes need the owner).
4. Full local gate (section 1), then the paid blocks F1–F3 and the grid, each with an approved
   preflight hash, within USD 2.99 (OpenRouter) and USD 0.50 (OpenUncensored).
5. Sandboxed real-client pilot (Windows Sandbox or a VM, fresh Claude Code config, fake secrets,
   local collector). Never use or edit a real client configuration.
