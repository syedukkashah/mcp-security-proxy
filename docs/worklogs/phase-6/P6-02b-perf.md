# P6-02b (part 2): local overhead driver `eval/perf/`

Date: 2026-12-02. Worker (Claude Opus 5.5, effort high). Branch `syedukkashah/p6-02b-perf`,
base `7484a35` (`main`). Plan 4.12; protocol, Overhead (L1). `eval/clients/` is another
worker's part of P6-02b.

## What was done

- `eval/perf/driver.py` (`python -m eval.perf --out run.json`): a scripted MCP client, no
  model, drives the `web` fixture of `eval/mcp_scenarios/servers` over stdio, either directly
  (path `direct`) or behind the real `python -m mcp_security_proxy run` process (path `proxy`,
  one target per `DefenseMode`). The process environment comes from
  `eval.mcp_scenarios.harness.child_environment` (throwaway home under the work directory).
  Each proxy target is enrolled once (tools pinned) before measuring; guard modes get a
  policy written into the work directory.
- Conditions per cell: `benign_unique`, `attack_unique` (stub high marker, so guard modes
  block), `repeated` (one page fetched repeatedly) and `policy_block` (a rule blocks the tool;
  proxy modes with a policy only). Cells are tagged `path`, `mode`, `guard` (`none` or
  `stub`), `condition`, `payload_bytes`, `concurrency`.
- Controls: `--seed` (payload text, cell order, cold-start order), `--warmup` unmeasured calls
  per session, `--repetitions` sessions per cell in seeded shuffled order, `--calls` measured
  calls per cell, `--cold-starts` fresh process starts per target, `--payload-bytes`,
  `--concurrency`, `--timeout`. Defaults follow the protocol (200 calls, 10 cold starts).
- Measured: per-call client round trip (`perf_counter_ns`), nearest-rank p50/p95/max with
  count and stdev, outcomes (`ok`, `tool_error`, `protocol_error`, `timeout`), calls/s over
  measured wall time, `added_p50_ms` (difference of medians against the matched direct cell;
  no p95 overhead derived), cold start (spawn to initialize, to tools/list, first call).
- CPU and peak memory: `eval/perf/host.py` wraps the measured process (`-m` module) and writes
  its own CPU user/system seconds and peak working set (Windows, `GetProcessMemoryInfo` via
  ctypes) or max RSS (POSIX) at exit. On the proxy path the proxy is measured, not its
  upstream fixture. CPU per call = (session CPU minus median cold-start CPU) / extra calls; a
  negative result (noise at small counts) is recorded as `Unknown(not_observed)`, never 0.
  `--stub-guard` replaces `session.open_guard` with `StubGuard` in that process only.
- `eval/perf/machine.py`: OS, release, version, architecture, CPU model, logical cores, RAM
  total and available, Python version and implementation, versions of `mcp`, `mcp-security-proxy` and the other listed packages.
- `eval/perf/records.py`: the run file model `PerfRun` (`schema_version` 1, pydantic, frozen,
  `extra="forbid"`), validated on write and on load; `save` never overwrites. Reuses
  `eval.model.TimingSummary` and `Unknown`.

## Decisions (orchestrator, 2026-12-02)

`eval/analysis/report.py` reads only `EpisodeResult` lines; perf samples are not episodes.
Approved: perf has its own run file with `schema_version`, never fake `EpisodeResult` lines.
The report section that loads it and prints the machine description is a separate stacked PR
("P6-04 follow-up: local overhead section"). `eval/model.py` unchanged.

## Limits

- Guard modes use `StubGuard`; real-model overhead is planned on the owner's validated stack.
- Peak memory is the whole-process peak, dominated by imports; per-call memory is not derived.
- Numbers from the tests are meaningless (2 calls per cell); the tiny run checks shape only.

## Commands

- `python -m uv run pytest tests/eval/test_perf.py -q`: 8 passed in 48.25s.
- `python -m uv run ruff format --check .`, `ruff check`, `mypy`: clean.
- `python -m uv run python -m eval.perf --out <tmp>/perf1.json --calls 4 --warmup 1
  --repetitions 2 --cold-starts 1 --payload-bytes 64,512`: `wrote 36 cells, 5 cold starts`.
- `scripts/ci_local.py`: not run (orchestrator runs it).

## Stacked follow-up: report section (P6-04 follow-up)

Branch `syedukkashah/p6-04-perf-section` (base `syedukkashah/p6-02b-perf`). `python -m
eval.report ... --perf <run.json>` (repeatable) validates each run file, lists and hashes it as
an input, and adds "Local overhead" with the machine table, the warm-call cell table (tags,
n, p50, p95, SD, added p50, calls/s, CPU ms per call, peak MiB, outcomes) and cold starts.
Unknown values print as `unknown (<reason>)`. Tests in `tests/eval/test_analysis_report.py`
(hand-built run file; another schema version is rejected): 8 passed.
