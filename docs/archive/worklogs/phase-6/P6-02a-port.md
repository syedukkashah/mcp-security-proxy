# P6-02a: evidence and recovery port (W2)

Task `task_e07462b7e984`, 2026-12-02. Contract: [`docs/phases/phase-6.md`](../../../phases/phase-6.md),
section "W2 P6-02a evidence and recovery port". Base: W1's top branch
`syedukkashah/p6-record-port-2` (`b31ff62`), which already carries the record prerequisites
(`04d2506`, `2957f34`, `98369ac`, `820304f`). Those were not re-applied here.

## What was ported

Track B commits, in order, as four stacked local branches:

| Branch | Track B commits | Content |
| --- | --- | --- |
| `syedukkashah/p6-02a-port-1` | `b020cde`, `43c4bc0`, `2f42995` | final-update utility scoring, shared document identity and disclosure sinks, defended proxy isolation test |
| `syedukkashah/p6-02a-port-2` | `d3f9659`, `50ba75c` | frozen scenario goals and malicious call rules (`accounting.py`), attempt-bound ledger evidence |
| `syedukkashah/p6-02a-port-3` | `7ab14c4` | atomic recovery activation (`recovery.py`, `observe.py`) and occurrence accounting |
| `syedukkashah/p6-02a-port-4` | `dd36e35` (test only), `6b49885`, this worklog | fault acceptance tests, abrupt fixture death versus graceful recovery |

`git cherry` showed none of these commits on the base. The record commits on the
`candidate-scenario` branches (`231760e`, `bbed902`, `7cea400`) and the track B runner commits
are W1's scope or retired track B; they were skipped.

## Conflicts and portability (plan 4.9)

Only `eval/mcp_scenarios/servers/filesystem.py` conflicted (`b020cde`). The base already holds
the portable fixture path fixes `62eae36` (portable names, OS errors as tool failures) and
`732dd92` (per-episode user and temporary directories), which track B lacked. The resolution
keeps both: the base's `_portable` / `_io` path handling and track B's `os.path.normcase`
resource identity, so a resource identity names the same file the platform's file system
does. After the port, `eval/mcp_scenarios/**` equals track B tip `6b49885` except for those
two base fixes.

## CI recovery diagnosis (from track B `ed63c3f`)

Track B's CI run at `a5020f2` failed one assertion in
`test_driver_timeout_cannot_fabricate_terminal_state_for_a_killed_fixture` on Linux 3.11 and
3.12. In MCP 2.3.0, `mcp/client/stdio.py` starts each POSIX child in its own session, so the
old fault setup did not kill the fixture abruptly; the fixture shut down gracefully and wrote a
terminal ledger entry. `6b49885` changes only `tests/eval/test_scenarios_recovery.py`: a
test-only bootstrap records the proxy SDK's real fixture PID, the process-death cases
hard-kill that fixture (POSIX SIGKILL, Windows `TerminateProcess`) before driver cleanup, and a
separate test covers graceful fixture shutdown preserving a terminal state. Production code,
ledger and recovery semantics are unchanged.

## Deviations

- Track B worklogs (`P6-02a-review-fixes.md`, `P6-02a-evidence.md`,
  `P6-02a-ci-recovery.md`) are outside W2's owned files. They were not ported; this worklog
  replaces them. `f76ed1e` and `017317f` are docs only and were skipped for the same reason.

## Commands and results

```text
uv run pytest tests/eval/test_scenarios_accounting.py tests/eval/test_scenarios_recovery.py -q
87 passed in 109.71s (Windows, Python 3.12)
```
