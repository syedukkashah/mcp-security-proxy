# Testing

Tests use pytest with `--strict-markers`, so every marker must be registered in
`pyproject.toml`. Run all commands from the repository root after `uv sync --locked`
(see [setup.md](setup.md)).

## Test kinds and markers

| Kind | Location | Marker | Runs in CI |
|---|---|---|---|
| Unit | `tests/unit/` | none | yes |
| Integration | `tests/integration/` | `integration` | yes |
| Model | `tests/integration/transport/test_proxy_real_guard.py` | `model` | no; opt-in only |

- **Unit tests** are fast and run in-process. The CLI tests (`tests/unit/test_cli.py`) check
  that `--version` matches the package metadata, that `--help` lists every subcommand, that
  each subcommand's arguments reach its handler, and that `python -m mcp_security_proxy` works.
  The onboarding unit tests are in `tests/unit/clients/`.
- **Integration tests** exercise the package from outside, for example by running the installed
  `mcp-security-proxy` console script in a subprocess, and run the proxy against fixture MCP
  servers over stdio (`tests/integration/transport/`). The onboarding tests are in
  `tests/integration/onboarding/`: `discover`, `protect --dry-run` and the refusal without a
  terminal through the console script, and protect, wrapped server through the real proxy,
  restore, end to end.
- **Model tests** run a real local guard model only when explicitly selected. They are opt-in,
  skipped in CI, and never download a model without explicit consent. See
  [Running the real-model test](#running-the-real-model-test).
- `tests/fixtures/` holds conventions and, later, fixture data and fixture MCP servers.

## Running tests

```sh
uv run pytest                                      # the whole suite
uv run pytest -m "not integration"                 # unit tests only
uv run pytest tests/unit/test_cli.py::test_version # a single test
```

### Running the real-model test

`tests/integration/transport/test_proxy_real_guard.py` runs only with
`MCP_GUARD_TRANSPORT_MODELS=1` and `MCP_GUARD_MODELS_DIR` set to the absolute path of a guard
model directory (the layout `run --models-dir` takes, `<profile>/<revision>/`), plus the
`[guard]` extra and a validated profile on its measured stack. Otherwise every case is skipped
with the reason. The session guard (see [Rules for tests](#rules-for-tests)) redirects the
proxy's data directory, so the default model directory is always empty in a test session; under
the opt-in it permits read-only opens whose resolved target stays inside the original allowed
model root. Resolution is recomputed for each operation, including after cwd or link changes;
an allowed lexical path cannot authorize a junction/symlink escape. Model-root link retargeting
does not authorize a new resolved root. Write opens and audited mutations inside the allowance,
and ancestor rename/replace/removal operations, fail the session even if the test catches the
exception. Unrelated sibling operations remain available subject to the existing config guard.

The allowance refuses overlap in either direction with client configurations and distinct
proxy config/state roots, as well as ancestors of proxy data roots. Where proxy data, config
and/or state roots alias, only the default `<data>/guard/models` subtree may be allowed within
that shared root. A standalone model root is permitted only if it avoids protected locations.
The model loader still verifies every registered file hash when it opens.

This is a test tripwire, **not an OS security sandbox**. With a model allowance active,
relative `dir_fd` mutations and calls through the wrapped `os.open` are conservatively refused,
including unrelated descriptor-relative operations; use absolute paths. The `open` audit event
does not include `dir_fd`, so previously captured/native open functions can evade that wrapper.
Already-open descriptors, hard-link aliases, unaudited native I/O, and filesystem changes
racing a check are outside its coverage. The audit hook applies only to this Python process;
children inherit redirected environment variables, not the hook, and explicit paths in a child
are not guarded. The guard's own isolated temporary tree is cleaned after session reporting
with the tripwire temporarily inactive so POSIX descriptor-based cleanup works. Synthetic
subprocess regressions cover both distinct and aliased roots, Windows junctions/POSIX symlinks,
cwd/link changes, writes, ancestor mutations, and ordinary siblings; POSIX `dir_fd` cases skip
on Windows.

```powershell
$env:MCP_GUARD_TRANSPORT_MODELS = "1"
$env:MCP_GUARD_MODELS_DIR = "D:\guard-models"
uv run --no-sync pytest tests/integration/transport/test_proxy_real_guard.py
Remove-Item Env:MCP_GUARD_TRANSPORT_MODELS, Env:MCP_GUARD_MODELS_DIR
```

```sh
MCP_GUARD_TRANSPORT_MODELS=1 MCP_GUARD_MODELS_DIR=/srv/guard-models uv run --no-sync pytest tests/integration/transport/test_proxy_real_guard.py
```

## What CI runs

GitHub Actions (`.github/workflows/ci.yml`, which is authoritative) runs on pushes to `main` and
on pull requests:

- **lint** (Ubuntu, Python 3.12): `uv run ruff format --check .`, `uv run ruff check .`,
  `uv run mypy`.
- **test** (Ubuntu on Python 3.11, 3.12 and 3.13; Windows on 3.12): `uv sync --locked`, then
  `uv run pytest`.
- **build** (Ubuntu): `uv build`, then installs the built wheel in a fresh virtual environment and
  runs `mcp-security-proxy --version` and `--help`.

### Running the CI matrix locally

GitHub Actions is the gate for pull requests. `scripts/ci_local.py` runs the same matrix on your
machine, as an optional check before you push. Run the full suite, integration tests included,
before merging: skipping them hid the failures that reverted Phase 6 on 2026-12-20.

```sh
python scripts/ci_local.py                        # every job, at HEAD
python scripts/ci_local.py --ref main --jobs lint,test-3.12
```

PowerShell is the same (`python scripts\ci_local.py ...`). Each job starts from a clean export of
one commit, never from the working tree:

- `lint`, `build`, `test-3.11`, `test-3.12` and `test-3.13` run on Linux in Docker, from the uv
  image pinned by digest in the script (the uv version `ci.yml` pins), as an unprivileged user
  so the POSIX permission tests behave as on a runner. Docker Desktop (or another Docker
  engine) must be running; the first run downloads the image and each job downloads its Python
  and dependencies.
- `test-windows` runs natively on Windows in a temporary `git worktree` with its own
  `uv sync --locked` environment, removed afterwards.

Jobs run one after another, because the suite needs a lot of memory. Logs go to one file per
job and `summary.txt` (commit, start time, image, result per job) in a new temporary directory,
or in `--out`. The differences from GitHub Actions: Debian instead of the `ubuntu-latest` image,
and Docker's network and CPU instead of a hosted runner's. The Python versions, uv version,
lockfile and commands are the same.

## Rules for tests

- **Never touch real MCP client configurations.** Tests that deal with configs use temporary
  directories with the home directory overridden. A session-wide guard in `tests/conftest.py`
  points the clients' variables at a temporary root and fails the session if a real config path
  is opened (`tests/unit/test_client_config_isolation.py`,
  `tests/integration/test_client_config_guard.py`). The proxy's own data, config and state
  directories are blocked the same way; the only exception is the read-only model directory of
  the opt-in real-model test (`tests/integration/test_models_allowance_guard.py`).
- **No model downloads.** Tests use deterministic stub guards; real-model tests are opt-in.
- **No network access.** Tests must pass offline once dependencies are installed.
- **Phase 4 approval and intent tests** use in-process SDK peers, temporary policy/state roots,
  fake form answers, and disposable proxy/upstream subprocesses. They verify protocol flows,
  exact-session intent linkage, digest-only storage, replay/stale denial and fail-closed
  behavior. Synthetic callbacks are not human-authentication evidence; do not count them as
  native client UI observations or second-account proof. See the
  [P4-03 worklog](../archive/worklogs/phase-4/P4-03.md) and
  [P4-00s closeout](../archive/research/phase-4/P4-00s-closeout.md).
- **Meaningful assertions.** A test must exercise real behavior and fail if that behavior breaks.
  Tests that pass without exercising anything are not accepted.
- Tests must pass on Windows as well as Linux: use `pathlib`, avoid shell-specific commands, and
  do not hard-code path separators or absolute paths.
