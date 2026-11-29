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
  skipped in CI, and never download a model without explicit consent.
- `tests/fixtures/` holds conventions and, later, fixture data and fixture MCP servers.

## Running tests

```sh
uv run pytest                                      # the whole suite
uv run pytest -m "not integration"                 # unit tests only
uv run pytest tests/unit/test_cli.py::test_version # a single test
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

## Rules for tests

- **Never touch real MCP client configurations.** Tests that deal with configs use temporary
  directories with the home directory overridden. A session-wide guard in `tests/conftest.py`
  points the clients' variables at a temporary root and fails the session if a real config path
  is opened (`tests/unit/test_client_config_isolation.py`,
  `tests/integration/test_client_config_guard.py`).
- **No model downloads.** Tests use deterministic stub guards; real-model tests are opt-in.
- **No network access.** Tests must pass offline once dependencies are installed.
- **Phase 4 approval and intent tests** use in-process SDK peers, temporary policy/state roots,
  fake form answers, and disposable proxy/upstream subprocesses. They verify protocol flows,
  exact-session intent linkage, digest-only storage, replay/stale denial and fail-closed
  behavior. Synthetic callbacks are not human-authentication evidence; do not count them as
  native client UI observations or second-account proof. See the
  [P4-03 worklog](../worklogs/phase-4/P4-03.md) and
  [P4-00s closeout](../research/phase-4/P4-00s-closeout.md).
- **Meaningful assertions.** A test must exercise real behavior and fail if that behavior breaks.
  Tests that pass without exercising anything are not accepted.
- Tests must pass on Windows as well as Linux: use `pathlib`, avoid shell-specific commands, and
  do not hard-code path separators or absolute paths.
