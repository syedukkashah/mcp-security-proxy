# Testing

Tests use pytest with `--strict-markers`, so every marker must be registered in
`pyproject.toml`. Run all commands from the repository root after `uv sync --locked`
(see [setup.md](setup.md)).

## Test kinds and markers

| Kind | Location | Marker | Runs in CI |
|---|---|---|---|
| Unit | `tests/unit/` | none | yes |
| Integration | `tests/integration/` | `integration` | yes |
| Model | (planned, Phase 3) | `model` | no; opt-in only |

- **Unit tests** are fast and run in-process. In Phase 0 they cover the CLI: `--version`
  matches the package metadata, `--help` lists the planned subcommands, the stub subcommands
  fail honestly with "not implemented yet", and `python -m mcp_security_proxy` works.
- **Integration tests** exercise the package from outside, for example by running the installed
  `mcp-security-proxy` console script in a subprocess. From Phase 2 they will also run the proxy
  against fixture MCP servers over stdio.
- **Model tests** (planned, Phase 3) will run a real local guard model. They are opt-in, are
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

- **Never touch real MCP client configurations.** Tests that deal with configs (from Phase 5) use
  temporary directories with the home directory overridden, and fail if a real config path is
  opened.
- **No model downloads.** Tests use deterministic stub guards; real-model tests are opt-in.
- **No network access.** Tests must pass offline once dependencies are installed.
- **Meaningful assertions.** A test must exercise real behavior and fail if that behavior breaks.
  Tests that pass without exercising anything are not accepted.
- Tests must pass on Windows as well as Linux: use `pathlib`, avoid shell-specific commands, and
  do not hard-code path separators or absolute paths.
