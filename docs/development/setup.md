# Development setup

Windows (PowerShell) is the primary development platform; Linux and macOS equivalents follow
each step. All project commands are the same on every platform.

> Setup gives you the working CLI (see section 5 for its subcommands) plus the lint,
> type-check, test and build tooling.

## 1. Prerequisites

- Git
- Python 3.12 (development version; the package supports 3.11 and newer)
- uv

## 2. Install uv

**Windows (PowerShell)**, either:

```powershell
winget install --id=astral-sh.uv -e
```

or:

```powershell
python -m pip install --user uv
```

**Linux / macOS:**

```sh
python3 -m pip install --user uv
```

Check the install with `uv --version`. If the command is not found, see
[Troubleshooting](#troubleshooting).

## 3. Clone

The repository is `syedukkashah/mcp-security-proxy` on GitHub.

```sh
git clone https://github.com/syedukkashah/mcp-security-proxy.git
cd mcp-security-proxy
```

## 4. Install dependencies

```sh
uv sync --locked
```

This creates `.venv/` in the repository and installs the exact versions in `uv.lock`, including
the development tools. `--locked` fails instead of silently changing the lock file.

## 5. Run the checks

```sh
uv run mcp-security-proxy --version
uv run mcp-security-proxy --help
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv build
```

`--help` lists the implemented subcommands: `run`, `policy`, `tools`, `guard`, `approve`, `mode`, `hook`,
`discover`, `protect`, `restore` and `status`. The onboarding commands (`discover`, `protect`,
`restore`, `status`) are described in the [onboarding guide](../onboarding.md). See
[testing.md](testing.md) for test options.

## 6. Optional: a local Python 3.11

The package's minimum is Python 3.11, and CI tests 3.11, 3.12 and 3.13 on Ubuntu plus 3.12 on
Windows. To have a 3.11 interpreter available locally without changing your system Python:

```sh
uv python install 3.11
```

uv installs it into its own managed location.

## Troubleshooting

**`uv` is not recognized / command not found.** This usually means uv's Scripts (Windows) or
bin (Linux/macOS) folder is not on `PATH`, which is common after `pip install --user`. Either add
that folder to `PATH` and open a new terminal, or run uv through Python:

```powershell
python -m uv sync --locked
python -m uv run pytest
```

Any `uv <cmd>` in these docs can be written as `python -m uv <cmd>` (use `python3` on
Linux/macOS).

**`uv sync --locked` fails because the lock file is out of date.** Someone changed
`pyproject.toml` without updating `uv.lock`. Do not edit the lock file by hand; report it to the
owner of `pyproject.toml`.
