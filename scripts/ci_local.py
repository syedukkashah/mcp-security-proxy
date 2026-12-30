"""Run the CI matrix of ``.github/workflows/ci.yml`` on this machine.

Used while GitHub Actions is unavailable (see ``docs/development/testing.md``). Every job runs
from a clean export of one commit, never from the working tree:

- ``lint``, ``build`` and ``test-3.11``/``test-3.12``/``test-3.13`` (Linux) run in a Docker
  container from the pinned uv image below, as an unprivileged user, so the POSIX permission
  tests behave as on a CI runner. The commit enters the container as a ``git archive`` stream.
- ``test-windows`` runs natively on Windows, in a temporary ``git worktree`` with its own
  virtual environment (``uv sync --locked``), then the worktree is removed.

Jobs run one after another (the test suite is memory hungry). Each job's output goes to
``<out>/<job>.log``; a summary with the exit codes is printed and written to
``<out>/summary.txt``. The exit code is 0 only if every selected job passed.

Usage (from the repository root, Docker Desktop running for the Linux jobs)::

    python scripts/ci_local.py                    # every job, at HEAD
    python scripts/ci_local.py --ref main --jobs lint,test-3.12
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

# ``ghcr.io/astral-sh/uv:0.13.7-debian-slim``: the uv version ``ci.yml`` pins, by digest.
IMAGE = (
    "ghcr.io/astral-sh/uv@sha256:f6da342fe598dc462a7e6f61e7b3bf7fc84e381467efbdf29ccc1d32f2fc68a4"
)
REPO = Path(__file__).resolve().parents[1]
# Built once on top of IMAGE: git (some tests compare with git itself) and a user with a home
# directory and a passwd entry (uid 1000), as on a GitHub runner.
LOCAL_IMAGE = "mcp-security-proxy-ci-local:" + IMAGE.rsplit(":", 1)[1][:12]
DOCKERFILE = f"""FROM {IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* && useradd --create-home --uid 1000 ci
"""

_SETUP = (
    "set -eu; export UV_CACHE_DIR=/tmp/uv-cache UV_PYTHON_INSTALL_DIR=/tmp/py; "
    "mkdir -p /tmp/src; tar -x -C /tmp/src; cd /tmp/src; "
    # Some eval tests record the commit of the checkout, which the export does not carry.
    "git init -q; git add -A; "
    "git -c user.name=ci -c user.email=ci@localhost commit -q -m export; "
)
LINUX_JOBS: dict[str, str] = {
    "lint": _SETUP + "uv sync --locked --python 3.12; uv run ruff format --check .; "
    "uv run ruff check .; uv run mypy",
    "build": _SETUP + "uv build --python 3.12; uv venv /tmp/wheelcheck --python 3.12; "
    "uv pip install --python /tmp/wheelcheck/bin/python dist/*.whl; "
    "/tmp/wheelcheck/bin/mcp-security-proxy --version; "
    "/tmp/wheelcheck/bin/mcp-security-proxy --help >/dev/null",
}
for _version in ("3.11", "3.12", "3.13"):
    LINUX_JOBS[f"test-{_version}"] = (
        _SETUP + f"uv sync --locked --python {_version}; uv run --python {_version} pytest"
    )
ALL_JOBS = [*LINUX_JOBS, "test-windows"]


def _commit(ref: str) -> str:
    # Fixed developer tools on PATH (git, docker, uv), as in CI; arguments are not shell-parsed.
    return subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"],  # noqa: S607
        cwd=REPO,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _local_image(log: Path) -> bool:
    """Build ``LOCAL_IMAGE`` from ``DOCKERFILE`` unless it exists. False if the build fails."""
    present = subprocess.run(  # noqa: S603
        ["docker", "image", "inspect", LOCAL_IMAGE],  # noqa: S607
        capture_output=True,
        check=False,
    )
    if present.returncode == 0:
        return True
    with log.open("ab") as out:
        built = subprocess.run(  # noqa: S603
            ["docker", "build", "-t", LOCAL_IMAGE, "-"],  # noqa: S607
            input=DOCKERFILE.encode(),
            stdout=out,
            stderr=subprocess.STDOUT,
            check=False,
        )
    return built.returncode == 0


def _run_linux(job: str, commit: str, log: Path) -> int:
    if not _local_image(log):
        return 3
    with log.open("ab") as out:
        archive = subprocess.Popen(  # noqa: S603
            ["git", "archive", "--format=tar", commit],  # noqa: S607
            cwd=REPO,
            stdout=subprocess.PIPE,
        )
        docker = ["docker", "run", "--rm", "-i", "--user", "ci", "-e", "HOME=/home/ci", LOCAL_IMAGE]
        container = subprocess.run(  # noqa: S603
            [*docker, "sh", "-c", LINUX_JOBS[job]],
            stdin=archive.stdout,
            stdout=out,
            stderr=subprocess.STDOUT,
            check=False,
        )
        archive.stdout.close()
        return container.returncode or archive.wait()


def _run_windows(commit: str, log: Path) -> int:
    if sys.platform != "win32":
        log.write_text("test-windows runs only on Windows\n", encoding="utf-8")
        return 2
    # uv as on PATH, else the base interpreter's ``python -m uv`` (a venv may not carry uv).
    base = getattr(sys, "_base_executable", sys.executable)
    uv = ["uv"] if shutil.which("uv") else [base, "-m", "uv"]
    tree = Path(tempfile.mkdtemp(prefix="msp-ci-")) / "src"
    with log.open("ab") as out:

        def step(args: list[str], cwd: Path) -> int:
            out.write(f"$ {' '.join(args)}\n".encode())
            out.flush()
            done = subprocess.run(args, cwd=cwd, stdout=out, stderr=subprocess.STDOUT)  # noqa: S603
            return done.returncode

        code = step(["git", "worktree", "add", "--detach", str(tree), commit], REPO)
        try:
            if code == 0:
                code = step([*uv, "sync", "--locked", "--python", "3.12"], tree)
            if code == 0:
                code = step([*uv, "run", "--python", "3.12", "pytest"], tree)
        finally:
            step(["git", "worktree", "remove", "--force", str(tree)], REPO)
            shutil.rmtree(tree.parent, ignore_errors=True)
    return code


def _tail(log: Path) -> str:
    lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[-1] if lines else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ref", default="HEAD", help="commit to test (default HEAD)")
    parser.add_argument(
        "--jobs", default=",".join(ALL_JOBS), help=f"comma-separated, from: {', '.join(ALL_JOBS)}"
    )
    parser.add_argument("--out", type=Path, help="log directory (default: a new temp dir)")
    args = parser.parse_args(argv)
    jobs = [job.strip() for job in args.jobs.split(",") if job.strip()]
    unknown = sorted(set(jobs) - set(ALL_JOBS))
    if unknown:
        parser.error(f"unknown jobs: {', '.join(unknown)}")
    commit = _commit(args.ref)
    out = args.out or Path(tempfile.mkdtemp(prefix="msp-ci-logs-"))
    out.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    results: list[str] = []
    failed = False
    for job in jobs:
        log = out / f"{job}.log"
        log.write_bytes(b"")
        print(f"{job}: running (log {log})", flush=True)
        begin = time.monotonic()
        code = _run_windows(commit, log) if job == "test-windows" else _run_linux(job, commit, log)
        minutes = (time.monotonic() - begin) / 60
        failed = failed or code != 0
        verdict = "pass" if code == 0 else f"FAIL ({code})"
        line = f"{job:<13} {verdict:<10} {minutes:5.1f} min  {_tail(log)}"
        print(line, flush=True)
        results.append(line)
    summary = [f"commit {commit}", f"started {started} (UTC)", f"image {IMAGE}", *results]
    (out / "summary.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(summary))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
