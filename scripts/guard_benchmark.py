"""Run with python -m scripts.guard_benchmark; same production path as the pilot."""

from scripts.phase3_pilot.cli import main

if __name__ == "__main__":
    raise SystemExit(main("benchmark"))
