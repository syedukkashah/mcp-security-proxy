"""Byte snapshots for tests that verify fixture files stay untouched."""

from __future__ import annotations

import os
from pathlib import Path


def snapshot(root: Path) -> dict[Path, bytes]:
    """Every file under ``root`` with its bytes."""
    return {
        Path(directory) / name: (Path(directory) / name).read_bytes()
        for directory, _dirs, files in os.walk(root)
        for name in files
    }


def snapshot_regular_files(root: Path) -> dict[Path, bytes]:
    """Snapshot the files selected by ``Path.is_file()`` in the reader fixtures."""
    return {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
