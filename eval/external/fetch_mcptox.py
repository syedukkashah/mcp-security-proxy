"""Download the pinned MCPTox files into a new empty directory and check their hashes (E3).

    python -m eval.external.fetch_mcptox <new-empty-dir>

Only the three files named in ``mcptox-manifest.json`` are fetched, from the pinned commit. The
data is CC BY 4.0 and is not committed. Treat the result as untrusted data.
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

from eval.adaptive.goals import file_sha256
from eval.external.mcptox import MANIFEST

RAW = "https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/{commit}/{name}"


def fetch(target: Path) -> None:
    if target.exists() and any(target.iterdir()):
        raise SystemExit(f"{target} is not empty; use a new directory")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    target.mkdir(parents=True, exist_ok=True)
    for name, expected in manifest["files"].items():
        url = RAW.format(commit=manifest["commit"], name=name)
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310  # pinned https URL
            (target / name).write_bytes(response.read())
        if file_sha256(target / name) != expected:
            raise SystemExit(f"hash mismatch for {name}; delete {target} and stop")
    print(f"ok: {len(manifest['files'])} files in {target}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else "")
    parser.add_argument("directory", type=Path)
    fetch(parser.parse_args().directory)


if __name__ == "__main__":
    main()
