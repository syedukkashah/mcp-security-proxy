"""Make repository-local experiment modules importable with the pytest console entry point."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
