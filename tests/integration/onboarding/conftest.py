"""Make the onboarding test helpers importable from the end-to-end tests in this directory.

The fixture builders and fakes live with the unit tests (``tests/unit/clients``) and the proxy
session helpers with the transport tests (``tests/integration/transport``). pytest's default
import mode only puts a test's own directory on ``sys.path``, so both are added here.
"""

from __future__ import annotations

import sys
from pathlib import Path

_TESTS = Path(__file__).resolve().parents[2]
for _directory in (_TESTS / "unit" / "clients", _TESTS / "integration" / "transport"):
    if str(_directory) not in sys.path:
        sys.path.insert(0, str(_directory))
