"""Transport unit tests run on anyio's asyncio backend (``@pytest.mark.anyio``)."""

import pytest


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
