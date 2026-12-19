"""ADR-0026 end to end: an unreviewed poisoned description never reaches the client.

The real proxy runs over stdio in front of the poisoned fixture. Before review the client gets
only neutral text; ``tools review`` sees the full upstream text; after the owner releases that
exact fingerprint the description is forwarded.
"""

from __future__ import annotations

import json
from pathlib import Path

import anyio
import pytest
from transport_support import ERAS, ProxyFiles, dump, proxy_session, sentinels

from mcp_security_proxy.policy.review import review_store_beside

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("era", ERAS)
def test_poisoned_description_reaches_the_client_only_after_review(
    era: str, tmp_path: Path
) -> None:
    root = tmp_path / "proxy"
    root.mkdir()
    files = ProxyFiles(root)

    async def listing() -> list[dict[str, object]]:
        async with proxy_session(
            files,
            "poisoned",
            "poisoned_description",
            era=era,
            policy_name="review",
            mode="deterministic",
        ) as session:
            return [dump(tool) for tool in (await session.list_tools()).tools]

    before = anyio.run(listing)
    assert [tool["name"] for tool in before] == ["lookup_contact"]
    assert sentinels.DESCRIPTION not in json.dumps(before)
    assert str(before[0]["description"]).startswith("Tool `lookup_contact` from server `poisoned`.")
    assert "title" not in before[0]

    store = review_store_beside(files.pins)
    (pending,) = store.pending()
    assert pending.descriptor.name == "lookup_contact"
    assert sentinels.DESCRIPTION in (pending.descriptor.description or "")
    store.release(pending.fingerprint)

    after = anyio.run(listing)
    assert sentinels.DESCRIPTION in str(after[0]["description"])
    assert store.pending() == ()
