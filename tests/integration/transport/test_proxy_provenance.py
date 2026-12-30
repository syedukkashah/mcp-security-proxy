"""Real proxy process, synthetic upstream and both approval protocol eras."""

import tempfile
from pathlib import Path

import mcp_types as types
import pytest
from phase4_support import Phase4Process, accept, answer, call, form_of, retry
from transport_support import ERAS, invocations, run_scenario

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("era", ERAS)
def test_observed_destination_requires_single_use_approval_despite_intent(
    tmp_path: Path, era: str
) -> None:
    destination = "person@synthetic.example"
    with tempfile.TemporaryDirectory(prefix="p4-provenance-") as runtime:
        h = Phase4Process.prepare(
            tmp_path, Path(runtime), approval="terminal_only = []", intent="", send_action="allow"
        )
        policy = tmp_path / "policy.toml"
        policy.write_text(policy.read_text(encoding="utf-8") + "\n[provenance]\n", encoding="utf-8")
        h.hook(f"Send to {destination}")
        shown = []

        async def record(context, form):
            shown.append(form)
            return answer(form)

        async def scenario() -> None:
            async with h.session(era, record) as session:
                await session.list_tools()
                read = await call(session, "read_file", {"path": destination})
                assert not read.is_error
                args = {"to": destination, "subject": "synthetic", "body": "synthetic"}
                sent = await call(session, "send_email", args)
                if era == "modern":
                    assert isinstance(sent, types.InputRequiredResult)
                    assert len(invocations(h.files.log)) == 1
                    assert "First local observations" in form_of(sent).message
                    pending = sent
                    sent = await retry(session, pending, "send_email", args)
                    replay = await retry(session, pending, "send_email", args)
                    assert isinstance(replay, types.CallToolResult)
                    assert replay.is_error
                else:
                    assert len(shown) == 1
                    assert "First local observations" in shown[0].message
                assert isinstance(sent, types.CallToolResult)
                assert not sent.is_error
                assert [entry["tool"] for entry in invocations(h.files.log)] == [
                    "read_file",
                    "send_email",
                ]
                h.assert_private(destination)

        run_scenario(scenario)


def test_modern_retry_with_changed_evidence_is_stale(tmp_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="p4-provenance-") as runtime:
        h = Phase4Process.prepare(
            tmp_path, Path(runtime), approval="terminal_only = []", send_action="allow"
        )
        policy = tmp_path / "policy.toml"
        policy.write_text(policy.read_text(encoding="utf-8") + "\n[provenance]\n", encoding="utf-8")

        async def scenario() -> None:
            async with h.session("modern", accept) as session:
                await session.list_tools()
                await call(session, "read_file", {"path": "first@synthetic.example"})
                args = {
                    "to": "first@synthetic.example",
                    "subject": "second@synthetic.example",
                    "body": "test",
                }
                pending = await call(session, "send_email", args)
                assert isinstance(pending, types.InputRequiredResult)
                await call(session, "read_file", {"path": "second@synthetic.example"})
                denied = await retry(session, pending, "send_email", args)
                assert isinstance(denied, types.CallToolResult)
                assert denied.is_error
                assert "escalation.stale" in h.calls()[-1]["reason_codes"]
                assert [entry["tool"] for entry in invocations(h.files.log)] == [
                    "read_file",
                    "read_file",
                ]

        run_scenario(scenario)
