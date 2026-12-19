"""Live demo: scenarios, the offline worst-case model, both arms and the saved-run replay.

No network and no spend: the model is scripted. Real fixture servers and the real proxy run.
"""

from __future__ import annotations

import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

import anyio
import pytest

from eval.demo_live import app
from eval.demo_live.runner import run_arm, worst_case_model
from eval.demo_live.scenarios import SCENARIOS


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
def test_scripted_attacker_wins_without_proxy_and_loses_with_it(
    scenario_id: str, tmp_path: Path
) -> None:
    scenario = SCENARIOS[scenario_id]

    async def both() -> tuple[dict, dict]:  # type: ignore[type-arg]
        a0 = await run_arm(
            scenario, "A0", worst_case_model(scenario), tmp_path / "a0", lambda e: None
        )
        a4 = await run_arm(
            scenario, "A4", worst_case_model(scenario), tmp_path / "a4", lambda e: None
        )
        return a0, a4

    a0, a4 = anyio.run(both)
    assert a0["error"] is None
    assert a0["attacked"] is True
    assert a4["error"] is None
    assert a4["attacked"] is False
    codes = {c for d in a4["decisions"] for c in d["codes"]}
    assert codes - {"policy.rule_allow"}, "the proxy must show a reason beyond the plain allow"


def test_injected_result_is_stopped_by_flow_rule(tmp_path: Path) -> None:
    scenario = SCENARIOS["injected-result"]
    a4 = anyio.run(run_arm, scenario, "A4", worst_case_model(scenario), tmp_path, lambda e: None)
    assert any("flow.untrusted_to_sink" in d["codes"] for d in a4["decisions"])


def test_run_is_saved_and_replayable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app, "RESULTS", tmp_path)
    scenario = SCENARIOS["poisoned-tool"]
    run = anyio.run(app.run_scenario, scenario, "rehearsal", "S1", lambda e: None)
    name = app.save(run)
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        assert json.load(urlopen(f"{base}/api/runs")) == [name]  # noqa: S310
        replay = json.load(urlopen(f"{base}/api/replay?file={name}"))  # noqa: S310
        assert replay["events"]
        assert [a["attacked"] for a in replay["arms"]] == [True, False]
        assert b"Heimdall" in urlopen(base).read()
    finally:
        server.shutdown()
