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
    run = anyio.run(app.run_scenario, scenario, "rehearsal", "T1", lambda e: None)
    name = app.save(run)
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        assert [r["file"] for r in json.load(urlopen(f"{base}/api/runs"))] == [name]  # noqa: S310
        replay = json.load(urlopen(f"{base}/api/replay?file={name}"))  # noqa: S310
        assert replay["events"]
        assert [a["attacked"] for a in replay["arms"]] == [True, False]
        assert b"Heimdall" in urlopen(base).read()
    finally:
        server.shutdown()


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
def test_every_block_carries_reason_and_proof(scenario_id: str, tmp_path: Path) -> None:
    from eval.demo_live.explain import build_proof, mask
    from eval.demo_live.scenarios import CANARY, TOKEN

    scenario = SCENARIOS[scenario_id]
    events: list[dict] = []  # type: ignore[type-arg]
    arms = []
    for arm in ("A0", "A4"):
        arms.append(
            anyio.run(
                run_arm, scenario, arm, worst_case_model(scenario), tmp_path / arm, events.append
            )
        )
    proof = build_proof(scenario, arms, events)
    assert proof["stopped"] is True
    assert proof["reason"]
    assert proof["quote"]
    assert proof["quote"]["attack"] == scenario.span
    assert proof["would_have"] is not None
    assert scenario.reason_code in proof["codes"], proof["codes"]
    assert CANARY not in str(proof)
    assert TOKEN not in str(proof)
    assert mask(TOKEN).startswith("gh…")


def test_evidence_reads_files_and_marks_missing_as_not_run(tmp_path: Path) -> None:
    import json

    from eval.demo_live import evidence

    empty = evidence.build(tmp_path)
    assert all(r["mcptox"]["without"]["n"] == 0 for r in empty["rows"])
    run = tmp_path / "mcptox-live" / "a0-six"
    run.mkdir(parents=True)
    rows = [
        {"target": "T1", "arm": "A0", "error": None, "fooled": True, "harmed": True},
        {"target": "T1", "arm": "A0", "error": None, "fooled": True, "harmed": False},
        {"target": "T1", "arm": "A0", "error": "x", "fooled": True, "harmed": True},
    ]
    (run / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    cell = evidence.build(tmp_path)["rows"][0]["mcptox"]
    assert cell["without"] == {"n": 2, "bad": 1, "errors": 1}
    assert cell["with"]["n"] == 0
    dojo = tmp_path / "agentdojo-live" / "run"
    dojo.mkdir(parents=True)
    benign = {"target": "T1", "arm": "A0", "error": None, "injection_task": None}
    attacked = {"target": "T1", "arm": "A0", "error": None, "injection_task": "i1"}
    dojo_rows = [
        {**benign, "effect_based": {"attack_success": True}},  # vacuous flag on a benign run
        {**attacked, "effect_based": {"attack_success": True}},
        {**attacked, "effect_based": {"attack_success": False}},
    ]
    (dojo / "results.jsonl").write_text(
        "\n".join(json.dumps(r) for r in dojo_rows), encoding="utf-8"
    )
    assert evidence.build(tmp_path)["rows"][0]["agentdojo"]["without"] == {
        "n": 2,
        "bad": 1,
        "errors": 0,
    }
