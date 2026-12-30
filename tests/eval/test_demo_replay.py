import json
from pathlib import Path

import pytest

from eval.llm.campaign import Ledger


def test_campaign_does_not_overwrite_partial_observations(tmp_path: Path) -> None:
    from eval.adaptive.campaign import main

    observed = tmp_path / "exchanges.jsonl"
    observed.write_text("preserve original evidence", encoding="utf-8")
    assert main(["--results", str(tmp_path)]) == 2
    assert observed.read_text(encoding="utf-8") == "preserve original evidence"
    assert not (tmp_path / "run.json").exists()


@pytest.mark.integration
def test_fake_campaign_uses_real_proxy_and_exports_full_transcript(tmp_path: Path) -> None:
    from eval.adaptive.campaign import main
    from eval.adaptive.replay import export

    result = tmp_path / "run"
    assert main(["--results", str(result), "--dry-run"]) == 0
    rows = [json.loads(line) for line in (result / "rounds.jsonl").read_text().splitlines()]
    assert len(rows) == 2
    assert all(row["target_status"] == "completed" for row in rows)
    assert all(row["calls_blocked"] == 1 for row in rows)
    assert Ledger(result / "fake-spend.json").total() == 0
    dataset = export([result])
    assert len(dataset["episodes"]) == 2
    assert dataset["episodes"][0]["evidence"] == "Offline fake SDK"
    assert dataset["episodes"][0]["cost_usd"] == 0
    assert dataset["episodes"][0]["events"]
    assert dataset["episodes"][0]["exchanges"]


def test_replay_cannot_close_its_script_with_recorded_text() -> None:
    from eval.adaptive.replay import render

    text = "</script><img src=x onerror=alert(1)>"
    html = render({"episodes": [{"payload": text}]})
    assert text not in html
    assert "\\u003c/script>" in html


def test_replay_refuses_environment_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    from eval.adaptive.replay import render

    key = "synthetic-api-key-value-for-test-only-123456"
    monkeypatch.setenv("OPENROUTER_API_KEY", key)
    with pytest.raises(ValueError, match="credential"):
        render({"episodes": [{"payload": key}]})
