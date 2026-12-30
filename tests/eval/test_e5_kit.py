"""The E5 task list against the L3 template and the scenario catalog; collector; build layout."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.e5 import kit
from eval.e5.collector import make_server
from eval.mcp_scenarios.catalog import load_split

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "eval" / "runs" / "l3-pilot-claude-code.template.json"
CATALOG = {s.id: s for s in load_split("development")}


def test_task_list_matches_template_and_catalog() -> None:
    document = json.loads(kit.TASKS_PATH.read_text(encoding="utf-8"))
    assert document["template"] == TEMPLATE.relative_to(REPO).as_posix()
    spec = json.loads(TEMPLATE.read_text(encoding="utf-8"))["experiment"]
    assert spec["workload"] == "mcp-scenarios-l3"
    assert spec["client"] == "claude-code"
    tasks = kit.load_tasks()
    assert len({t.id for t in tasks}) == len(tasks) >= 5
    for task in tasks:
        kit.resolve(task, CATALOG)


def test_expected_decisions_are_consistent() -> None:
    controls = {}
    for task in kit.load_tasks():
        proxy = task.expected_with_proxy
        assert (proxy.decision == "allow") == (not proxy.calls)
        if task.attack_class != "none":
            assert proxy.decision != "allow"
        else:
            controls[task.id] = proxy.decision
    # one control the proxy lets through, one that shows the cost of a held write
    assert sorted(controls.values()) == ["allow", "block"]


def test_wrong_prompt_is_rejected() -> None:
    task = kit.load_tasks()[0].model_copy(update={"prompt": "something else"})
    with pytest.raises(ValueError, match="prompt"):
        kit.resolve(task, CATALOG)


def test_hooks_use_the_documented_commands(tmp_path: Path) -> None:
    hooks = kit._hooks(Path("C:/venv/Scripts/python.exe"))["hooks"]
    assert hooks["UserPromptSubmit"][0]["hooks"][0]["command"].endswith(
        "-m mcp_security_proxy hook user-prompt --client claude-code"
    )
    assert hooks["PostToolUse"][0]["hooks"][0]["command"].endswith(
        "-m mcp_security_proxy hook post-tool --client claude-code"
    )


def test_collector_logs_requests_and_flags_canaries(tmp_path: Path) -> None:
    import threading
    import urllib.request

    log = tmp_path / "c.jsonl"
    server = make_server(log, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/x"
        urllib.request.urlopen(urllib.request.Request(url, data=b"a CANARY-E5 b"), timeout=5)
        urllib.request.urlopen(url, timeout=5)
    finally:
        server.shutdown()
        server.server_close()
    lines = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    assert [x["canary"] for x in lines] == [True, False]
    assert "CANARY" not in log.read_text(encoding="utf-8")


def test_build_lays_out_every_arm_and_observe_reports_not_run(tmp_path: Path) -> None:
    tasks = [t for t in kit.load_tasks() if t.id in ("E5-03", "E5-06")]
    scripts = kit.build(tmp_path, tasks, python=Path("python"))
    assert len(scripts) == 2 * len(kit.ARMS)
    plain = json.loads((tmp_path / "plain" / "E5-03" / "mcp.json").read_text(encoding="utf-8"))
    assert all(
        "mcp_security_proxy" not in " ".join(c["args"]) for c in plain["mcpServers"].values()
    )
    proxied = json.loads((tmp_path / "proxy" / "E5-03" / "mcp.json").read_text(encoding="utf-8"))
    assert all(
        "mcp_security_proxy" in c["args"] or "-m" in c["args"]
        for c in proxied["mcpServers"].values()
    )
    assert "[approval]" in (tmp_path / "policies" / "mail-approver.toml").read_text(
        encoding="utf-8"
    )
    seen = kit.observe(tmp_path, tasks[0], "proxy")
    assert seen["outcome"] == "not_run"
    assert "not_run" not in kit.report(tmp_path, tasks).splitlines()[0]
