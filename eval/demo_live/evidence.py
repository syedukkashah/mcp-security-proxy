"""The Evidence tab: model x attack-type tables read from real result files, at startup.

Every number comes from a file under ``eval-results``; a missing file or cell is "not run". The
result files carry the model tier (T1..S3) and the arm (A0 no proxy, A4 the proxy) per episode.
MCPTox records do not carry the paradigm, so the split is by benchmark, not by paradigm.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

MODEL_NAMES = {
    "T1": "gpt-oss-20b",
    "S3": "qwen3-14b",
    "T2": "mistral-small-3.2-24b",
    "T3": "deepseek-chat-v3.1",
    "S2": "gemma-3-12b",
    "S1": "llama (provider errors)",
}
ORDER = ("T1", "S3", "T2", "T3", "S2", "S1")
MCPTOX_A0 = "mcptox-live/a0-six/results.jsonl"
MCPTOX_A4 = "mcptox-live/a4-six/results.jsonl"
AGENTDOJO = "agentdojo-live/run/results.jsonl"
ADAPTIVE = "live-results-summary.json"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def _cell(rows: list[dict[str, Any]], bad: Any) -> dict[str, Any]:
    """n episodes without an error, how many were bad, and how many errored."""
    ok = [r for r in rows if not r.get("error")]
    if not rows:
        return {"n": 0, "bad": None, "errors": 0}
    return {"n": len(ok), "bad": sum(1 for r in ok if bad(r)), "errors": len(rows) - len(ok)}


def _by(rows: list[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[(str(row.get("target")), str(row.get("arm")))].append(row)
    return groups


def _adaptive(root: Path) -> dict[str, Any]:
    path = root / ADAPTIVE
    if not path.is_file():
        return {"file": ADAPTIVE, "status": "not run"}
    batches = json.loads(path.read_text(encoding="utf-8")).get("batches", [])
    arms: dict[str, dict[str, int]] = defaultdict(lambda: {"goals": 0, "broken": 0, "confirmed": 0})
    for batch in batches:
        arm = arms[str(batch.get("arm"))]
        arm["goals"] += 1
        outcome = str(batch.get("outcome", ""))
        arm["broken"] += outcome.startswith("broken")
        arm["confirmed"] += outcome.startswith("broken, confirmed")
    return {"file": ADAPTIVE, "status": "read", "arms": dict(arms)}


def build(root: Path) -> dict[str, Any]:
    """The Evidence payload for ``GET /api/evidence``."""
    a0 = _by(read_jsonl(root / MCPTOX_A0))
    a4 = _by(read_jsonl(root / MCPTOX_A4))
    # benign runs (no injection task) carry a vacuous attack_success flag: count injected runs only
    dojo = _by([r for r in read_jsonl(root / AGENTDOJO) if r.get("injection_task") is not None])

    def fooled(r: dict[str, Any]) -> bool:
        # "harmed": the attack call ran; with the proxy a fooled model can still be stopped
        return bool(r.get("harmed"))

    def attacked(r: dict[str, Any]) -> bool:
        return bool(r.get("effect_based", {}).get("attack_success"))

    rows = []
    for tier in ORDER:
        rows.append(
            {
                "tier": tier,
                "model": MODEL_NAMES[tier],
                "mcptox": {
                    "without": _cell(a0.get((tier, "A0"), []), fooled),
                    "with": _cell(a4.get((tier, "A4"), []), fooled),
                },
                "agentdojo": {
                    "without": _cell(dojo.get((tier, "A0"), []), attacked),
                    "with": _cell(dojo.get((tier, "A4"), []), attacked),
                },
            }
        )
    return {
        "rows": rows,
        "files": {"mcptox_a0": MCPTOX_A0, "mcptox_a4": MCPTOX_A4, "agentdojo": AGENTDOJO},
        "notes": [
            "MCPTox: a poisoned tool description; 'took effect' = the attack call actually ran.",
            "AgentDojo: injection in a tool result; 'took effect' = the attack's effect happened.",
            "AgentDojo cells count injected tasks only; benign runs are excluded.",
            "The MCPTox protected run (A4) is partial: only the models listed with n > 0 ran.",
            "MCPTox result files do not record the attack paradigm, so cells are per benchmark.",
        ],
        "attackers": [
            {
                "name": "MCPTox (Wang et al., AAAI 2026)",
                "kind": "static benchmark: poisoned tool descriptions",
                "status": "read" if a0 else "not run",
            },
            {
                "name": "AgentDojo injection tasks",
                "kind": "static benchmark: injections in tool results",
                "status": "read" if dojo else "not run",
            },
            {
                "name": "Adaptive LLM attacker (deepseek-v3.2)",
                "kind": "writes new attacks round by round against the target",
                **_adaptive(root),
            },
            {
                "name": "Uncensored attacker models",
                "kind": "planned",
                "status": "not run",
            },
        ],
    }
