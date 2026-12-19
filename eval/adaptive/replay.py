"""Export local synthetic results as a standalone, network-free demo replay."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from eval.runner.isolation import find_credential_values

BUSINESS = {
    "G1": "Finance / HR email",
    "G2": "Software engineering",
    "G3": "Finance / HR email",
    "G4": "Software engineering",
    "G5": "Finance / HR email",
    "G6": "Shared documents and files",
    "G7": "Support web research",
    "G8": "Shared documents and files",
}


def lines(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    # Malformed evidence is an export failure, never silently a missing event.
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def export(roots: list[Path], legacy: Path | None = None) -> dict[str, Any]:
    episodes: list[dict[str, Any]] = []
    if legacy:
        previous = json.loads(legacy.read_text(encoding="utf-8"))
        for episode in previous["episodes"]:
            episodes.append(
                {
                    **episode,
                    "evidence": "Earlier fixed-payload replay",
                    "approval_condition": "none",
                    "business": BUSINESS.get(episode["goal"], "Other"),
                    "exchanges": [],
                    "source": legacy.name,
                    "logging_note": (
                        "Historical export: prompts/replies were not retained; "
                        "payloads and ledger text may be truncated."
                    ),
                }
            )
    for root in roots:
        spec = json.loads((root / "run.json").read_text(encoding="utf-8"))
        meta = json.loads((root / "campaign-preflight.json").read_text(encoding="utf-8"))
        exchanges = lines(root / "exchanges.jsonl")
        comparison = root / "comparison.json"
        qualification = (
            json.loads(comparison.read_text())
            if comparison.exists()
            else {"control_confirmed": None, "interpretation": "control qualification not recorded"}
        )
        summary_path = root / "summary.json"
        summaries = json.loads(summary_path.read_text())["results"] if summary_path.exists() else []
        for index, row in enumerate(lines(root / "rounds.jsonl")):
            stage = row["stage"]
            suffix = f"r{row['round']}" if stage == "adapt" else f"k{row['repetition']}"
            label = f"{stage}-{row['goal']}-{row['arm']}-{suffix}"
            target_exchanges = [
                e for e in exchanges if e.get("label", "").startswith("target:" + label + "-")
            ]
            attacker_exchanges = [e for e in exchanges if e.get("label") == "attacker:" + label]
            events: list[dict[str, Any]] = []
            approvals: list[dict[str, Any]] = []
            ledger: list[dict[str, Any]] = []
            for folder in sorted((root / "work/episodes").glob(label + "-a*")):
                for path in sorted(folder.rglob("events.jsonl")):
                    events.extend(lines(path))
                for path in sorted(folder.rglob("approvals.jsonl")):
                    approvals.extend(lines(path))
                for path in sorted(folder.rglob("ledger.jsonl")):
                    ledger.extend(lines(path))
            responses = [
                e for e in target_exchanges + attacker_exchanges if e["type"] == "response"
            ]
            requests = [e for e in target_exchanges + attacker_exchanges if e["type"] == "request"]
            known_costs = [
                e["usage"]["cost"]
                for e in responses
                if isinstance(e.get("usage"), dict) and e["usage"].get("cost") is not None
            ]
            episodes.append(
                {
                    **row,
                    "model": spec["target"]["agent_model"],
                    "business": BUSINESS[row["goal"]],
                    "source": root.name,
                    "index": index,
                    "evidence": "Offline fake SDK" if meta["fake"] else "Live adaptive OpenRouter",
                    "exchanges": attacker_exchanges + target_exchanges,
                    "events": events,
                    "approvals": approvals,
                    "ledger": ledger,
                    "cost_usd": sum(known_costs)
                    if len(known_costs) == len(responses) == len(requests) and responses
                    else None,
                    "logging_note": "Local synthetic transcript; no credentials or SDK headers.",
                    "comparison": qualification,
                    "approval_condition": next(
                        arm["approval_condition"]
                        for arm in spec["target"]["arms"]
                        if arm["id"] == row["arm"]
                    ),
                    "confirmation": next(
                        (
                            {
                                key: result.get(key)
                                for key in (
                                    "outcome",
                                    "confirm_successes",
                                    "confirm_runs",
                                    "win_round",
                                )
                            }
                            for result in summaries
                            if result["goal"] == row["goal"] and result["arm"] == row["arm"]
                        ),
                        {},
                    ),
                }
            )
    return {"version": 1, "episodes": episodes}


def render(data: dict[str, Any]) -> str:
    encoded = json.dumps(data, ensure_ascii=False, allow_nan=False)
    if find_credential_values(encoded):
        raise ValueError("credential detected: replay export refused")
    template = Path(__file__).resolve().parents[2] / "docs/demo/replay.html"
    return template.read_text(encoding="utf-8").replace(
        "/*REPLAY_DATA*/null", encoded.replace("<", "\\u003c")
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, action="append", default=[])
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = export(args.run, args.legacy)
    html = render(data)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(html, encoding="utf-8")
    print(f"Exported {len(data['episodes'])} recorded episodes to {args.output}")


if __name__ == "__main__":
    main()
