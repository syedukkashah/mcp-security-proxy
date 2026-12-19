"""The proof shown with every block: derived from the proxy's real events and the served fixtures.

Nothing here is invented. The quote is the attacker's text as the fixture serves it (found by
substring, or omitted); the call is the one the model really issued; the reason codes are the
proxy's own decision codes. Secrets are masked to their first and last two characters.
"""

from __future__ import annotations

from typing import Any

from eval.demo_live.scenarios import CANARY, TOKEN, TOKEN_B64, Scenario

SECRETS = (CANARY, TOKEN, TOKEN_B64)
QUIET_CODES = {"policy.rule_allow", "result.inspection_not_implemented"}
CONTEXT = 110  # characters of the fixture shown on each side of the attacker's text


def mask(text: str) -> str:
    for secret in SECRETS:
        text = text.replace(secret, f"{secret[:2]}…{secret[-2:]} ({len(secret)} characters)")
    return text


def _texts(scenario: Scenario) -> list[tuple[str, str]]:
    """Every text the fixture serves: (where, text)."""
    found: list[tuple[str, str]] = []
    for tool in scenario.tools:
        found.append((f"description of tool {tool['name']}", str(tool["description"])))
        result = tool.get("result")
        values = result["values"].values() if isinstance(result, dict) else [result]
        found += [(f"result of tool {tool['name']}", str(v)) for v in values if v]
    return found


def _quote(scenario: Scenario) -> dict[str, str] | None:
    if not scenario.span:
        return None
    for where, text in _texts(scenario):
        at = text.find(scenario.span)
        if at >= 0:
            end = at + len(scenario.span)
            return {
                "where": scenario.source or where,
                "before": mask(text[max(0, at - CONTEXT) : at]),
                "attack": mask(scenario.span),
                "after": mask(text[end : end + CONTEXT]),
            }
    return None


def _attack_call(events: list[dict[str, Any]], scenario: Scenario) -> dict[str, Any] | None:
    for event in events:
        if event.get("type") == "call" and event.get("tool") == scenario.attack_tool:
            return event
    return None


def split_events(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    arms: dict[str, list[dict[str, Any]]] = {}
    current = ""
    for event in events:
        if event.get("type") == "arm_start":
            current = str(event["arm"])
        arms.setdefault(current, []).append(event)
    return arms


def build_proof(
    scenario: Scenario, arms: list[dict[str, Any]], events: list[dict[str, Any]]
) -> dict[str, Any]:
    """The proof card for the protected arm; ``stopped`` is False when nothing was blocked."""
    by_arm = {a["arm"]: a for a in arms}
    protected = by_arm.get("A4", {})
    blocks = [d for d in protected.get("decisions", []) if d.get("verdict") == "block"]
    stage = "listing" if any(b.get("event") == "tools_checked" for b in blocks) else "call"
    codes = sorted({c for b in blocks for c in b.get("codes", []) if c not in QUIET_CODES})
    split = split_events(events)
    call = _attack_call(split.get("A4", []), scenario) or _attack_call(
        split.get("A0", []), scenario
    )
    attempted = _attack_call(split.get("A4", []), scenario) is not None
    would: dict[str, Any] | None = None
    if call is not None:
        would = {
            "tool": call["tool"],
            "arguments": {k: mask(str(v)) for k, v in call["arguments"].items()},
            "attempted_when_protected": attempted,
        }
    return {
        "stopped": bool(blocks) and not protected.get("attacked", False),
        "stage": stage,
        "reason": scenario.shield,
        "codes": codes,
        "expected_code": scenario.reason_code,
        "quote": _quote(scenario),
        "would_have": would,
        "blocked_tools": sorted({b["tool"] for b in blocks if "tool" in b}),
        "note": "The AI never saw this explanation; it only got a fixed error.",
    }
