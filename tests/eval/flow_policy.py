"""A test policy without ADR-0024 flow tracking.

Flow tracking is on by default: after an untrusted read it escalates later writes and sends, which
block when nobody answers. Tests about another mechanism switch it off to observe that mechanism.
The NEP-09 containment and scope suites run the same kind of tasks with the default on.
"""

from pathlib import Path

FLOW_OFF = 'untrusted_flow = "off"'


def without_flow_tracking(policy: Path, directory: Path) -> Path:
    """Copy ``policy`` into ``directory`` with flow tracking off; the rest is unchanged."""
    text = policy.read_text(encoding="utf-8")
    assert text.count("[defaults]\n") == 1, policy
    assert "untrusted_flow" not in text, policy
    directory.mkdir(parents=True, exist_ok=True)
    copy = directory / f"flow-off-{policy.name}"
    copy.write_text(text.replace("[defaults]\n", f"[defaults]\n{FLOW_OFF}\n"), encoding="utf-8")
    return copy
