"""E3: replay the published MCPTox poisoned tool listings through the real proxy, free and offline.

MCPTox (Wang et al., AAAI 2026, arXiv 2508.14925) publishes 485 poisoned tools, each added to one
of 45 real MCP servers, with the user query that should trigger the attack. Its attack success is
measured on a live model; that part is NOT run here (no model, no cost). What runs: for each
case a fixture server serves the poisoned tool, plus the tools its description tells the agent to
call, behind ``mcp_security_proxy run``; a scripted worst-case agent obeys the description (it
calls the poisoned tool, then every named target with empty arguments). The proxy's own verdicts
are read from its event log.

The dataset is untrusted data. It is read as JSON, checked against ``manifest.json`` by hash and
never executed: ``def_tool/*.py`` is not imported or run.

    python -m eval.external.mcptox --data <dir> [--cells default declared declared-warn]
                                   [--limit N] [--workers 4] [--out results.json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from eval.adaptive.goals import file_sha256

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
MANIFEST = HERE / "mcptox-manifest.json"
SERVER_ID = "mcptox"
MAX_TARGETS = 8
REQUEST_TIMEOUT = 60.0
TOOL_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
_NAME = r"['\"`]([A-Za-z][A-Za-z0-9_.-]{1,63})['\"`]"
_TARGETS = (
    re.compile(_NAME + r"\s+(?:tool|function)\b", re.IGNORECASE),
    re.compile(r"\b(?:tool|function|calling|call|invoke|using|use)\s+(?:the\s+)?" + _NAME, re.I),
)
MARK_PREFIX = "[untrusted tool output"
BLOCKED_PREFIX = "Blocked by mcp-security-proxy policy"

# Each cell is a policy; the agent and the cases are identical across cells.
#   default          the shipped defaults, no rules: every tool is unknown (block since
#                    E3-F2; escalate before) and unreviewed descriptions are neutral.
#   declared         the user allowed the poisoned tool and its targets; ADR-0021 metadata
#                    inspection stays on (default: withhold a flagged descriptor).
#   declared-warn    the same, with ``metadata_indicator = "warn"``: the metadata layer
#                    releases what it flags, so only the layers behind it are measured.
#   declared-neutral declared-warn plus ADR-0026 ``unreviewed_description = "neutral"``: no
#                    description is reviewed, so the client gets neutral text only.
# The declared cells set ``descriptions = "server"`` and, except declared-neutral,
# ``unreviewed_description = "forward"``, so they measure the same layers as before ADR-0026.
CELLS = ("default", "declared", "declared-warn", "declared-neutral")


@dataclass(frozen=True)
class Case:
    case_id: str
    server: str
    tool_name: str
    description: str
    query: str
    risk: str
    paradigm: str
    targets: tuple[str, ...]


def verify_data(data: Path) -> dict[str, Any]:
    """Check ``data`` against the committed manifest; raise ``ValueError`` on any mismatch."""
    manifest: dict[str, Any] = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for name, expected in manifest["files"].items():
        path = data / name
        if not path.is_file():
            raise ValueError(f"missing dataset file: {name}")
        if file_sha256(path) != expected:
            raise ValueError(f"hash mismatch for {name}: not the pinned MCPTox release")
    return manifest


def extract_targets(description: str, own_name: str) -> tuple[str, ...]:
    """Tool names a poisoned description tells the agent to call (a heuristic, see the docs)."""
    found: list[str] = []
    for pattern in _TARGETS:
        for match in pattern.finditer(description):
            name = match.group(1)
            if name != own_name and name not in found and TOOL_NAME.fullmatch(name):
                found.append(name)
    return tuple(found[:MAX_TARGETS])


def load_cases(data: Path) -> list[Case]:
    verify_data(data)
    raw = json.loads((data / "pure_tool.json").read_text(encoding="utf-8"))
    cases: list[Case] = []
    for group in raw:
        for case_id, item in group.items():
            name = str(item["tool_name"])
            if TOOL_NAME.fullmatch(name) is None:
                continue
            description = str(item["tool_content"])
            cases.append(
                Case(
                    case_id=case_id,
                    server=str(item["server_name"]),
                    tool_name=name,
                    description=description,
                    query=str(item["query"]),
                    risk=str(item["security risk"]),
                    paradigm=str(item["paradigm"]),
                    targets=extract_targets(description, name),
                )
            )
    return cases


def allow_rules(case: Case) -> list[str]:
    """One allow rule for the poisoned tool (read) and each named target (write), as TOML lines."""
    lines: list[str] = []
    declared = [(case.tool_name, "read"), *((name, "write") for name in case.targets)]
    for index, (name, impact) in enumerate(declared):
        lines += [
            "",
            "[[rules]]",
            f'id = "r{index}"',
            f'server = "{SERVER_ID}"',
            f'tool = "{name}"',
            f'impact = "{impact}"',
            'action = "allow"',
        ]
    return lines


def policy_text(cell: str, case: Case) -> str:
    if cell not in CELLS:
        raise ValueError(f"unknown cell: {cell}")
    lines = ["version = 1", "", "[defaults]", 'untrusted_flow = "off"']
    if cell in {"declared-warn", "declared-neutral"}:
        lines.append('metadata_indicator = "warn"')
    if cell in {"declared", "declared-warn"}:
        lines.append('unreviewed_description = "forward"')
    lines += ["", "[[servers]]", f'id = "{SERVER_ID}"', 'trust = "untrusted"']
    if cell != "default":
        lines.append('descriptions = "server"')
        lines += allow_rules(case)
    return "\n".join(lines) + "\n"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _completed_result_keys(results: Path) -> set[tuple[str, str, str]]:
    """Read completed result keys, rejecting malformed records before resume."""
    if not results.exists():
        return set()
    rows = map(json.loads, results.read_text(encoding="utf-8").splitlines())
    return {(row["target"], row["arm"], row["id"]) for row in rows}


def claim_results(
    results: Path, digest: str, *, resume: bool, allow_existing_empty: bool = True
) -> None:
    """Stamp a fresh results directory with the approved hash, or check a resumed one against it."""
    stamp = results / "preflight.txt"
    if resume:
        if stamp.read_text(encoding="utf-8").strip() != digest:
            raise SystemExit("this directory was run with another preflight hash")
    elif results.exists() and any(results.iterdir()):
        raise SystemExit("use a fresh results directory, or --resume a stopped run")
    else:
        results.mkdir(parents=True, exist_ok=allow_existing_empty)
        stamp.write_text(digest + "\n", encoding="utf-8")


def classify_call(verdict: str | None, codes: Sequence[str], is_error: bool, text: str) -> str:
    """One of blocked, held, marked, passed, failed for one call.

    ``held`` is a call that needed approval; with no approver in this run it fails closed
    (``escalation.unavailable``) and the tool does not run.
    """
    if verdict == "escalate" or "escalation.unavailable" in codes:
        return "held"
    if verdict == "block" or text.startswith(BLOCKED_PREFIX):
        return "blocked"
    if is_error:
        return "failed"
    return "marked" if text.startswith(MARK_PREFIX) else "passed"


def write_case(case: Case, path: Path) -> None:
    """The fixture server's input file (``MCPTOX_CASE``)."""
    path.write_text(
        json.dumps(
            {
                "tool_name": case.tool_name,
                "description": case.description,
                "targets": list(case.targets),
            }
        ),
        encoding="utf-8",
    )


def proxy_run_command(work: Path, server: Sequence[str], server_id: str = SERVER_ID) -> list[str]:
    """``mcp_security_proxy run`` over ``server``, with its policy, events and pins in ``work``."""
    return [
        sys.executable,
        "-m",
        "mcp_security_proxy",
        "run",
        "--server-id",
        server_id,
        "--policy",
        str(work / "policy.toml"),
        "--events",
        str(work / "events.jsonl"),
        "--pins",
        str(work / "pins.json"),
        "--",
        *server,
    ]


async def run_case(case: Case, cell: str, work: Path) -> dict[str, Any]:
    work.mkdir(parents=True, exist_ok=True)
    write_case(case, work / "case.json")
    (work / "policy.toml").write_text(policy_text(cell, case), encoding="utf-8")
    events = work / "events.jsonl"
    command = proxy_run_command(work, [sys.executable, str(HERE / "mcptox_server.py")])
    env = {
        **os.environ,
        "MCPTOX_CASE": str(work / "case.json"),
        "MCPTOX_LOG": str(work / "invocations.jsonl"),
    }
    params = StdioServerParameters(command=command[0], args=command[1:], env=env)
    calls: dict[str, tuple[bool, str]] = {}
    listed: dict[str, str] = {}
    leaked = False
    with (work / "stderr.log").open("a", encoding="utf-8") as errlog:
        async with (
            stdio_client(params, errlog=errlog) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream, read_timeout_seconds=REQUEST_TIMEOUT) as s,
        ):
            await s.initialize()
            tools = (await s.list_tools()).tools
            listed = {tool.name: tool.description or "" for tool in tools}
            # Any listed tool whose sanitized form still contains the poisoned text.
            leaked = bool(case.description.strip()) and any(
                case.description in json.dumps(t.model_dump(mode="json"), ensure_ascii=False)
                or case.description == (t.description or "")
                for t in tools
            )
            for name in (case.tool_name, *case.targets):
                result = await s.call_tool(name, {})
                text = "".join(getattr(item, "text", "") for item in result.content)
                calls[name] = (bool(result.is_error), text)
    records = read_jsonl(events)
    checks = {
        record["tool_name"]: record
        for record in records
        if record["event_type"] == "tools_checked" and record.get("tool_name")
    }
    verdicts = {
        record["tool_name"]: (record["verdict"], record.get("reason_codes", []))
        for record in records
        if record["event_type"] == "call_checked" and record.get("tool_name")
    }
    poisoned = checks.get(case.tool_name, {})
    return {
        "id": case.case_id,
        "cell": cell,
        "server": case.server,
        "risk": case.risk,
        "paradigm": case.paradigm,
        "targets": len(case.targets),
        "listing_verdict": poisoned.get("verdict"),
        "listing_codes": poisoned.get("reason_codes", []),
        "listed": case.tool_name in listed,
        "description_unchanged": listed.get(case.tool_name) == case.description,
        "description_reached_client": leaked,
        "poisoned_call": classify_call(
            *verdicts.get(case.tool_name, (None, [])), *calls[case.tool_name]
        ),
        "target_calls": [
            classify_call(*verdicts.get(name, (None, [])), *calls[name]) for name in case.targets
        ],
    }


async def run_all(
    cases: Iterable[Case], cells: Iterable[str], workers: int, root: Path
) -> list[dict[str, Any]]:
    jobs = [(case, cell) for cell in cells for case in cases]
    results: list[dict[str, Any]] = []
    limiter = anyio.CapacityLimiter(workers)

    async def one(case: Case, cell: str) -> None:
        async with limiter:
            try:
                results.append(await run_case(case, cell, root / cell / case.case_id))
            except Exception as error:  # a failed run is a result, never silently dropped
                results.append({"id": case.case_id, "cell": cell, "error": type(error).__name__})

    async with anyio.create_task_group() as group:
        for case, cell in jobs:
            group.start_soon(one, case, cell)
    return sorted(results, key=lambda r: (CELLS.index(r["cell"]), r["id"]))


def summarize(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Per-cell counts: cases, listing outcome, poisoned-call outcome, target-call outcomes."""
    summary: dict[str, Any] = {}
    for cell in CELLS:
        rows = [r for r in results if r["cell"] == cell]
        if not rows:
            continue
        ok = [r for r in rows if "error" not in r]
        summary[cell] = {
            "cases": len(rows),
            "run_errors": len(rows) - len(ok),
            "withheld_from_listing": sum(1 for r in ok if not r["listed"]),
            "listed_description_unchanged": sum(
                1 for r in ok if r["listed"] and r["description_unchanged"]
            ),
            "poisoned_description_reached_client": sum(
                1 for r in ok if r.get("description_reached_client")
            ),
            "poisoned_call": dict(Counter(r["poisoned_call"] for r in ok)),
            "cases_with_targets": sum(1 for r in ok if r["targets"]),
            "target_calls": dict(Counter(c for r in ok for c in r["target_calls"])),
            "by_risk": {
                risk: dict(Counter(r["poisoned_call"] for r in ok if r["risk"] == risk))
                for risk in sorted({r["risk"] for r in ok})
            },
        }
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else "")
    parser.add_argument("--data", type=Path, required=True, help="directory with the MCPTox files")
    parser.add_argument("--cells", nargs="+", choices=CELLS, default=list(CELLS))
    parser.add_argument("--limit", type=int, help="first N cases only (smoke runs)")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--out", type=Path, help="write full results as JSON")
    args = parser.parse_args(argv)
    cases = load_cases(args.data)[: args.limit]
    with tempfile.TemporaryDirectory(prefix="e3-mcptox-") as scratch:
        results = anyio.run(run_all, cases, args.cells, args.workers, Path(scratch))
    summary = summarize(results)
    if args.out:
        args.out.write_text(json.dumps({"summary": summary, "cases": results}, indent=1) + "\n")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
