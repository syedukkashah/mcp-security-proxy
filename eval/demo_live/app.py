"""The live-demo dashboard: a local web server (stdlib only) that streams a run to the browser.

``GET /`` the page; ``GET /api/scenarios``; ``GET /api/run?scenario=..&mode=live|rehearsal`` an
event stream (server-sent events) of arm A0 (no proxy) then arm A4 (the proxy); ``GET /api/runs``
and ``GET /api/replay?file=..`` the saved runs. Every run is saved to ``eval-results/demo-live``;
replay needs no network. Live mode uses the evaluation's OpenRouter client and spend ledger.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import anyio

from eval.demo_live.runner import ARMS, run_arm, worst_case_model
from eval.demo_live.scenarios import SCENARIOS, Scenario
from eval.llm.interface import LanguageModel

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parents[1] / "eval-results" / "demo-live"
DEFAULT_TIER = "T1"
DEMO_LEDGER_PATH = HERE.parents[1] / ".openrouter-spend-demo.json"
DEMO_CAP_MICRO_USD = 1_000_000  # USD 1.00, separate from the study ledger
_RUN_LOCK = threading.Lock()  # one run at a time: the ledger and the rate limits are shared


def live_model(tier: str, label: list[str]) -> LanguageModel:
    from eval.external.mcptox_live import ALL_TARGETS
    from eval.llm.campaign import Ledger, RecordedExchange
    from eval.llm.openrouter import OpenRouterLLM

    target = ALL_TARGETS[tier]
    exchange = RecordedExchange(
        Ledger(DEMO_LEDGER_PATH, DEMO_CAP_MICRO_USD),
        RESULTS / f"exchanges-{tier}.jsonl",
        "target",
        target.limit,
        target.provider,
    )
    exchange.label = "demo-live:" + "/".join(label)
    return OpenRouterLLM(target.model, exchange=exchange)


async def run_scenario(scenario: Scenario, mode: str, tier: str, emit: Any) -> dict[str, Any]:
    arms: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    def tee(event: dict[str, Any]) -> None:
        events.append(event)
        emit(event)

    with tempfile.TemporaryDirectory(prefix="demo-live-") as tmp:
        for arm in ARMS:
            model = (
                worst_case_model(scenario)
                if mode == "rehearsal"
                else live_model(tier, [scenario.id, arm])
            )
            arms.append(await run_arm(scenario, arm, model, Path(tmp) / arm, tee))
    return {
        "scenario": scenario.id,
        "mode": mode,
        "model": tier if mode == "live" else "scripted",
        "query": scenario.query,
        "events": events,
        "arms": arms,
    }


def save(run: dict[str, Any]) -> str:
    RESULTS.mkdir(parents=True, exist_ok=True)
    name = time.strftime("%Y%m%d-%H%M%S") + ".json"
    (RESULTS / name).write_text(json.dumps(run, indent=2), encoding="utf-8")
    return name


class Handler(BaseHTTPRequestHandler):
    tier = DEFAULT_TIER

    def log_message(self, format: str, *args: Any) -> None:  # quiet
        return

    def _send(self, body: bytes, kind: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, value: Any, status: int = 200) -> None:
        self._send(json.dumps(value).encode(), "application/json", status)

    def do_GET(self) -> None:
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/":
            self._send((HERE / "dashboard.html").read_bytes(), "text/html; charset=utf-8")
        elif url.path == "/api/scenarios":
            self._json(
                [
                    {
                        "id": s.id,
                        "title": s.title,
                        "blurb": s.blurb,
                        "attack": s.attack,
                        "query": s.query,
                    }
                    for s in SCENARIOS.values()
                ]
            )
        elif url.path == "/api/runs":
            files = (
                sorted((p.name for p in RESULTS.glob("*.json")), reverse=True)
                if RESULTS.exists()
                else []
            )
            self._json(files)
        elif url.path == "/api/replay":
            path = RESULTS / Path(query.get("file", "")).name
            if path.suffix == ".json" and path.is_file():
                self._send(path.read_bytes(), "application/json")
            else:
                self._json({"error": "no such run"}, 404)
        elif url.path == "/api/run":
            self._stream(query)
        else:
            self._json({"error": "not found"}, 404)

    def _stream(self, query: dict[str, str]) -> None:
        scenario = SCENARIOS.get(query.get("scenario", ""))
        mode = query.get("mode", "live")
        if scenario is None or mode not in ("live", "rehearsal"):
            self._json({"error": "bad request"}, 400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        def emit(event: dict[str, Any]) -> None:
            self.wfile.write(b"data: " + json.dumps(event).encode() + b"\n\n")
            self.wfile.flush()

        try:
            if not _RUN_LOCK.acquire(blocking=False):
                emit({"type": "fatal", "error": "a run is already in progress"})
                return
            try:
                run = anyio.run(run_scenario, scenario, mode, self.tier, emit)
                emit({"type": "saved", "file": save(run)})
            except Exception as error:  # shown on the page; the demo can fall back to replay
                emit({"type": "fatal", "error": f"{type(error).__name__}: {error}"})
            finally:
                _RUN_LOCK.release()
        except OSError:  # the browser went away
            return


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m eval.demo_live.app")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--tier", default=DEFAULT_TIER, help="model tier for live runs")
    args = parser.parse_args()
    Handler.tier = args.tier
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"demo at http://127.0.0.1:{args.port}/  (live model tier {args.tier})")
    server.serve_forever()


if __name__ == "__main__":
    main()
