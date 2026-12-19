"""``lookalike_of`` reporting in ``discover`` and ``status`` (ADR-0021 section 4)."""

from __future__ import annotations

from pathlib import Path

from clients_fakes import FakePrompter
from clients_support import claude_code_fixture, stdio_server
from test_flow_support import make_context
from test_status import _status

from mcp_security_proxy.clients.display import lookalike_lines
from mcp_security_proxy.clients.flow import EXIT_OK, discover, protect


def _ctx(tmp_path: Path, names: tuple[str, ...]):
    fx = claude_code_fixture(
        tmp_path, user_servers={name: stdio_server("npx", ["srv"]) for name in names}
    )
    return make_context(tmp_path, fx.env, fx.project)


def test_lines_report_lookalikes_and_nothing_else() -> None:
    assert lookalike_lines(["files", "weather"]) == []
    lines = lookalike_lines(["github", "g1thub", "weather"])
    text = "\n".join(lines)
    assert '"g1thub"  lookalike_of: "github"' in text
    assert '"github"  lookalike_of: "g1thub"' in text
    assert "weather" not in text


def test_lines_escape_hostile_names() -> None:
    text = "\n".join(lookalike_lines(["read_file", "read_fil\u202ee"]))
    assert "\u202e" not in text


def test_discover_reports_lookalikes(tmp_path: Path) -> None:
    out = FakePrompter()
    assert discover(_ctx(tmp_path, ("github", "g1thub")), out) == EXIT_OK
    assert '"g1thub"  lookalike_of: "github"' in out.text


def test_discover_without_lookalikes_adds_nothing(tmp_path: Path) -> None:
    out = FakePrompter()
    assert discover(_ctx(tmp_path, ("github", "weather")), out) == EXIT_OK
    assert "lookalike_of" not in out.text


def test_status_reports_lookalikes(tmp_path: Path) -> None:
    code, text = _status(_ctx(tmp_path, ("github", "g1thub")))
    assert code == EXIT_OK
    assert '"g1thub"  lookalike_of: "github"' in text


def test_report_never_blocks_protect(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, ("github", "g1thub"))
    assert protect(ctx, FakePrompter.scripted([True, True, True]), dry_run=False) == 0
