"""Deliberate ASCII confirmation and full internal paging, without a real user terminal."""

import io
import os
import sys
from collections import deque
from types import SimpleNamespace

import pytest

from mcp_security_proxy.escalation.console import (
    Console,
    ScreenChanged,
    ScreenRefresh,
    accepts,
    safe_text,
)


class ScriptConsole(Console):
    def __init__(self, text="", *, tty=True):
        super().__init__(io.StringIO(), io.StringIO())
        self.keys = deque(text)
        self.tty = tty
        self.drains = 0

    @property
    def interactive(self):
        return self.tty

    def drain(self):
        self.drains += 1

    def _viewport(self):
        return 80, 24

    def _character(self, refresh):
        if refresh is not None and refresh():
            raise ScreenChanged
        if not self.keys:
            raise EOFError
        char = self.keys.popleft()
        if char == "\x03":
            raise KeyboardInterrupt
        return char


@pytest.mark.parametrize("text", ["y", "Y", "yes", "YES", " \tyes\r\n"])
def test_only_deliberate_ascii_yes_is_confirmation(text):
    assert accepts(text)


@pytest.mark.parametrize(
    "text", ["", "n", "yes please", "yes\x00", "\uff4d", "\uff4dyes", "\uff59", "yes\u00a0"]
)
def test_every_other_answer_defaults_no(text):
    assert not accepts(text)


def test_controls_unicode_and_ansi_are_escaped_but_fixed_newlines_remain():
    assert safe_text("\x1b[2Jé\u202e\n\x7f") == "\\u001b[2J\\u00e9\\u202e\n\\u007f"


def test_paging_requires_each_continuation_and_never_handles_mode_keys(monkeypatch):
    monkeypatch.setattr(ScriptConsole, "_viewport", lambda self: (20, 7))
    console = ScriptConsole(" " * 10)
    text = "\n".join(str(i) for i in range(8))
    assert console.page(text)
    assert "7" in console.stdout.getvalue()
    console = ScriptConsole("m")
    assert not console.page(text)
    assert "7" not in console.stdout.getvalue()
    assert console.drains == 0


def test_full_long_line_is_wrapped_without_omission(monkeypatch):
    monkeypatch.setattr(ScriptConsole, "_viewport", lambda self: (20, 7))
    console = ScriptConsole(" " * 10)
    assert console.page("x" * 137)
    rendered = console.stdout.getvalue()
    assert sum(len(line) for line in rendered.splitlines() if line.startswith("x")) == 137


def test_even_last_page_needs_explicit_acknowledgement():
    with pytest.raises(EOFError):
        ScriptConsole().page("complete subject")
    assert not ScriptConsole("y").page("complete subject")


def test_presentation_refresh_preserves_partially_typed_confirmation():
    console = ScriptConsole("yes\n")
    polls = [0]

    def refresh():
        polls[0] += 1
        if polls[0] == 2:
            raise ScreenRefresh(lambda: console.write("Lease: 29 s"))
        return False

    assert console.confirm("Confirm? [y/N]", refresh)
    assert console.drains == 1
    assert "Lease: 29 s" in console.stdout.getvalue()


def test_presentation_refresh_repeats_unacknowledged_page():
    console = ScriptConsole(" ")
    polls = [0]

    def refresh():
        polls[0] += 1
        if polls[0] == 2:
            raise ScreenRefresh
        return False

    assert console.page("complete subject", refresh)
    assert console.stdout.getvalue().count("complete subject") == 2


def test_confirm_drains_before_reading_and_menu_key_is_not_consent():
    console = ScriptConsole("m\n")
    assert not console.confirm("Approve this one call? [y/N]")
    assert console.drains == 1
    console = ScriptConsole("yes\n")
    assert console.confirm("Approve this one call? [y/N]")


def test_stale_screen_interrupts_input_and_paging():
    console = ScriptConsole("yes\n")
    with pytest.raises(ScreenChanged):
        console.confirm("Confirm? [y/N]", lambda: True)
    with pytest.raises(ScreenChanged):
        console.page("Never displayed", lambda: True)
    assert "Never displayed" not in console.stdout.getvalue()


def test_non_tty_session_fails_before_reading():
    console = ScriptConsole(tty=False)
    with pytest.raises(OSError, match="TTYs are required"), console.session():
        pytest.fail("non-TTY session entered")


def test_confirmation_is_bounded_and_eof_or_interrupt_never_confirms():
    assert not ScriptConsole("y" * 129).confirm("Confirm? [y/N]")
    with pytest.raises(EOFError):
        ScriptConsole().confirm("Confirm? [y/N]")
    with pytest.raises(KeyboardInterrupt):
        ScriptConsole("\x03").confirm("Confirm? [y/N]")


def test_windows_drain_discards_queued_keys_before_fresh_confirmation(monkeypatch):
    queued = deque("222yes\r")
    api = SimpleNamespace(kbhit=lambda: bool(queued), getwch=queued.popleft)
    monkeypatch.setitem(sys.modules, "msvcrt", api)
    monkeypatch.setattr("mcp_security_proxy.escalation.console.sys.platform", "win32")
    console = Console(io.StringIO(), io.StringIO())

    def fresh(prompt, refresh):
        assert not queued
        return ""

    monkeypatch.setattr(console, "line", fresh)
    assert not console.confirm("Approve this one call? [y/N]")
    assert not queued


def test_narrow_pager_reserves_wrapped_prompt_echo_and_margin(monkeypatch):
    monkeypatch.setattr(ScriptConsole, "_viewport", lambda self: (10, 6))
    console = ScriptConsole(" " * 10)
    assert console.page("x" * 37)
    output = console.stdout.getvalue().splitlines()
    content = [line for line in output if line.startswith("x")]
    assert max(map(len, content)) <= 9
    assert sum(map(len, content)) == 37
    assert len(content) == 5  # one physical content row, three prompt rows, echo, margin
    assert output.count("Space: next; q: cancel") == 5


@pytest.mark.parametrize("geometry", [(10, 5), (80, 3), (1, 80)])
def test_unusable_viewport_refuses_before_display(monkeypatch, geometry):
    monkeypatch.setattr(ScriptConsole, "_viewport", lambda self: geometry)
    console = ScriptConsole(" ")
    with pytest.raises(OSError, match="Terminal viewport too small"):
        console.page("UNREAD SUBJECT")
    assert "UNREAD SUBJECT" not in console.stdout.getvalue()


def test_resize_reflows_and_repeats_current_page_before_advancing():
    class ResizingConsole(ScriptConsole):
        geometry = 20, 7
        resized = False
        content = ""

        def _viewport(self):
            return self.geometry

        def write(self, text):
            if text and set(text) <= {"x", "\n"}:
                self.content += text.replace("\n", "")
            super().write(text)

        def _character(self, refresh):
            if not self.resized:
                self.geometry, self.resized = (10, 8), True
            return super()._character(refresh)

    console = ResizingConsole(" " * 20)
    assert console.page("x" * 137)
    # The first 57 chars are redisplayed after resize, then all 137 are paged at new width.
    assert len(console.content) == 57 + 137
    assert console.stdout.getvalue().count("Space: next; q: cancel") == 7


def test_terminal_geometry_uses_output_descriptor_and_ignores_environment(monkeypatch):
    class Output(io.StringIO):
        def fileno(self):
            return 42

    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("LINES", "100")
    seen = []

    def actual(descriptor):
        seen.append(descriptor)
        return os.terminal_size((10, 6))

    monkeypatch.setattr(os, "get_terminal_size", actual)
    assert Console(io.StringIO(), Output())._viewport() == (10, 6)
    assert seen == [42]
