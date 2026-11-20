"""Small internal terminal input/pager; no external pager, hidden commands or queued consent."""

from __future__ import annotations

import contextlib
import os
import select
import sys
import time
from collections.abc import Callable, Iterator
from typing import TextIO

Refresh = Callable[[], bool]


class ScreenChanged(Exception):
    """A displayed consent snapshot is stale and must be reopened."""


class ScreenRefresh(Exception):
    """Redraw presentation without replacing the current consent or partially typed answer."""

    def __init__(self, render: Callable[[], None] | None = None) -> None:
        self.render = render

    def redraw(self) -> None:
        if self.render is not None:
            self.render()


class _ViewportChanged(Exception):
    """Repeat the current page at the new geometry before advancing."""


def safe_text(text: str) -> str:
    """Preserve fixed newlines, escape every other control/non-ASCII character."""
    return "".join(c if c == "\n" or " " <= c <= "~" else f"\\u{ord(c):04x}" for c in text)


def accepts(text: str) -> bool:
    """Only ASCII y/yes, with ASCII whitespace trimming and ASCII case folding."""
    return text.isascii() and text.strip(" \t\r\n\v\f").lower() in {"y", "yes"}


class Console:
    def __init__(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        self.stdin = sys.stdin if stdin is None else stdin
        self.stdout = sys.stdout if stdout is None else stdout

    @property
    def interactive(self) -> bool:
        return self.stdin.isatty() and self.stdout.isatty()

    def write(self, text: str) -> None:
        self.stdout.write(safe_text(text) + "\n")
        self.stdout.flush()

    @contextlib.contextmanager
    def session(self) -> Iterator[None]:
        if not self.interactive:
            raise OSError("Interactive stdin and stdout TTYs are required")
        if sys.platform == "win32":
            yield
        else:
            import termios
            import tty

            fd = self.stdin.fileno()
            original = termios.tcgetattr(fd)
            try:
                tty.setcbreak(fd)
                yield
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, original)

    def drain(self) -> None:
        """Discard already queued keypresses immediately before a new consent question."""
        if sys.platform == "win32":
            import msvcrt

            for _ in range(4096):
                if not msvcrt.kbhit():
                    return
                msvcrt.getwch()
            raise OSError("Excess queued terminal input")
        else:
            import termios

            termios.tcflush(self.stdin.fileno(), termios.TCIFLUSH)

    def _character(self, refresh: Refresh | None) -> str:
        while True:
            if refresh is not None and refresh():
                raise ScreenChanged
            if sys.platform == "win32":
                import msvcrt

                if not msvcrt.kbhit():
                    time.sleep(0.1)
                    continue
                value = msvcrt.getwch()
                if value in {"\x00", "\xe0"}:
                    msvcrt.getwch()  # extended-key scan code is never an action
                    continue
            else:
                if not select.select([self.stdin], [], [], 0.1)[0]:
                    continue
                data = os.read(self.stdin.fileno(), 1)
                if not data:
                    raise EOFError
                value = data.decode("ascii", errors="replace")
            if value == "\x03":
                raise KeyboardInterrupt
            if value in {"\x04", "\x1a"}:
                raise EOFError
            return value

    def key(self, prompt: str, refresh: Refresh | None = None) -> str:
        self.write(prompt)
        value = self._character(refresh)
        self.write(safe_text(value))
        return value

    def line(self, prompt: str, refresh: Refresh | None = None) -> str:
        self.write(prompt)
        value = ""
        while True:
            try:
                char = self._character(refresh)
            except ScreenRefresh as update:
                update.redraw()
                self.write(prompt)
                self.stdout.write(safe_text(value))
                self.stdout.flush()
                continue
            if char in {"\r", "\n"}:
                self.write("")
                return value
            if char in {"\x08", "\x7f"}:
                value = value[:-1]
                self.stdout.write("\b \b")
            else:
                value += char
                self.stdout.write(safe_text(char))
            self.stdout.flush()
            if len(value) > 128:
                return ""  # bounded invalid input, never a partial yes

    def confirm(self, prompt: str, refresh: Refresh | None = None) -> bool:
        self.drain()
        return accepts(self.line(prompt, refresh))

    def _viewport(self) -> tuple[int, int]:
        # Query the actual output terminal, never COLUMNS/LINES or an assumed minimum.
        size = os.get_terminal_size(self.stdout.fileno())
        return size.columns, size.lines

    def page(self, text: str, refresh: Refresh | None = None) -> bool:
        """Every complete page is acknowledged, with room for prompt/echo/margin (R-C1)."""
        prompt = "Space: next; q: cancel"
        lines = safe_text(text).split("\n")
        index, offset = 0, 0
        while index < len(lines):
            try:
                if refresh is not None and refresh():
                    raise ScreenChanged
            except ScreenRefresh as update:
                update.redraw()
            viewport = self._viewport()
            columns, count = viewport
            if columns < 2:
                raise OSError("Terminal viewport too small")
            width = min(columns - 1, 160)  # avoid last-column automatic wrap before newline
            prompt_rows = (len(prompt) + width - 1) // width
            height = min(count - prompt_rows - 2, 40)  # key echo and bottom margin
            if height < 1:
                raise OSError("Terminal viewport too small")
            start = index, offset
            rows: list[str] = []
            while index < len(lines) and len(rows) < height:
                part = lines[index][offset : offset + width]
                rows.append(part)
                offset += len(part)
                if offset >= len(lines[index]):
                    index, offset = index + 1, 0
            self.write("\n".join(rows))

            def watch_page(expected: tuple[int, int] = viewport) -> bool:
                if refresh is not None and refresh():
                    raise ScreenChanged
                if self._viewport() != expected:
                    raise _ViewportChanged
                return False

            try:
                choice = self.key(prompt, watch_page)
                watch_page()  # catch a resize between the last poll and the keypress
            except ScreenRefresh as update:
                update.redraw()
                index, offset = start
                continue
            except _ViewportChanged:
                index, offset = start
                continue
            if choice != " ":
                return False  # m/y/yes and every other key are data, never commands
        return True
