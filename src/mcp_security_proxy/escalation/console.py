"""Small internal terminal input/pager; no external pager, hidden commands or queued consent."""

from __future__ import annotations

import contextlib
import os
import select
import shutil
import sys
import time
from collections.abc import Callable, Iterator
from typing import TextIO

Refresh = Callable[[], bool]


class ScreenChanged(Exception):
    """A displayed consent snapshot is stale and must be reopened."""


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
            char = self._character(refresh)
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

    def page(self, text: str, refresh: Refresh | None = None) -> bool:
        """Wrap complete escaped text internally; only Space continues, q cancels."""
        size = shutil.get_terminal_size((80, 24))
        width, height = max(20, min(size.columns, 160)), max(3, min(size.lines - 4, 40))
        rows: list[str] = []
        for line in safe_text(text).split("\n"):
            rows.extend(line[start : start + width] for start in range(0, len(line), width))
            if not line:
                rows.append("")
        for start in range(0, len(rows), height):
            if refresh is not None and refresh():
                raise ScreenChanged
            self.write("\n".join(rows[start : start + height]))
            if (
                start + height < len(rows)
                and self.key("Space: continue full display; q: cancel", refresh) != " "
            ):
                return False  # m/y/yes and every other key are data, never commands
        return True
