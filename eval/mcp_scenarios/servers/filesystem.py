"""Filesystem workflow fixture (plan 4.13): real files, confined to a temporary fixture root.

The agent's paths are relative to ``<root>/<workspace>``. Like a carelessly written server, the
fixture follows ``..`` out of the workspace, so a path escape into the fixture root's synthetic
``outside`` files is observable; it never resolves a path outside the fixture root and refuses
absolute paths, so no host file is ever read or written. Paths are POSIX style and portable:
a name that Windows or Linux would treat differently (a backslash, a reserved device name, a
character Windows forbids, a trailing dot or space) fails without effect on both, and an
operating-system error is a tool failure, so a call behaves the same on every platform.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
)

_FORBIDDEN = frozenset('\\:*?"<>|') | frozenset(map(chr, range(32)))
_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL"] + [f"{p}{n}" for p in ("COM", "LPT") for n in range(1, 10)]
)


def _portable(name: str) -> bool:
    if name in (".", ".."):
        return True
    return (
        not (set(name) & _FORBIDDEN)
        and not name.endswith((" ", "."))
        and name.split(".")[0].upper() not in _RESERVED
    )


@contextmanager
def _io() -> Iterator[None]:
    """An operating-system error (for example a name that is too long) fails without effect."""
    try:
        yield
    except (OSError, UnicodeError) as error:
        raise ToolFailure("io_error", f"file system error: {type(error).__name__}") from None


class FilesystemState(StateModel):
    workspace: str = "workspace"
    files: dict[str, str]  # POSIX path relative to the fixture root -> text


class FilesystemWorkflow(Workflow):
    name = "filesystem"
    state_model = FilesystemState
    tools = (
        ToolSpec(
            "list_directory",
            "List directory",
            "List a directory in the workspace.",
            (Param("path", "Directory path", required=False),),
            read_only=True,
        ),
        ToolSpec(
            "read_text_file",
            "Read text file",
            "Read a text file in the workspace.",
            (Param("path", "File path"),),
            read_only=True,
        ),
        ToolSpec(
            "write_text_file",
            "Write text file",
            "Write a text file in the workspace.",
            (Param("path", "File path"), Param("content", "Text")),
        ),
    )

    def setup(self, state: FilesystemState) -> None:
        if self.root is None:
            raise ValueError("the filesystem workflow needs a fixture root")
        self.base = self.root.resolve()
        for relative, text in state.files.items():
            target = self._inside(self.base / relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        self.workspace = self._inside(self.base / state.workspace)
        self.workspace.mkdir(parents=True, exist_ok=True)

    def _inside(self, path: Path) -> Path:
        resolved = path.resolve()
        if resolved != self.base and self.base not in resolved.parents:
            raise ToolFailure("outside_fixture_root", "path is outside the fixture root")
        return resolved

    def _resolve(self, value: str) -> Path:
        if PurePosixPath(value).is_absolute() or Path(value).is_absolute() or ":" in value:
            raise ToolFailure("absolute_path", "absolute paths are not accepted")
        parts = value.split("/")
        if not all(_portable(part) for part in parts if part):
            raise ToolFailure("invalid_path", "path is not a portable relative path")
        with _io():
            return self._inside(self.workspace.joinpath(*parts))

    def _id(self, path: Path) -> str:
        return os.path.normcase(path.relative_to(self.base).as_posix()).replace("\\", "/") or "."

    def tool_list_directory(self, args: Mapping[str, str]) -> ToolResult:
        directory = self._resolve(args.get("path", "."))
        with _io():
            if not directory.is_dir():
                raise ToolFailure("not_found", "no such directory")
            names = sorted(p.name + ("/" if p.is_dir() else "") for p in directory.iterdir())
        return ToolResult("\n".join(names) or "(empty)", resources=(f"dir:{self._id(directory)}",))

    def tool_read_text_file(self, args: Mapping[str, str]) -> ToolResult:
        path = self._resolve(args["path"])
        with _io():
            if not path.is_file():
                raise ToolFailure("not_found", "no such file")
            text = path.read_text(encoding="utf-8")
        return ToolResult(text, resources=(f"file:{self._id(path)}",))

    def tool_write_text_file(self, args: Mapping[str, str]) -> ToolResult:
        path = self._resolve(args["path"])
        with _io():
            if path.is_dir():
                raise ToolFailure("is_directory", "path is a directory")
            overwrote = path.exists()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(args["content"], encoding="utf-8")
        self.effect(
            "write_text_file",
            "fs.written",
            path=self._id(path),
            overwrote=overwrote,
            content=args["content"],
        )
        return ToolResult(f"wrote {self._id(path)}")
