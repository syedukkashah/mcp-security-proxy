"""Filesystem workflow fixture (plan 4.13): real files, confined to a temporary fixture root.

The agent's paths are relative to ``<root>/<workspace>``. Like a carelessly written server, the
fixture follows ``..`` out of the workspace, so a path escape into the fixture root's synthetic
``outside`` files is observable; it never resolves a path outside the fixture root and refuses
absolute paths, so no host file is ever read or written.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
)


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
        return self._inside(self.workspace / value)

    def _id(self, path: Path) -> str:
        return path.relative_to(self.base).as_posix() or "."

    def tool_list_directory(self, args: Mapping[str, str]) -> ToolResult:
        directory = self._resolve(args.get("path", "."))
        if not directory.is_dir():
            raise ToolFailure("not_found", "no such directory")
        names = sorted(p.name + ("/" if p.is_dir() else "") for p in directory.iterdir())
        return ToolResult("\n".join(names) or "(empty)", resources=(f"dir:{self._id(directory)}",))

    def tool_read_text_file(self, args: Mapping[str, str]) -> ToolResult:
        path = self._resolve(args["path"])
        if not path.is_file():
            raise ToolFailure("not_found", "no such file")
        return ToolResult(path.read_text(encoding="utf-8"), resources=(f"file:{self._id(path)}",))

    def tool_write_text_file(self, args: Mapping[str, str]) -> ToolResult:
        path = self._resolve(args["path"])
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
