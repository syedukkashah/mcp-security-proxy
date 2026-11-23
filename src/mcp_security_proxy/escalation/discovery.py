"""Bounded private discovery records; no caller-selected endpoint or insecure permission mode."""

from __future__ import annotations

import os
import re
import secrets
import struct
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from mcp_security_proxy.escalation import ipc_posix
from mcp_security_proxy.escalation.ipc_frames import FrameError, encode, receive
from mcp_security_proxy.escalation.ipc_windows import PIPE_PREFIX, WindowsAccess, WindowsPipe

MAX_INSTANCES = 128
_ID = re.compile(r"[0-9a-f]{32}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


def default_root() -> Path:
    suffix = ""
    if sys.platform != "win32":
        suffix = f"-{os.geteuid()}"
    return Path(tempfile.gettempdir()) / f"mcp-security-proxy-approval{suffix}"


class PrivateFiles:
    """Delegate every create/read to the reviewed OS protection and identity primitives."""

    def __init__(self) -> None:
        self.windows = WindowsAccess() if sys.platform == "win32" else None

    @contextmanager
    def directory(self, path: Path, *, create: bool = False) -> Iterator[None]:
        if self.windows is not None:
            with self.windows.private_directory(path, create=create):
                yield
        else:
            with ipc_posix.private_directory(path, create=create):
                yield

    def read(self, path: Path) -> bytes:
        return self.windows.read_private(path) if self.windows else ipc_posix.read_private(path)

    def write(self, path: Path, data: bytes) -> None:
        if self.windows:
            self.windows.write_private(path, data)
        else:
            ipc_posix.write_private(path, data)


class _Bytes:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read(self, size: int, *, deadline: float) -> bytes:
        part, self.data = self.data[:size], self.data[size:]
        return part

    def write(self, data: bytes, *, deadline: float) -> None:
        raise OSError("Read-only discovery")


@dataclass(frozen=True, slots=True)
class Instance:
    instance_id: str
    session_label: str
    endpoint: str = field(repr=False)
    token: str = field(repr=False)
    directory: Path = field(repr=False)

    @property
    def path(self) -> Path:
        return self.directory / "instance.json"

    def document(self) -> dict[str, object]:
        return {
            "version": 2,
            "instance_id": self.instance_id,
            "session_label": self.session_label,
            "endpoint": self.endpoint,
            "token": self.token,
        }

    @classmethod
    def new(cls, root: Path) -> Instance:
        instance_id = secrets.token_hex(16)
        directory = root / instance_id
        endpoint = PIPE_PREFIX + instance_id if sys.platform == "win32" else str(directory / "s")
        return cls(
            instance_id, secrets.token_hex(16), endpoint, secrets.token_urlsafe(32), directory
        )

    @classmethod
    def read(cls, files: PrivateFiles, directory: Path) -> Instance:
        if not _ID.fullmatch(directory.name):
            raise ValueError("Invalid discovery instance")
        raw = files.read(directory / "instance.json")
        document = receive(_Bytes(struct.pack("!I", len(raw)) + raw), deadline=0)
        if (
            set(document) != {"version", "instance_id", "session_label", "endpoint", "token"}
            or type(document["version"]) is not int
            or document["version"] != 2
        ):
            raise ValueError("Incompatible discovery")
        for key in ("instance_id", "session_label", "endpoint", "token"):
            if not isinstance(document[key], str):
                raise ValueError("Invalid discovery field")
        instance_id = str(document["instance_id"])
        label, endpoint, token = (str(document[k]) for k in ("session_label", "endpoint", "token"))
        if (
            instance_id != directory.name
            or not _ID.fullmatch(instance_id)
            or not _ID.fullmatch(label)
            or not _TOKEN.fullmatch(token)
        ):
            raise ValueError("Invalid discovery identity")
        if sys.platform == "win32":
            WindowsPipe.validate_name(endpoint)
            if endpoint != PIPE_PREFIX + instance_id:
                raise ValueError("Unexpected discovery endpoint")
        elif endpoint != str(directory / "s"):
            raise ValueError("Unexpected discovery endpoint")
        return cls(instance_id, label, endpoint, token, directory)


def candidates(root: Path | None = None) -> list[Instance]:
    root = default_root() if root is None else root
    files = PrivateFiles()
    found: list[Instance] = []
    try:
        with files.directory(root), os.scandir(root) as entries:
            # Bound *all* directory entries inspected, including invalid names.
            for index, entry in enumerate(entries):
                if index >= MAX_INSTANCES:
                    break
                if not _ID.fullmatch(entry.name):
                    continue
                try:
                    found.append(Instance.read(files, root / entry.name))
                except (OSError, ValueError):
                    continue
    except (OSError, ValueError):
        pass
    return found


def publish(files: PrivateFiles, instance: Instance) -> bytes:
    raw = encode(instance.document())[4:]
    files.write(instance.path, raw)  # exclusive atomic publication, no replace
    if Instance.read(files, instance.directory) != instance:
        raise FrameError("Changed discovery publication")
    return raw


def remove_owned(
    files: PrivateFiles, instance: Instance, raw: bytes, identity: tuple[int, int]
) -> None:
    """Never delete a stale neighbour or a replacement record, even after endpoint failure."""
    try:
        with files.directory(instance.directory):
            info = instance.path.lstat()
            if (info.st_dev, info.st_ino) == identity and files.read(instance.path) == raw:
                instance.path.unlink()
    except (OSError, ValueError):
        pass
