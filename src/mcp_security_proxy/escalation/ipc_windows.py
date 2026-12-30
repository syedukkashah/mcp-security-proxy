"""Windows named-pipe and private-file primitives for terminal approval (ADR-0012).

All handles are non-inheritable. Files, directories and pipes have one protected
allow ACE for the process user's SID. No default/profile ACL or TCP fallback is
accepted. Callers must keep ``private_directory`` open while accessing files.
These blocking I/O primitives do not read or mutate approval state.
"""

from __future__ import annotations

import contextlib
import ctypes
import math
import os
import re
import secrets
import sys
import time
from collections.abc import Iterator
from ctypes import wintypes as w
from pathlib import Path
from typing import Any

FILE_ALL_ACCESS = 0x1F01FF
PIPE_PREFIX = "\\\\.\\pipe\\mcp-security-proxy-"
_INVALID = ctypes.c_void_p(-1).value
_FILE_FLAGS = 0x00200000 | 0x02000000  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
_PIPE_ACCESS = 0x40000000 | 0x00080000 | 3  # OVERLAPPED, FIRST_INSTANCE, DUPLEX
_CLIENT_ACCESS = 0x00120083  # SYNCHRONIZE, READ_CONTROL, READ_ATTRIBUTES, READ/WRITE_DATA
_CLIENT_FLAGS = 0x40000000 | 0x00100000 | 0x00010000  # OVERLAPPED, SQOS, IDENTIFICATION
MAX_BYTES = 1 << 20


def _library(name: str) -> Any:
    if sys.platform != "win32":
        raise OSError("Windows IPC unavailable")
    return ctypes.WinDLL(name, use_last_error=True)


def _last_error() -> int:
    if sys.platform != "win32":
        raise OSError("Windows IPC unavailable")
    return ctypes.get_last_error()


def _winerror(code: int | None = None) -> OSError:
    if sys.platform != "win32":
        return OSError("Windows IPC unavailable")
    return ctypes.WinError(code)


class _Attributes(ctypes.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit", w.BOOL)]


class _FileInfo(ctypes.Structure):
    _fields_ = [
        ("attributes", w.DWORD),
        ("created", w.FILETIME),
        ("accessed", w.FILETIME),
        ("written", w.FILETIME),
        ("volume", w.DWORD),
        ("size_high", w.DWORD),
        ("size_low", w.DWORD),
        ("links", w.DWORD),
        ("index_high", w.DWORD),
        ("index_low", w.DWORD),
    ]


class _Acl(ctypes.Structure):
    _fields_ = [
        ("revision", w.BYTE),
        ("reserved", w.BYTE),
        ("size", w.WORD),
        ("count", w.WORD),
        ("reserved2", w.WORD),
    ]


class _Ace(ctypes.Structure):
    _fields_ = [("kind", w.BYTE), ("flags", w.BYTE), ("size", w.WORD), ("mask", w.DWORD)]


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("internal", ctypes.c_size_t),
        ("internal_high", ctypes.c_size_t),
        ("offset", w.DWORD),
        ("offset_high", w.DWORD),
        ("event", w.HANDLE),
    ]


class WindowsAccess:
    """Explicit, handle-based ownership/ACL checks; unavailable off Windows."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("Windows IPC unavailable")
        self.k = _library("kernel32")
        self.a = _library("advapi32")
        self._bind()
        self.sid = self.process_sid(self.k.GetCurrentProcess())

    def _bind(self) -> None:
        p = w.LPVOID
        d = w.DWORD
        h = w.HANDLE
        signatures: list[tuple[Any, str, Any, list[Any]]] = [
            (self.k, "GetCurrentProcess", h, []),
            (self.k, "CloseHandle", w.BOOL, [h]),
            (self.k, "LocalFree", p, [p]),
            (self.k, "CreateFileW", h, [w.LPCWSTR, d, d, p, d, d, h]),
            (self.k, "CreateDirectoryW", w.BOOL, [w.LPCWSTR, p]),
            (self.k, "MoveFileExW", w.BOOL, [w.LPCWSTR, w.LPCWSTR, d]),
            (self.k, "GetFileInformationByHandle", w.BOOL, [h, p]),
            (self.k, "GetFileType", d, [h]),
            (self.k, "GetDriveTypeW", w.UINT, [w.LPCWSTR]),
            (self.k, "OpenProcess", h, [d, w.BOOL, d]),
            (self.k, "CreateNamedPipeW", h, [w.LPCWSTR, d, d, d, d, d, d, p]),
            (self.k, "ConnectNamedPipe", w.BOOL, [h, p]),
            (self.k, "DisconnectNamedPipe", w.BOOL, [h]),
            (self.k, "GetNamedPipeServerProcessId", w.BOOL, [h, p]),
            (self.k, "WaitNamedPipeW", w.BOOL, [w.LPCWSTR, d]),
            (self.k, "CreateEventW", h, [p, w.BOOL, w.BOOL, w.LPCWSTR]),
            (self.k, "ReadFile", w.BOOL, [h, p, d, p, p]),
            (self.k, "WriteFile", w.BOOL, [h, p, d, p, p]),
            (self.k, "GetOverlappedResultEx", w.BOOL, [h, p, p, d, w.BOOL]),
            (self.k, "GetOverlappedResult", w.BOOL, [h, p, p, w.BOOL]),
            (self.k, "CancelIoEx", w.BOOL, [h, p]),
            (self.a, "OpenProcessToken", w.BOOL, [h, d, p]),
            (self.a, "GetTokenInformation", w.BOOL, [h, d, p, d, p]),
            (self.a, "ConvertSidToStringSidW", w.BOOL, [p, p]),
            (
                self.a,
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                w.BOOL,
                [w.LPCWSTR, d, p, p],
            ),
            (self.a, "GetSecurityInfo", d, [h, d, d, p, p, p, p, p]),
            (self.a, "GetSecurityDescriptorControl", w.BOOL, [p, p, p]),
            (self.a, "GetAce", w.BOOL, [p, d, p]),
        ]
        for library, name, result, arguments in signatures:
            function = getattr(library, name)
            function.restype, function.argtypes = result, arguments

    @staticmethod
    def check(ok: object) -> None:
        if not ok:
            raise _winerror(_last_error())

    def handle(self, value: Any) -> int:
        if value is None or value == _INVALID:
            raise _winerror(_last_error())
        return int(value)

    def sid_string(self, pointer: object) -> str:
        text = w.LPWSTR()
        self.check(self.a.ConvertSidToStringSidW(pointer, ctypes.byref(text)))
        try:
            if text.value is None:
                raise OSError("Missing identity")
            return text.value
        finally:
            self.k.LocalFree(text)

    def process_sid(self, process: object) -> str:
        token = w.HANDLE()
        self.check(self.a.OpenProcessToken(process, 8, ctypes.byref(token)))  # TOKEN_QUERY
        try:
            needed = w.DWORD()
            self.a.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
            if not 0 < needed.value <= 65536:
                raise OSError("Invalid identity size")
            data = ctypes.create_string_buffer(needed.value)
            self.check(self.a.GetTokenInformation(token, 1, data, len(data), ctypes.byref(needed)))
            return self.sid_string(ctypes.c_void_p.from_buffer(data))
        finally:
            self.k.CloseHandle(token)

    @contextlib.contextmanager
    def attributes(self) -> Iterator[_Attributes]:
        descriptor = w.LPVOID()
        # No inherited ACEs, group grants, administrators or SYSTEM ACEs.
        sddl = f"O:{self.sid}G:{self.sid}D:P(A;;FA;;;{self.sid})"
        self.check(
            self.a.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None
            )
        )
        try:
            yield _Attributes(ctypes.sizeof(_Attributes), descriptor, False)
        finally:
            self.k.LocalFree(descriptor)

    def verify(self, handle: int) -> None:
        """Require current owner, protected DACL and exactly our one explicit ACE."""
        owner, acl, descriptor = w.LPVOID(), w.LPVOID(), w.LPVOID()
        error = self.a.GetSecurityInfo(
            handle,
            1,
            5,
            ctypes.byref(owner),
            None,
            ctypes.byref(acl),
            None,
            ctypes.byref(descriptor),
        )  # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        if error:
            raise _winerror(error)
        try:
            control, revision = w.WORD(), w.DWORD()
            self.check(
                self.a.GetSecurityDescriptorControl(
                    descriptor, ctypes.byref(control), ctypes.byref(revision)
                )
            )
            if self.sid_string(owner) != self.sid or not control.value & 0x1000 or not acl.value:
                raise PermissionError("Unprotected IPC object")
            header = _Acl.from_address(acl.value)
            if header.count != 1:
                raise PermissionError("Unexpected IPC ACL")
            pointer = w.LPVOID()
            self.check(self.a.GetAce(acl, 0, ctypes.byref(pointer)))
            if pointer.value is None:
                raise PermissionError("Missing IPC ACE")
            ace = _Ace.from_address(pointer.value)
            if (
                ace.kind != 0
                or ace.flags != 0
                or ace.mask != FILE_ALL_ACCESS
                or self.sid_string(pointer.value + ctypes.sizeof(_Ace)) != self.sid
            ):
                raise PermissionError("Unexpected IPC ACE")
        finally:
            self.k.LocalFree(descriptor)

    def _file_info(self, handle: int, *, directory: bool) -> _FileInfo:
        info = _FileInfo()
        self.check(self.k.GetFileInformationByHandle(handle, ctypes.byref(info)))
        if (
            self.k.GetFileType(handle) != 1
            or info.attributes & 0x400
            or bool(info.attributes & 0x10) != directory
            or (not directory and info.links != 1)
        ):
            raise PermissionError("Unexpected IPC file type")
        return info

    @contextlib.contextmanager
    def private_directory(self, path: Path, *, create: bool = False) -> Iterator[None]:
        """Lock directory/ancestors against replacement, rejecting reparse points.

        Parent ACLs need not be private; the endpoint directory must be. Holding
        handles without FILE_SHARE_DELETE prevents ancestor rename during access.
        No recursive mkdir, ACL repair or inherited-profile assumption.
        """
        path = Path(os.path.abspath(path))
        if (
            path.drive.startswith("\\") or not path.drive or self.k.GetDriveTypeW(path.anchor) != 3
        ):  # DRIVE_FIXED; reject mapped drives
            raise PermissionError("Discovery must be local")
        handles: list[int] = []
        try:
            for parent in reversed(path.parents):
                handle = self.handle(
                    self.k.CreateFileW(str(parent), 0x20001, 3, None, 3, _FILE_FLAGS, None)
                )
                handles.append(handle)
                self._file_info(handle, directory=True)
            if create:
                with self.attributes() as attributes:
                    if not self.k.CreateDirectoryW(str(path), ctypes.byref(attributes)):
                        error = _last_error()
                        if error != 183:  # ERROR_ALREADY_EXISTS; still verify it below
                            raise _winerror(error)
            handle = self.handle(
                self.k.CreateFileW(str(path), 0x20001, 3, None, 3, _FILE_FLAGS, None)
            )
            handles.append(handle)
            self._file_info(handle, directory=True)
            self.verify(handle)
            yield
        finally:
            for handle in reversed(handles):
                self.k.CloseHandle(handle)

    def write_private(self, path: Path, data: bytes) -> None:
        """Atomically publish a new bounded file under a locked private directory."""
        if not 0 < len(data) <= MAX_BYTES:
            raise ValueError("IPC file size")
        temporary = path.with_name(f".{secrets.token_hex(16)}.tmp")
        with self.private_directory(path.parent):
            with self.attributes() as attributes:
                handle = self.handle(
                    self.k.CreateFileW(
                        str(temporary),
                        FILE_ALL_ACCESS,
                        0,
                        ctypes.byref(attributes),
                        1,
                        0x00200000,
                        None,  # CREATE_NEW, OPEN_REPARSE_POINT
                    )
                )
            try:
                try:
                    self._file_info(handle, directory=False)
                    self.verify(handle)
                    count = w.DWORD()
                    self.check(self.k.WriteFile(handle, data, len(data), ctypes.byref(count), None))
                    if count.value != len(data):
                        raise OSError("Incomplete IPC file")
                finally:
                    self.k.CloseHandle(handle)
                self.check(self.k.MoveFileExW(str(temporary), str(path), 0))  # no overwrite
            finally:
                temporary.unlink(missing_ok=True)

    def read_private(self, path: Path) -> bytes:
        """Verify type, owner, ACL, link count and size on the same read handle."""
        with self.private_directory(path.parent):
            handle = self.handle(
                self.k.CreateFileW(str(path), 0x00120089, 1, None, 3, 0x00200000, None)
            )
            try:
                info = self._file_info(handle, directory=False)
                self.verify(handle)
                if info.size_high or not 0 < info.size_low <= MAX_BYTES:
                    raise ValueError("IPC file size")
                data = ctypes.create_string_buffer(info.size_low)
                count = w.DWORD()
                self.check(self.k.ReadFile(handle, data, len(data), ctypes.byref(count), None))
                if count.value != len(data):
                    raise OSError("Incomplete IPC file")
                return data.raw
            finally:
                self.k.CloseHandle(handle)


class WindowsPipe:
    """One first-instance, local-only byte pipe, with deadline-bound overlapped I/O."""

    def __init__(self, access: WindowsAccess, handle: int, *, server: bool) -> None:
        self.access, self.handle, self.server = access, handle, server

    @staticmethod
    def validate_name(name: str) -> None:
        if not name.startswith(PIPE_PREFIX) or not re.fullmatch(
            "[0-9a-f]{32}", name[len(PIPE_PREFIX) :]
        ):
            raise ValueError("Invalid local pipe")

    @classmethod
    def create(cls, access: WindowsAccess, name: str) -> WindowsPipe:
        cls.validate_name(name)
        with access.attributes() as attributes:
            handle = access.handle(
                access.k.CreateNamedPipeW(
                    name, _PIPE_ACCESS, 8, 1, 65536, 65536, 1000, ctypes.byref(attributes)
                )
            )  # PIPE_REJECT_REMOTE_CLIENTS, exactly one instance
        try:
            access.verify(handle)
            return cls(access, handle, server=True)
        except BaseException:
            access.k.CloseHandle(handle)
            raise

    @classmethod
    def connect(cls, access: WindowsAccess, name: str, *, deadline: float) -> WindowsPipe:
        """Verify server process identity and pipe ACL before any application write.

        Bound busy-instance waits by the caller's deadline. Never use
        CallNamedPipe (which sends application data before identity checking).
        """
        cls.validate_name(name)
        while True:
            remaining = deadline - time.monotonic()
            if not math.isfinite(remaining) or remaining <= 0:
                raise TimeoutError("IPC deadline")
            value = access.k.CreateFileW(name, _CLIENT_ACCESS, 0, None, 3, _CLIENT_FLAGS, None)
            if value is not None and value != _INVALID:
                handle = access.handle(value)
                break
            error = _last_error()
            if error != 231:
                raise _winerror(error)
            milliseconds = min(0xFFFFFFFE, max(1, math.ceil(remaining * 1000)))
            if not access.k.WaitNamedPipeW(name, milliseconds):
                error = _last_error()
                if error == 121:
                    raise TimeoutError("IPC deadline")
                raise _winerror(error)
        try:
            access.verify(handle)
            pid = w.DWORD()
            access.check(access.k.GetNamedPipeServerProcessId(handle, ctypes.byref(pid)))
            process = access.handle(access.k.OpenProcess(0x1000, False, pid.value))
            try:
                if access.process_sid(process) != access.sid:
                    raise PermissionError("Unexpected endpoint identity")
            finally:
                access.k.CloseHandle(process)
            return cls(access, handle, server=False)
        except BaseException:
            access.k.CloseHandle(handle)
            raise

    def _io(self, operation: str, data: ctypes.Array[ctypes.c_char] | None, deadline: float) -> int:
        if not self.handle:
            raise OSError("Closed IPC handle")
        if not math.isfinite(deadline) or deadline <= time.monotonic():
            raise TimeoutError("IPC deadline")
        api = self.access
        event = api.handle(api.k.CreateEventW(None, True, False, None))
        overlapped = _Overlapped(event=event)
        count = w.DWORD()
        pending = False
        try:
            if operation == "connect":
                ok = api.k.ConnectNamedPipe(self.handle, ctypes.byref(overlapped))
            else:
                function = api.k.ReadFile if operation == "read" else api.k.WriteFile
                ok = function(
                    self.handle,
                    data,
                    len(data) if data is not None else 0,
                    ctypes.byref(count),
                    ctypes.byref(overlapped),
                )
            if ok:
                return count.value
            error = _last_error()
            if operation == "connect" and error == 535:  # ERROR_PIPE_CONNECTED
                return 0
            if error != 997:  # ERROR_IO_PENDING
                raise _winerror(error)
            pending = True
            milliseconds = min(0xFFFFFFFE, max(1, math.ceil((deadline - time.monotonic()) * 1000)))
            if not api.k.GetOverlappedResultEx(
                self.handle, ctypes.byref(overlapped), ctypes.byref(count), milliseconds, False
            ):
                error = _last_error()
                # Cancellation is a request: drain completion before freeing buffer/event.
                api.k.CancelIoEx(self.handle, ctypes.byref(overlapped))
                api.k.GetOverlappedResult(
                    self.handle, ctypes.byref(overlapped), ctypes.byref(count), True
                )
                pending = False
                if error == 258:
                    raise TimeoutError("IPC deadline")
                raise _winerror(error)
            pending = False
            return count.value
        finally:
            if pending:  # also on interruption: keep native buffers alive through completion
                api.k.CancelIoEx(self.handle, ctypes.byref(overlapped))
                api.k.GetOverlappedResult(
                    self.handle, ctypes.byref(overlapped), ctypes.byref(count), True
                )
            api.k.CloseHandle(event)

    def accept(self, *, deadline: float) -> None:
        if not self.server:
            raise OSError("Not a pipe listener")
        self._io("connect", None, deadline)

    def read(self, size: int, *, deadline: float) -> bytes:
        if not 0 < size <= MAX_BYTES:
            raise ValueError("IPC read size")
        data = ctypes.create_string_buffer(size)
        count = self._io("read", data, deadline)
        if not count:
            raise EOFError("IPC closed")
        return data.raw[:count]

    def write(self, data: bytes, *, deadline: float) -> None:
        if not 0 < len(data) <= MAX_BYTES:
            raise ValueError("IPC write size")
        buffer = ctypes.create_string_buffer(data, len(data))
        if self._io("write", buffer, deadline) != len(data):
            raise OSError("Incomplete IPC write")

    def disconnect(self) -> None:
        if self.handle and self.server:
            self.access.check(self.access.k.DisconnectNamedPipe(self.handle))

    def close(self) -> None:
        if self.handle:
            self.access.k.CloseHandle(self.handle)
            self.handle = 0

    def __enter__(self) -> WindowsPipe:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
