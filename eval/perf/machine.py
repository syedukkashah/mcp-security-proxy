"""Describe the measuring machine for the report (plan 4.12): OS, CPU, cores, RAM, Python.

Only hardware and software facts: no hostname, user name, path or serial number. A fact the
platform does not expose is :class:`eval.model.Unknown`, never guessed.
"""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from importlib import metadata
from pathlib import Path

from eval.model import Unknown
from eval.perf.records import MachineDescription

__all__ = ["describe"]

_PACKAGES = ("mcp-security-proxy", "mcp", "pydantic", "anyio")
_MISSING = Unknown(unknown="not_exposed")


def _cpu_model() -> str | None:
    if sys.platform == "win32":
        import winreg

        key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
                return str(winreg.QueryValueEx(handle, "ProcessorNameString")[0]).strip()
        except OSError:
            return None
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or None


def _memory() -> tuple[int | None, int | None]:
    """Total and available physical memory in bytes."""
    if sys.platform == "win32":

        class Status(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = Status()
        status.dwLength = ctypes.sizeof(Status)
        if not ctypes.WinDLL("kernel32").GlobalMemoryStatusEx(ctypes.byref(status)):
            return None, None
        return int(status.ullTotalPhys), int(status.ullAvailPhys)
    fields: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            name, _, rest = line.partition(":")
            fields[name] = int(rest.split()[0]) * 1024  # kB
    except (OSError, ValueError, IndexError):
        pass
    return fields.get("MemTotal"), fields.get("MemAvailable")


def _version(package: str) -> str | Unknown:
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return _MISSING


def describe() -> MachineDescription:
    cpu = _cpu_model()
    cores = os.cpu_count()
    total, available = _memory()
    return MachineDescription(
        os=platform.system(),
        os_release=platform.release(),
        os_version=platform.version(),
        architecture=platform.machine(),
        cpu_model=_MISSING if cpu is None else cpu,
        cpu_count_logical=_MISSING if cores is None else cores,
        ram_total_bytes=_MISSING if total is None else total,
        ram_available_bytes=_MISSING if available is None else available,
        python_version=platform.python_version(),
        python_implementation=platform.python_implementation(),
        packages={package: _version(package) for package in _PACKAGES},
    )
