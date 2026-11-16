"""Process accounting without optional inference dependencies."""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from dataclasses import asdict
from importlib.metadata import distributions
from typing import Any

from mcp_security_proxy.guard.environment import detect_environment


def cpu_model() -> str | None:
    try:
        if sys.platform == "win32":
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            ) as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        if sys.platform.startswith("linux"):
            from pathlib import Path

            for line in Path("/proc/cpuinfo").read_text().splitlines():
                name, _, value = line.partition(":")
                if name.strip() == "model name":
                    return value.strip()
        return platform.processor() or None
    except (ImportError, OSError, ValueError):
        return None


def peak_memory() -> dict[str, Any]:
    """Peak resident bytes for this process, including interpreter/model, not child processes."""
    try:
        if sys.platform == "win32":
            from ctypes import wintypes

            class Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    *[
                        (name, ctypes.c_size_t)
                        for name in (
                            "PeakWorkingSetSize",
                            "WorkingSetSize",
                            "QuotaPeakPagedPoolUsage",
                            "QuotaPagedPoolUsage",
                            "QuotaPeakNonPagedPoolUsage",
                            "QuotaNonPagedPoolUsage",
                            "PagefileUsage",
                            "PeakPagefileUsage",
                        )
                    ],
                ]

            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(Counters),
                wintypes.DWORD,
            ]
            if not psapi.GetProcessMemoryInfo(
                kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb
            ):
                raise OSError("process memory query failed")
            value, method = counters.PeakWorkingSetSize, "GetProcessMemoryInfo.PeakWorkingSetSize"
        else:
            import resource

            value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            value *= 1 if sys.platform == "darwin" else 1024
            method = "getrusage.RUSAGE_SELF.ru_maxrss"
        return {"bytes": int(value), "method": method, "unavailable": None}
    except (ImportError, AttributeError, OSError, ValueError) as exc:
        return {"bytes": None, "method": None, "unavailable": type(exc).__name__}


def runtime_details() -> dict[str, Any]:
    env = asdict(detect_environment())
    env["cpu_flags"] = sorted(env["cpu_flags"]) if env["cpu_flags"] is not None else None
    torch = sys.modules.get("torch")
    return {
        "environment": env,
        "os": platform.platform(),
        "processor": platform.processor() or None,
        "cpu_model": cpu_model(),
        "logical_cpus": os.cpu_count(),
        "python_implementation": platform.python_implementation(),
        "dependencies": sorted(
            (d.metadata["Name"], d.version) for d in distributions() if d.metadata["Name"]
        ),
        "torch_threads": torch.get_num_threads() if torch is not None else None,
        "torch_interop_threads": torch.get_num_interop_threads() if torch is not None else None,
    }
