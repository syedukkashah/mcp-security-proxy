"""Run one module as a measured process and record its own CPU and peak memory at exit.

``python -m eval.perf.host --usage FILE --role proxy [--stub-guard] -m MODULE ARGS...`` runs
``MODULE`` as ``__main__`` (like ``python -m``) and, when it returns or exits, writes a
:class:`eval.perf.records.Usage` JSON to ``FILE``. The counters belong to this process only:
its children (the proxy's upstream fixture) are excluded. If the process is killed instead of
exiting, no file is written and the driver records the usage as unknown.

``--stub-guard`` replaces the guard loader with ``StubGuard`` before the proxy starts, the
same substitution ``tests/eval/test_runner_parity.py`` uses; it is never a CLI option of the
proxy itself.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import runpy
import sys
from pathlib import Path
from typing import Any

from eval.model import Unknown
from eval.perf.records import Usage

__all__ = ["main", "peak_memory_bytes"]


def peak_memory_bytes() -> int | None:
    """Peak working set (Windows) or max resident set size (POSIX) of this process."""
    if sys.platform == "win32":
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32")
        psapi = ctypes.WinDLL("psapi")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(Counters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        if not psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        ):
            return None
        return int(counters.PeakWorkingSetSize)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)  # Linux reports KiB


def _install_stub_guard() -> None:
    from mcp_security_proxy import session
    from mcp_security_proxy.guard import REGISTRY, StubGuard

    class _Guard(StubGuard):
        profile = REGISTRY.get(None).profile

        def start(self) -> None:
            pass

        def close(self, timeout: float | None = None) -> None:
            pass

    stub: Any = lambda settings, **kwargs: _Guard()  # noqa: E731
    setattr(session, "open_guard", stub)  # noqa: B010  (not re-exported; patched on purpose)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(prog="python -m eval.perf.host")
    parser.add_argument("--usage", type=Path, required=True)
    parser.add_argument("--role", choices=("proxy", "fixture"), required=True)
    parser.add_argument("--stub-guard", action="store_true")
    if "-m" not in argv or argv.index("-m") + 1 >= len(argv):
        parser.error("-m MODULE is required")
    split = argv.index("-m")  # everything after the module belongs to it, as with python -m
    options = parser.parse_args(argv[:split])
    module, args = argv[split + 1], argv[split + 2 :]
    if options.stub_guard:
        _install_stub_guard()
    sys.argv = [module, *args]
    code: int = 0
    try:
        runpy.run_module(module, run_name="__main__", alter_sys=True)
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else (0 if exit_.code is None else 1)
    finally:
        times = os.times()
        peak = peak_memory_bytes()
        usage = Usage(
            measured_process=options.role,
            cpu_user_seconds=times.user,
            cpu_system_seconds=times.system,
            peak_memory_bytes=Unknown(unknown="not_exposed") if peak is None else peak,
        )
        options.usage.write_text(usage.model_dump_json(), encoding="utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main())
