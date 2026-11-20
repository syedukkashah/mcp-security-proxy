"""Isolated ADR-0012 second-user demonstration, NOT a product command.

Run --serve as the owner, then --probe PIPE FILE DIRECTORY as an existing,
unprivileged second local user. No credentials, account creation, policy changes,
client configuration or real approval subjects. The owner must observe that the
fixture remains alive throughout the probe. Same-user probes must fail the test.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import secrets
import tempfile
import threading
from pathlib import Path

from mcp_security_proxy.escalation.ipc_windows import PIPE_PREFIX, WindowsAccess, WindowsPipe


def serve(seconds: int) -> int:
    access = WindowsAccess()
    endpoint = PIPE_PREFIX + secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="proxy-ipc-proof-") as temporary:
        directory = Path(temporary) / "private"
        path = directory / "fixture.json"
        with access.private_directory(directory, create=True):
            # No actual bearer token or approval data is created for this proof.
            access.write_private(path, b'{"test_only":true}')
            with WindowsPipe.create(access, endpoint):
                print(
                    json.dumps(
                        {
                            "pipe": endpoint,
                            "file": str(path),
                            "directory": str(directory),
                            "owner_sid": access.sid,
                            "lifetime_s": seconds,
                        }
                    ),
                    flush=True,
                )
                with contextlib.suppress(KeyboardInterrupt):
                    threading.Event().wait(seconds)
    print("Fixture closed and temporary files removed.")
    return 0


def probe(endpoint: str, path: str, directory: str) -> int:
    """Request raw OS access, without our ownership verifier masking the result."""
    access = WindowsAccess()
    WindowsPipe.validate_name(endpoint)
    denied = 0
    for kind, target, rights, flags in [
        ("pipe", endpoint, 0x00120083, 0x00110000),
        ("file", path, 0x00120089, 0x00200000),
        ("directory", directory, 0x00020001, 0x02200000),
    ]:
        value = access.k.CreateFileW(target, rights, 3, None, 3, flags, None)
        error = ctypes.get_last_error()
        if value is not None and value != ctypes.c_void_p(-1).value:
            access.k.CloseHandle(value)
            print(f"FAIL {kind}: OS granted access")
        elif error == 5:
            denied += 1
            print(f"DENIED {kind}: ERROR_ACCESS_DENIED")
        else:
            print(f"INCONCLUSIVE {kind}: Windows error {error}")
    print(json.dumps({"probe_sid": access.sid, "denials": denied, "required": 3}))
    return 0 if denied == 3 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--serve", action="store_true")
    group.add_argument("--probe", nargs=3, metavar=("PIPE", "FILE", "DIRECTORY"))
    parser.add_argument("--seconds", type=int, default=120, choices=range(1, 301), metavar="1..300")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Windows-only isolated proof")
    return serve(args.seconds) if args.serve else probe(*args.probe)


if __name__ == "__main__":
    raise SystemExit(main())
