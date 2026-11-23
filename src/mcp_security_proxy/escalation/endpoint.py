"""OS I/O lives in a bounded worker thread; state dispatch lives exclusively on the proxy loop."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import threading
import time
from pathlib import Path

from mcp_security_proxy.escalation.discovery import (
    Instance,
    PrivateFiles,
    default_root,
    publish,
    remove_owned,
)
from mcp_security_proxy.escalation.ipc_frames import receive, send
from mcp_security_proxy.escalation.ipc_posix import PosixSocket
from mcp_security_proxy.escalation.ipc_windows import WindowsPipe
from mcp_security_proxy.escalation.protocol import ControlService

IO_TIMEOUT = 2.0


class ApprovalEndpoint:
    """Optional process-local lifecycle; an unavailable endpoint never changes form routing."""

    def __init__(self, service: ControlService, instance: Instance) -> None:
        self.service, self.instance = service, instance
        self._stop = threading.Event()
        self._task: asyncio.Task[None] | None = None
        self._timer: asyncio.Task[None] | None = None
        self._active = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready: concurrent.futures.Future[bool] = concurrent.futures.Future()

    async def __aenter__(self) -> ApprovalEndpoint:
        self._loop = asyncio.get_running_loop()
        self._active = True
        self._task = asyncio.create_task(asyncio.to_thread(self._serve))
        self._task.add_done_callback(lambda _: self._disable())
        try:
            available = await asyncio.shield(asyncio.wrap_future(self._ready))
        except BaseException:
            await self.__aexit__()
            raise
        available = available and self._active and not self._task.done()
        self.service.terminal.available = available
        if available:
            self._timer = asyncio.create_task(self._maintain())
        return self

    async def __aexit__(self, *args: object) -> None:
        self._active = False
        self.service.terminal.available = False
        self.service.terminal.table.clear()
        self._stop.set()
        if self._timer is not None:
            self._timer.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._timer
            self._timer = None
        if self._task is not None:
            # Each accept and I/O has a deadline. Shield OS cancellation completion/cleanup.
            await asyncio.shield(self._task)
            self._task = None

    async def _maintain(self) -> None:
        while self._active:
            self.service.modes.snapshot()  # enforce lease expiry even without foreground traffic
            self.service.terminal.table.sweep()
            await asyncio.sleep(0.2)

    async def _dispatch(self, request: dict[str, object]) -> dict[str, object]:
        if not self._active:
            return {"result": "unavailable"}
        return self.service.handle(request)  # no await: state checks/mutations serialize here

    def _serve(self) -> None:
        listener: PosixSocket | WindowsPipe | None = None
        files: PrivateFiles | None = None
        published: bytes | None = None
        published_identity: tuple[int, int] | None = None
        owned_directory = False
        directory_identity: tuple[int, int] | None = None
        try:
            files = PrivateFiles()
            root = self.instance.directory.parent
            with files.directory(root, create=True):
                # Exclusive instance directory: never adopt or remove a pre-existing one.
                if self.instance.directory.exists():
                    raise FileExistsError("IPC instance collision")
                with files.directory(self.instance.directory, create=True):
                    owned_directory = True
                    info = self.instance.directory.stat()
                    directory_identity = info.st_dev, info.st_ino
                    listener = (
                        WindowsPipe.create(files.windows, self.instance.endpoint)
                        if files.windows
                        else PosixSocket.create(Path(self.instance.endpoint))
                    )
                    published = publish(files, self.instance)
                    info = self.instance.path.lstat()
                    published_identity = info.st_dev, info.st_ino
            self._ready.set_result(True)
            while not self._stop.is_set():
                connection: PosixSocket | WindowsPipe | None = None
                accept_timed_out = False
                try:
                    accepted = listener.accept(deadline=time.monotonic() + 0.2)
                    connection = accepted if isinstance(accepted, PosixSocket) else listener
                    self._exchange(connection)
                except TimeoutError:
                    accept_timed_out = connection is None
                except (OSError, ValueError, EOFError):
                    pass  # fixed failure/closed connection; no sensitive exception logging
                finally:
                    if isinstance(connection, PosixSocket):
                        connection.close()
                    elif isinstance(listener, WindowsPipe) and not accept_timed_out:
                        # An idle accept timeout owns no exchange to disconnect:
                        # a client may connect after native cancellation drains.
                        # The next accept handles ERROR_PIPE_CONNECTED. Other
                        # accept errors still reset an already closed peer.
                        with contextlib.suppress(OSError):
                            listener.disconnect()
        except (OSError, ValueError):
            if not self._ready.done():
                self._ready.set_result(False)
        finally:
            if not self._ready.done():
                self._ready.set_result(False)
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._disable)
            if listener is not None:
                with contextlib.suppress(OSError):
                    listener.close()
            if files is not None and published is not None and published_identity is not None:
                remove_owned(files, self.instance, published, published_identity)
            if owned_directory and directory_identity is not None:
                with contextlib.suppress(OSError):
                    info = self.instance.directory.lstat()
                    if (info.st_dev, info.st_ino) == directory_identity:
                        self.instance.directory.rmdir()  # empty only, no recursive removal

    def _disable(self) -> None:
        self.service.terminal.available = False

    def _exchange(self, connection: PosixSocket | WindowsPipe) -> None:
        """Request/future/response locals end before the accept loop becomes idle (R-T2)."""
        deadline = time.monotonic() + IO_TIMEOUT
        packet = receive(connection, deadline=deadline)
        if self._loop is None:
            raise RuntimeError("IPC loop unavailable")
        response = asyncio.run_coroutine_threadsafe(self._dispatch(packet), self._loop)
        try:
            result = response.result(timeout=IO_TIMEOUT)
        except concurrent.futures.TimeoutError:
            response.cancel()
            raise TimeoutError("IPC state deadline") from None
        send(connection, result, deadline=deadline)
        if isinstance(connection, WindowsPipe):
            # DisconnectNamedPipe discards unread output. Wait for the official
            # client to close after receiving, bounded by the same I/O deadline.
            with contextlib.suppress(OSError, EOFError):
                connection.read(1, deadline=deadline)


def new_instance(root: Path | None = None) -> Instance:
    return Instance.new(default_root() if root is None else root)
