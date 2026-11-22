"""Native temporary IPC only: publication, auth, exact client targeting and lifecycle."""

import asyncio
import contextlib
import gc
import json
import os
import tempfile
import threading
import time
import weakref
from dataclasses import replace
from pathlib import Path

import pytest
from escalation_fakes import make_ctx, make_subject
from test_terminal_control import setup

from mcp_security_proxy.core import ImpactClass
from mcp_security_proxy.escalation.client import ControlClient, reachable
from mcp_security_proxy.escalation.discovery import Instance, PrivateFiles, candidates, publish
from mcp_security_proxy.escalation.endpoint import ApprovalEndpoint
from mcp_security_proxy.escalation.ipc_windows import WindowsPipe

pytestmark = pytest.mark.integration


@pytest.fixture
def tmp_path():
    """Short isolated paths fit Unix sockets on Linux as well as named pipes on Windows."""
    with tempfile.TemporaryDirectory(prefix="p4ipc-") as directory:
        yield Path(directory)


def build(root, **settings):
    _clock, table, terminal, approver, service = setup(**settings)
    terminal.available = False
    instance = Instance.new(root)
    service.instance_id, service._token = instance.instance_id, instance.token
    return ApprovalEndpoint(service, instance), ControlClient(instance), approver, table


def test_native_lifecycle_authenticated_grant_and_retry(tmp_path):
    async def scenario():
        root = tmp_path / "private"
        endpoint, client, approver, table = build(root)
        main_thread = threading.get_ident()
        dispatch_threads = []
        original = endpoint.service.handle

        def observe(packet):
            dispatch_threads.append(threading.get_ident())
            return original(packet)

        endpoint.service.handle = observe
        async with endpoint:
            assert endpoint.service.terminal.available
            assert candidates(root) == [client.instance]
            found = await asyncio.to_thread(reachable, root)
            assert len(found) == 1
            subject = make_subject(impact=ImpactClass.SEND)
            assert (await approver.request(subject, make_ctx(), None)).outcome.value == "pending"
            rows = await asyncio.to_thread(client.request, "list", cursor=0)
            entry = await asyncio.to_thread(
                client.request, "inspect", entry_id=rows["entries"][0]["entry_id"]
            )
            assert "a@example.org" in entry["display"]
            granted = await asyncio.to_thread(
                client.request, "grant", **{k: entry[k] for k in ("entry_id", "basis", "revision")}
            )
            assert granted["result"] == "granted"
            assert (await approver.request(subject, make_ctx(), None)).outcome.value == "approved"
            assert len(table) == 0
            assert set(dispatch_threads) == {main_thread}
            assert client.instance.token not in repr(client.instance)
        assert not client.instance.path.exists()
        assert not client.instance.directory.exists()
        assert not endpoint.service.terminal.available
        assert candidates(root) == []
        with pytest.raises(OSError, match=r"."):
            client.request("mode_status")

    asyncio.run(scenario())


def test_native_wrong_token_cannot_list_or_inspect(tmp_path):
    async def scenario():
        endpoint, client, approver, _ = build(tmp_path / "private")
        async with endpoint:
            await approver.request(make_subject(impact=ImpactClass.SEND), make_ctx(), None)
            # Authentic same-record connection, corrupt only the token inside the packet.
            result = await asyncio.to_thread(client.request, "list", cursor=0, token="wrong")  # noqa: S106
            assert result == {"result": "unauthorized"}
            assert (await asyncio.to_thread(client.request, "list", cursor=0))["entries"]

    asyncio.run(scenario())


def test_native_multiple_instances_cleanup_only_own_record_and_invalidate_grants(tmp_path):
    async def scenario():
        root = tmp_path / "private"
        first, client, approver, table = build(root)
        second, other, _, _ = build(root)
        async with second:
            async with first:
                assert len(await asyncio.to_thread(reachable, root)) == 2
                await approver.request(make_subject(impact=ImpactClass.SEND), make_ctx(), None)
                assert len(table) == 1
            assert len(table) == 0
            assert other.instance.path.exists()
            assert (await asyncio.to_thread(other.request, "mode_status"))["result"] == "ok"
            assert not client.instance.path.exists()

    asyncio.run(scenario())


def test_existing_instance_directory_fails_closed_and_is_not_removed(tmp_path):
    async def scenario():
        endpoint, client, approver, _ = build(tmp_path / "private")
        files = PrivateFiles()
        with (
            files.directory(client.instance.directory.parent, create=True),
            files.directory(client.instance.directory, create=True),
        ):
            files.write(client.instance.directory / "untouched", b"fixture")
        async with endpoint:
            assert not endpoint.service.terminal.available
            result = await approver.request(make_subject(impact=ImpactClass.SEND), make_ctx(), None)
            assert result.code.value == "escalation.unavailable"
        assert files.read(client.instance.directory / "untouched") == b"fixture"

    asyncio.run(scenario())


def test_cleanup_preserves_replaced_discovery_record(tmp_path):
    async def scenario():
        endpoint, client, _, _ = build(tmp_path / "private")
        async with endpoint:
            client.instance.path.unlink()
            files = PrivateFiles()
            replacement = replace(client.instance, token="x" * 43)
            publish(files, replacement)
        assert Instance.read(PrivateFiles(), client.instance.directory) == replacement

    asyncio.run(scenario())


def test_cleanup_preserves_even_identical_bytes_in_a_different_discovery_inode(tmp_path):
    async def scenario():
        endpoint, client, _, _ = build(tmp_path / "private")
        async with endpoint:
            files = PrivateFiles()
            raw = files.read(client.instance.path)
            original = client.instance.path.with_name("original.fixture")
            client.instance.path.rename(original)  # keep original inode alive to prevent reuse
            files.write(client.instance.path, raw)
            assert original.stat().st_ino != client.instance.path.stat().st_ino
        assert files.read(client.instance.path) == raw
        assert original.exists()

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "changes",
    [
        {"version": 1},
        {"version": True},
        {"token": "short"},
        {"instance_id": "b" * 32},
        {"session_label": "\x1b[2J"},
        {"endpoint": "tcp://localhost:1234"},
        {"extra": True},
    ],
)
def test_discovery_strict_schema_and_endpoint_identity(tmp_path, changes):
    files = PrivateFiles()
    instance = Instance.new(tmp_path / "private")
    with (
        files.directory(instance.directory.parent, create=True),
        files.directory(instance.directory, create=True),
    ):
        raw = json.dumps({**instance.document(), **changes}).encode()
        files.write(instance.path, raw)
    assert candidates(instance.directory.parent) == []
    with pytest.raises(ValueError, match=r"."):
        Instance.read(files, instance.directory)


def test_discovery_rejects_duplicate_keys_and_exclusive_republication(tmp_path):
    files = PrivateFiles()
    instance = Instance.new(tmp_path / "private")
    with (
        files.directory(instance.directory.parent, create=True),
        files.directory(instance.directory, create=True),
    ):
        raw = json.dumps(instance.document())[:-1] + ',"version":2}'
        files.write(instance.path, raw.encode())
        with pytest.raises(ValueError, match="Invalid IPC JSON"):
            Instance.read(files, instance.directory)
        with pytest.raises(OSError, match=r"."):
            publish(files, instance)


def test_client_refuses_changed_instance_before_connect(tmp_path, monkeypatch):
    files = PrivateFiles()
    instance = Instance.new(tmp_path / "private")
    with (
        files.directory(instance.directory.parent, create=True),
        files.directory(instance.directory, create=True),
    ):
        publish(files, replace(instance, token="x" * 43))
    # No OS connection should be attempted for changed discovery.
    monkeypatch.setattr(
        "mcp_security_proxy.escalation.client.WindowsPipe.connect",
        lambda *a, **kw: pytest.fail("connection attempted"),
    )
    monkeypatch.setattr(
        "mcp_security_proxy.escalation.client.PosixSocket.connect",
        lambda *a, **kw: pytest.fail("connection attempted"),
    )
    with pytest.raises(OSError, match="Selected proxy instance changed"):
        ControlClient(instance).request("mode_status")


def test_inspect_response_and_expired_snapshot_are_released_while_endpoint_idle(tmp_path):
    class Response(dict):
        pass

    async def scenario():
        endpoint, client, approver, table = build(tmp_path / "private")
        observed = []
        original = endpoint.service.handle

        def record(packet):
            response = original(packet)
            if packet.get("op") == "inspect":
                response = Response(response)
                observed.append(weakref.ref(response))
            return response

        endpoint.service.handle = record
        async with endpoint:
            await approver.request(make_subject(impact=ImpactClass.SEND), make_ctx(), None)
            entry = table.terminal_entries()[0]
            await asyncio.to_thread(client.request, "inspect", entry_id=entry.approval_id)
            table._clock.advance(120)
            table.sweep()
            assert entry.display is None
            # No subsequent request overwrites the endpoint's last response references.
            for _ in range(30):
                gc.collect()
                if observed and observed[0]() is None:
                    break
                await asyncio.sleep(0.02)
            assert len(observed) == 1
            assert observed[0]() is None

    asyncio.run(scenario())


def test_startup_cancellation_cleans_published_discovery_and_native_listener(tmp_path, monkeypatch):
    from mcp_security_proxy.escalation import endpoint as module

    original = module.publish
    starting, release = threading.Event(), threading.Event()

    def pause(*args):
        starting.set()
        assert release.wait(2)
        return original(*args)

    monkeypatch.setattr(module, "publish", pause)

    async def scenario():
        endpoint, client, _, _ = build(tmp_path / "private")
        opening = asyncio.create_task(endpoint.__aenter__())
        try:
            assert await asyncio.to_thread(starting.wait, 2)
            opening.cancel()
        finally:
            release.set()
        with contextlib.suppress(asyncio.CancelledError):
            await opening
        assert not client.instance.path.exists()
        assert not client.instance.directory.exists()
        assert not endpoint.service.terminal.available

    asyncio.run(scenario())


def test_background_timer_expires_lease_without_foreground_requests(tmp_path):
    async def scenario():
        endpoint, _, approver, table = build(tmp_path / "private", downgrade="confirm", lease_s=30)
        async with endpoint:
            modes = endpoint.service.modes
            prepared = modes.prepare("in-chat", expected_revision=0).prepared
            assert modes.commit(prepared.prepared_id, confirmed=True).result == "applied"
            await approver.request(make_subject(impact=None), make_ctx(), None)
            assert len(table) == 1
            table._clock.advance(30)
            await asyncio.sleep(0.4)
            assert modes._revision == 2  # observe directly, without invoking an expiry gate
            assert modes._fallback is None
            assert len(table) == 0

    asyncio.run(scenario())


@pytest.mark.skipif(os.name != "nt", reason="Windows named-pipe accept cancellation")
@pytest.mark.parametrize("peer", ["request", "closed", "silent"])
def test_client_arriving_after_cancelled_accept_is_not_disconnected(tmp_path, monkeypatch, peer):
    from mcp_security_proxy.escalation import client as client_module

    timed_out, written, disconnected = threading.Event(), threading.Event(), threading.Event()
    original_accept, original_send = WindowsPipe.accept, client_module.send
    original_disconnect = WindowsPipe.disconnect
    paused = False

    def accept_after_timeout(pipe, *, deadline):
        nonlocal paused
        try:
            return original_accept(pipe, deadline=deadline)
        except TimeoutError:
            if not paused:
                paused = True
                # The native accept has cancelled and drained. A new client can
                # still connect before the endpoint handles this timeout.
                timed_out.set()
                assert written.wait(5)
            raise

    def send_then_release(*args, **kwargs):
        original_send(*args, **kwargs)
        written.set()  # complete request queued before timeout cleanup runs

    def disconnect(pipe):
        original_disconnect(pipe)
        disconnected.set()

    monkeypatch.setattr(WindowsPipe, "accept", accept_after_timeout)
    monkeypatch.setattr(client_module, "send", send_then_release)
    monkeypatch.setattr(WindowsPipe, "disconnect", disconnect)

    async def scenario():
        endpoint, client, _, _ = build(tmp_path / "private")
        try:
            async with endpoint:
                assert await asyncio.to_thread(timed_out.wait, 5)
                if peer != "request":
                    with WindowsPipe.connect(
                        PrivateFiles().windows,
                        client.instance.endpoint,
                        deadline=time.monotonic() + 2,
                    ):
                        if peer == "silent":
                            # A peer sending no frame still loses its accepted
                            # connection at the existing exchange deadline.
                            written.set()
                            assert await asyncio.to_thread(disconnected.wait, 5)
                    # A peer that closes in the same window still needs a reset
                    # when the next accept reports ERROR_NO_DATA.
                    written.set()
                    assert await asyncio.to_thread(disconnected.wait, 5)
                else:
                    status = await asyncio.to_thread(client.request, "mode_status")
                    assert status["result"] == "ok"
                    assert status["instance_id"] == client.instance.instance_id
                # The next exchange must also work without a client retry.
                assert (await asyncio.to_thread(client.request, "mode_status"))["result"] == "ok"
        finally:
            written.set()

    asyncio.run(scenario())
