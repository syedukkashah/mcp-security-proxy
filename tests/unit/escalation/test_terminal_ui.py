"""Menus drive the real state owner; scripted input cannot conflate mode and call consent."""

import contextlib
from dataclasses import replace

import pytest
from test_terminal_console import ScriptConsole
from test_terminal_control import ask, setup

from mcp_security_proxy.core import ApprovalMode
from mcp_security_proxy.escalation import ui
from mcp_security_proxy.escalation.console import ScreenChanged, ScreenRefresh
from mcp_security_proxy.escalation.discovery import Instance


class MenuConsole(ScriptConsole):
    def __init__(self, keys="", *, tty=True):
        super().__init__(keys, tty=tty)
        self.displays = []
        self.on_confirm = None

    @contextlib.contextmanager
    def session(self):
        yield

    def page(self, text, refresh=None):
        self.displays.append(text)
        if refresh and refresh():
            raise ScreenChanged
        return True

    def confirm(self, prompt, refresh=None):
        if self.on_confirm:
            self.on_confirm()
        return super().confirm(prompt, refresh)


class Client:
    def __init__(self, service, instance):
        self.service, self.instance = service, instance
        self.calls = []

    def request(self, op, **values):
        self.calls.append((op, values))
        return self.service.handle(
            {"version": 2, "token": "secret", "instance_id": "a" * 32, "op": op, **values}
        )


def client_fixture(tmp_path, monkeypatch, **settings):
    clock, table, terminal, approver, service = setup(**settings)
    client = Client(service, replace(Instance.new(tmp_path), instance_id="a" * 32))
    monkeypatch.setattr(ui, "reachable", lambda: [(client, service.status())])
    return client, clock, table, terminal, approver


def test_approve_persists_until_q_and_selection_alone_never_grants(tmp_path, monkeypatch):
    client, _, table, _, approver = client_fixture(tmp_path, monkeypatch)
    ask(approver)
    console = MenuConsole("1\nq")  # default-no, back to persistent menu
    assert ui.command_main(["approve"], console) == 0
    assert table.terminal_entries()[0].state.value == "pending"
    assert console.drains == 1
    console = MenuConsole("1yes\nq")
    assert ui.command_main(["approve", "--instance", client.instance.instance_id], console) == 0
    assert table.terminal_entries()[0].state.value == "granted"
    assert console.drains == 1
    assert "End of arguments." in console.displays[0]
    assert "Granted one exact call" in console.stdout.getvalue()


def test_m_menu_works_without_pending_calls_and_never_grants(tmp_path, monkeypatch):
    client, _, table, _, _ = client_fixture(tmp_path, monkeypatch)
    console = MenuConsole("m2qq")
    assert ui.command_main(["approve"], console) == 0
    assert client.service.modes.snapshot().settings.mode is ApprovalMode.TERMINAL_ONLY
    assert len(table) == 0
    assert not any(op == "grant" for op, _ in client.calls)
    assert console.drains == 0  # strengthening needs no consent


def test_mode_optin_has_separate_default_no_screen_and_exact_changes(tmp_path, monkeypatch):
    client, _, table, _, approver = client_fixture(tmp_path, monkeypatch, downgrade="confirm")
    ask(approver)
    console = MenuConsole("3yes\nq")
    assert ui.command_main(["mode"], console) == 0
    assert client.service.modes.snapshot().settings.mode is ApprovalMode.IN_CHAT
    assert len(table) == 0  # old pending revoked; no call grant
    assert not any(op == "grant" for op, _ in client.calls)
    assert console.drains == 1
    assert "Before:" in console.displays[0]
    assert "After:" in console.displays[0]
    assert "300 s" in console.displays[0]
    assert client.instance.instance_id in console.displays[0]
    assert "Restoration target:" in console.displays[0]


def test_default_deny_cannot_be_overridden_with_tty_yes(tmp_path, monkeypatch):
    client, *_ = client_fixture(tmp_path, monkeypatch)
    console = MenuConsole("yes\n")
    assert ui.command_main(["mode", "in-chat"], console) == 1
    assert client.service.modes.snapshot().revision == 0
    assert console.drains == 0


def test_noninteractive_strengthening_works_and_weakening_requires_tty(tmp_path, monkeypatch):
    client, *_ = client_fixture(tmp_path, monkeypatch, downgrade="confirm")
    assert ui.command_main(["mode", "terminal-only"], MenuConsole(tty=False)) == 0
    assert (
        ui.command_main(
            ["mode", "secure", "--instance", client.instance.instance_id], MenuConsole(tty=False)
        )
        == 2
    )
    assert client.service.modes.snapshot().settings.mode is ApprovalMode.TERMINAL_ONLY


def test_stale_call_confirmation_never_grants_after_competing_mode_change(tmp_path, monkeypatch):
    client, _, table, _, approver = client_fixture(tmp_path, monkeypatch)
    ask(approver)
    console = MenuConsole("1yes\nq")

    def change():
        mode = client.service.modes
        prepared = mode.prepare("terminal-only", expected_revision=0).prepared
        mode.commit(prepared.prepared_id)

    console.on_confirm = change
    assert ui.command_main(["approve"], console) == 0
    assert len(table) == 0
    assert not any(op == "grant" for op, _ in client.calls)
    assert "stale" in console.stdout.getvalue()


def test_mode_confirmation_expiry_and_competing_strengthening_refuse_stale_screen(
    tmp_path, monkeypatch
):
    client, clock, _, _, _ = client_fixture(tmp_path, monkeypatch, downgrade="confirm")
    console = MenuConsole("yes\n")
    console.on_confirm = lambda: clock.advance(30)
    assert ui.command_main(["mode", "in-chat"], console) == 1
    assert client.service.modes.snapshot().settings.mode is ApprovalMode.SECURE


def test_exact_instance_selection_and_no_retarget_after_missing_instance(tmp_path, monkeypatch):
    client, *_ = client_fixture(tmp_path, monkeypatch)
    other = Client(client.service, replace(client.instance, instance_id="b" * 32))
    monkeypatch.setattr(
        ui,
        "reachable",
        lambda: [(client, client.service.status()), (other, client.service.status())],
    )
    assert ui.command_main(["mode", "terminal-only"], MenuConsole(tty=False)) == 2
    assert ui.command_main(["mode", "terminal-only", "--instance", "a"], MenuConsole()) == 2
    assert client.service.modes.snapshot().revision == 0
    console = MenuConsole(client.instance.instance_id + "\n2q")
    assert ui.command_main(["mode"], console) == 0
    assert client.service.modes.snapshot().settings.mode is ApprovalMode.TERMINAL_ONLY


@pytest.mark.parametrize("args", [["approve"], ["mode"], ["approve", "--instance", "a" * 32]])
def test_menus_require_stdin_and_stdout_ttys(tmp_path, monkeypatch, args):
    client, *_ = client_fixture(tmp_path, monkeypatch)
    assert ui.command_main(args, MenuConsole(tty=False)) == 2
    assert not client.calls


@pytest.mark.parametrize("args", [["approve", "--yes"], ["mode", "--all"], ["mode", "invalid"]])
def test_unsupported_batch_flags_and_unknown_modes_fail_usage(args):
    with pytest.raises(SystemExit) as result:
        ui.command_main(args, MenuConsole())
    assert result.value.code == 2


def test_list_is_readonly_and_noninteractive_and_header_shows_custom_overrides(
    tmp_path, monkeypatch
):
    client, *_ = client_fixture(tmp_path, monkeypatch, oversize="deny")
    console = MenuConsole(tty=False)
    assert ui.command_main(["mode", "--list"], console) == 0
    output = console.stdout.getvalue()
    assert "custom overrides" in output
    assert "oversize" in output
    assert "Channels:" in output
    assert "Lease: none" in output
    assert client.calls == []
    assert ui.command_main(["mode", "--list", "secure"], console) == 2


def test_foreground_watch_detects_new_entries_and_lease_expiry(tmp_path, monkeypatch):
    client, clock, _, _, approver = client_fixture(
        tmp_path, monkeypatch, downgrade="confirm", lease_s=30
    )
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])
    status = client.service.status()
    listed = client.request("list", cursor=0)
    watch = ui._watch(client, status, lambda: client.request("list", cursor=0) != listed)
    assert not watch()
    ask(approver)
    now[0] += 1
    assert watch()
    assert ui.choose_mode(MenuConsole("yes\n"), client, "in-chat", status)
    watch = ui._watch(client, client.service.status())
    clock.advance(30)
    now[0] += 31
    assert watch()


def test_countdown_refreshes_menus_without_invalidating_prepared_consent(tmp_path, monkeypatch):
    client, clock, _, _, _ = client_fixture(
        tmp_path, monkeypatch, mode=ApprovalMode.TERMINAL_ONLY, downgrade="confirm", lease_s=30
    )
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])
    assert ui.choose_mode(MenuConsole("yes\n"), client, "secure", client.service.status())
    status = client.service.status()
    consent = ui._watch(client, status)
    menu = ui._watch(client, status)
    assert not consent()
    assert not menu()
    clock.advance(1)
    now[0] += 1
    with pytest.raises(ScreenRefresh):
        consent()  # presentation refresh, not stale consent
    with pytest.raises(ScreenRefresh):
        menu()
    console = MenuConsole("yes\n")

    def reading_time():
        clock.advance(5)
        now[0] += 5

    console.on_confirm = reading_time
    assert ui.choose_mode(console, client, "in-chat", client.service.status())
    assert client.service.status()["lease_remaining_s"] == 24  # original lease was not renewed


def test_list_timer_redraw_preserves_later_page_cursor(tmp_path, monkeypatch):
    client, clock, _, _, approver = client_fixture(tmp_path, monkeypatch, max_prompts=30)
    from escalation_fakes import make_subject

    from mcp_security_proxy.core import ImpactClass

    for index in range(25):
        ask(approver, make_subject({"index": index}, impact=ImpactClass.SEND))
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])

    class LaterPageConsole(MenuConsole):
        advanced = False

        def _character(self, refresh):
            if self.keys[0] == "q" and not self.advanced:
                clock.advance(2)
                now[0] += 2
                self.advanced = True
            return super()._character(refresh)

    assert ui.command_main(["approve"], LaterPageConsole("nq")) == 0
    cursors = [values["cursor"] for op, values in client.calls if op == "list"]
    later = cursors[cursors.index(20) :]
    assert len(later) >= 2
    assert set(later) == {20}


@pytest.mark.parametrize("elapsed", [2, 30])
def test_partial_call_confirmation_survives_ticks_but_not_actual_expiry(
    tmp_path, monkeypatch, elapsed
):
    client, clock, table, _, approver = client_fixture(
        tmp_path, monkeypatch, mode=ApprovalMode.TERMINAL_ONLY, downgrade="confirm", lease_s=30
    )
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])
    assert ui.choose_mode(MenuConsole("yes\n"), client, "secure", client.service.status())
    ask(approver)

    class TimedConsole(MenuConsole):
        advanced = False

        def _character(self, refresh):
            if self.keys[0] == "e" and not self.advanced:
                clock.advance(elapsed)
                now[0] += elapsed
                self.advanced = True
            return super()._character(refresh)

    console = TimedConsole("1yes\nq")
    assert ui.command_main(["approve"], console) == 0
    grants = [op for op, _ in client.calls if op == "grant"]
    if elapsed < 30:
        assert grants == ["grant"]
        assert table.terminal_entries()[0].state.value == "granted"
        assert console.drains == 1
    else:
        assert not grants
        assert len(table) == 0


def test_partial_weakening_confirmation_survives_countdown_without_reprepare(tmp_path, monkeypatch):
    client, clock, _, _, _ = client_fixture(
        tmp_path, monkeypatch, mode=ApprovalMode.TERMINAL_ONLY, downgrade="confirm", lease_s=30
    )
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])
    assert ui.choose_mode(MenuConsole("yes\n"), client, "secure", client.service.status())

    class TimedConsole(MenuConsole):
        advanced = False

        def _character(self, refresh):
            if self.keys[0] == "e" and not self.advanced:
                clock.advance(2)
                now[0] += 2
                self.advanced = True
            return super()._character(refresh)

    console = TimedConsole("yes\n")
    assert ui.choose_mode(console, client, "in-chat", client.service.status())
    assert client.service.status()["lease_remaining_s"] == 28
    assert [op for op, _ in client.calls].count("mode_prepare") == 2
    assert [op for op, _ in client.calls].count("mode_commit") == 2
    assert console.drains == 1


def test_lost_commit_response_is_never_reprepared_or_reconfirmed(tmp_path, monkeypatch):
    client, *_ = client_fixture(tmp_path, monkeypatch, downgrade="confirm")
    original = client.request

    def lose(op, **values):
        reply = original(op, **values)
        if op == "mode_commit":
            raise OSError("fixture lost reply")
        return reply

    client.request = lose
    console = MenuConsole("yes\n")
    assert ui.command_main(["mode", "in-chat"], console) == 2
    assert client.service.modes.snapshot().settings.mode is ApprovalMode.IN_CHAT
    assert [op for op, _ in client.calls].count("mode_prepare") == 1
    assert [op for op, _ in client.calls].count("mode_commit") == 1
    assert console.drains == 1
